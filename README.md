# Minus push relay

The notification relay for [Minus](https://minus.email), the keyboard-first
Gmail client.

Only the publisher of an App Store app can send notifications to it. So the
official Minus app needs one small service run by its publisher,
whatever setup an account is in. This is that service. It is free to use
and holds as little as it can:

- **It never sees mail, or a sign-in that can read mail.** A device proves
  its address with a Google id token: Google's signed statement of who
  signed in to the app, which gives access to nothing.
- **It stores no addresses.** Each registration is a device token beside a
  keyed hash of the address.
- **What it sends says only "there is news".** The device then fetches the
  mail itself, from Gmail, with its own sign-in.
- **What a mail server sends through it, it cannot read.** A server's alert
  is sealed for the one device it goes to, with a key only that device
  holds.

## How it works

1. The app registers: `POST /v1/devices` with the id token, its Apple
   device token, and its bundle id. The relay answers with the name of a
   Pub/Sub topic.
2. The app asks Gmail to announce the mailbox's changes to that topic
   (`users.watch`). Gmail announces for a week; the app registers again at
   every start, which renews both.
3. Gmail announces a change. Pub/Sub delivers it to `POST /v1/gmail`: an
   address and a point in its history, nothing else.
4. The relay sends a silent push to that address's devices, at most once
   every ten seconds per device. A device Apple no longer knows, or one
   that has not registered for thirty days, is forgotten.
5. The app wakes, fetches, and shows a notification of its own for mail
   that is new and unread in the inbox.

`DELETE /v1/devices`, with the same proof, removes a registration.

## For a mail server

A server someone runs for themselves does not have the publisher's Apple
key, so it cannot send to Apple. It asks the relay:

1. The app asks for a key for its device: `POST /v1/server-devices` with
   its Apple device token and bundle id. The relay answers with a random
   key and keeps only a hash of it. A device holds at most eight keys; the
   oldest goes when a ninth is made.
2. The app gives the key to its server (`registerDevice`'s `relayKey`).
3. The server, set up with `PUSH_RELAY_URL`, sends `POST /v1/notify` with
   the key as a bearer token and optionally `{"badge": n}`. The relay sends
   the same silent push as above, at most once every ten seconds per key.
   `410` means the device is gone and the server forgets it.

A key reaches one device and nothing else, and the relay learns no
address.

### Sealed alerts

A silent push is delivered when iOS pleases: it can hold several back when
the device is saving power, and it delivers none to an app the person has
swiped away. An alert is delivered at once. But an alert has to say
something, and the relay must not learn what a message says. So:

1. The app makes a key pair (X25519) and keeps the private half in the
   Keychain, on that device only, where its notification extension can
   read it. It gives the public half to its server (`registerDevice`'s
   `alertKey`). The relay never sees either half.
2. For new mail the server seals the alert's text with that key (sender,
   subject, a line of the message, and which thread it is) and sends
   `POST /v1/notify` with `{"sealed": "<base64url>", "badge": n,
   "collapse": "<name>"}`. `collapse` is a name of the server's choosing
   under which a later alert replaces an earlier one; `minus-sync` sends a
   hash of the thread, not the thread.
3. The relay sends Apple an alert that reads "New mail" with `sealed`
   beside it, unchanged. It can write nothing else: those two words are
   all that is readable in the push, to the relay and to Apple.
4. On the device the extension opens `sealed` and shows what is inside
   instead. If it cannot, "New mail" is what is shown, and a tap opens the
   app, which fetches the mail itself.

A key carries at most thirty sealed alerts a minute; past that the relay
answers `429`. The quiet time of the silent push does not apply to them.
The sealing is described at the top of `server/src/seal.rs` in the Minus
repository, and `ios/Sources/MinusEmailIOS/AlertSeal.swift` there is the
half that opens.

The server the publisher hosts reaches devices this way too. There is one
path for every server, so the one anybody can run is the one that is kept
working.

## Layout

- `src/worker.js`: the requests.
- `src/google.js`: checking an id token against Google's published keys.
- `src/apns.js`: Apple's provider token and the push itself.
- `wrangler.example.toml`: the form of a deployment's settings.
- `schema.sql`: the two tables. `upgrades/` holds what a database made
  from an older `schema.sql` needs before a newer Worker is deployed.
- `test/`: `node --test`, against a real SQLite in memory. Nothing to
  install; Node 22.5 or later.

## Setting it up

Once, by whoever publishes the app. It needs a Cloudflare account (the free
plan is enough), an Apple push key (.p8) for the app, and the
Google Cloud project the app signs in through.

```sh
cp wrangler.example.toml wrangler.toml
npx wrangler login
npx wrangler d1 create minus-push-relay       # put the id it prints in wrangler.toml
npx wrangler d1 execute minus-push-relay --remote --file schema.sql
```

In `wrangler.toml`, set `APNS_TOPICS` to the app's bundle id and
`GOOGLE_CLIENT_IDS` to the app's OAuth client id (the `GoogleClientID` in
the app's `Info.plist`). Then the secrets.
`GMAIL_TOPIC` is the Pub/Sub topic Gmail may publish to, written as
`projects/<project>/topics/<name>`; the one `minus-sync` uses will do,
since a topic can have several listeners.

```sh
npx wrangler secret put APNS_KEY_ID
npx wrangler secret put APNS_TEAM_ID
npx wrangler secret put APNS_PRIVATE_KEY      # paste the .p8 file's text
npx wrangler secret put PUBSUB_TOKEN          # any long random text
npx wrangler secret put HASH_KEY              # another; never change it
npx wrangler secret put GMAIL_TOPIC
npx wrangler deploy
```

Give the topic a second listener that delivers to the relay, with the same
`PUBSUB_TOKEN`:

```sh
gcloud pubsub subscriptions create minus-push-relay \
  --topic <the topic's short name> \
  --push-endpoint "https://<the worker's address>/v1/gmail?token=<PUBSUB_TOKEN>" \
  --ack-deadline 10 --message-retention-duration 10m
```

Last, put the worker's address in `MinusEmailRelayURL` in the app's
`Info.plist` and `Info-Mac.plist`, and build the app. With
that key empty the app does not use a relay at all.

The first thing to check after deploying is that Apple accepts a push from
a Worker: Apple's service speaks HTTP/2 only. Register a device from the
app, send yourself a message, and look at `npx wrangler tail`: a refused
push is logged as `apns <status> <reason>`. If Workers cannot reach Apple,
the same code runs unchanged on any host with `fetch` and a SQLite or
Postgres behind `env.DB`.

## Licence

MIT. See [LICENSE](./LICENSE).
