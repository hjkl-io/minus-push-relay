import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { beforeEach, test } from "node:test";

import { forgetProviderToken, NEWS, UNOPENED } from "../src/apns.js";
import { base64urlToBytes, bytesToBase64url, textToBase64url } from "../src/encoding.js";
import { forgetGoogleKeys } from "../src/google.js";
import { handle, LONGEST_SEALED, MOST_ALERTS, MOST_DEVICES, MOST_KEYS, QUIET, STALE } from "../src/worker.js";

const CLIENT = "app.apps.googleusercontent.com";
const TOPIC = "com.example.minus";
const DEVICE = "ab".repeat(32);
const START = 1_800_000_000_000;

/** D1's calls, answered by a real SQLite in memory. */
function database() {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  return {
    sqlite,
    prepare(sql) {
      let values = [];
      const statement = {
        bind(...given) {
          values = given;
          return statement;
        },
        async run() {
          sqlite.prepare(sql).run(...values);
          return { success: true };
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...values) };
        },
      };
      return statement;
    },
  };
}

let google;
let apple;
let env;
let sent;

beforeEach(async () => {
  forgetGoogleKeys();
  forgetProviderToken();
  google = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  apple = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", apple.privateKey)).toString("base64");
  env = {
    DB: database(),
    APNS_TOPICS: TOPIC,
    GOOGLE_CLIENT_IDS: `other, ${CLIENT}`,
    GMAIL_TOPIC: "projects/p/topics/t",
    APNS_KEY_ID: "KEY123",
    APNS_TEAM_ID: "TEAM456",
    APNS_PRIVATE_KEY: `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g).join("\n")}\n-----END PRIVATE KEY-----\n`,
    PUBSUB_TOKEN: "pubsub-secret",
    HASH_KEY: "hash-key",
  };
  sent = [];
});

async function idToken(claims = {}, key = google.privateKey) {
  const header = textToBase64url(JSON.stringify({ alg: "RS256", kid: "k1" }));
  const body = textToBase64url(
    JSON.stringify({
      iss: "https://accounts.google.com",
      aud: CLIENT,
      exp: START / 1000 + 600,
      email: "Ada@Example.org",
      email_verified: true,
      ...claims,
    }),
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${header}.${body}`));
  return `${header}.${body}.${bytesToBase64url(signature)}`;
}

/** The network: Google's keys, and Apple answering as `answer` says. */
function network(answer = () => new Response(null, { status: 200 })) {
  return async (url, init) => {
    if (String(url).includes("googleapis.com")) {
      const jwk = await crypto.subtle.exportKey("jwk", google.publicKey);
      return Response.json({ keys: [{ ...jwk, kid: "k1" }] });
    }
    sent.push({ url: String(url), init });
    return answer(url, init);
  };
}

const call = (method, path, body, options = {}) =>
  handle(
    new Request(`https://relay.example${path}`, { method, body: body ? JSON.stringify(body) : undefined }),
    env,
    { now: START, fetcher: network(), ...options },
  );

const register = async (overrides = {}, options) =>
  call(
    "POST",
    "/v1/devices",
    { idToken: await idToken(), deviceToken: DEVICE, environment: "production", bundleId: TOPIC, ...overrides },
    options,
  );

const announce = (email, options, token = "pubsub-secret") =>
  call(
    "POST",
    `/v1/gmail?token=${token}`,
    { message: { data: Buffer.from(JSON.stringify({ emailAddress: email, historyId: 7 })).toString("base64") } },
    options,
  );

const rows = () => env.DB.sqlite.prepare("SELECT * FROM devices ORDER BY updated_at").all();

test("a device registers with proof of its address and is told the topic", async () => {
  const response = await register();
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { topic: "projects/p/topics/t" });
  const [row] = rows();
  assert.equal(row.device_token, DEVICE);
  assert.equal(row.environment, "production");
  // The address itself is nowhere in the table.
  assert.match(row.account, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(row).toLowerCase().includes("ada"));
});

test("registering again renews the same row", async () => {
  await register();
  await register({ environment: "sandbox" }, { now: START + 5000 });
  assert.equal(rows().length, 1);
  assert.equal(rows()[0].environment, "sandbox");
  assert.equal(rows()[0].updated_at, START + 5000);
});

test("a sign-in that proves nothing is refused", async () => {
  const stranger = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const refused = [
    { idToken: await idToken({}, stranger.privateKey) },
    { idToken: await idToken({ aud: "someone-else" }) },
    { idToken: await idToken({ exp: START / 1000 - 3600 }) },
    { idToken: await idToken({ email_verified: false }) },
    { idToken: await idToken({ iss: "https://evil.example" }) },
    { idToken: "not.a.token" },
    { idToken: undefined },
  ];
  for (const overrides of refused) {
    assert.equal((await register(overrides)).status, 401);
  }
  assert.equal((await register({ deviceToken: "xyz" })).status, 400);
  assert.equal((await register({ bundleId: "com.other.app" })).status, 403);
  assert.equal(rows().length, 0);
});

test("news about an address reaches its devices as a silent push", async () => {
  await register();
  const response = await announce("ada@example.org");
  assert.equal(response.status, 204);
  assert.equal(sent.length, 1);
  const { url, init } = sent[0];
  assert.equal(url, `https://api.push.apple.com/3/device/${DEVICE}`);
  assert.equal(init.headers["apns-topic"], TOPIC);
  assert.equal(init.headers["apns-push-type"], "background");
  assert.equal(init.headers["apns-priority"], "5");
  assert.equal(init.body, NEWS);
  assert.deepEqual(JSON.parse(init.body).aps, { "content-available": 1 });

  // The provider token is Apple's kind: ES256, signed with the key given.
  const [header, claims, signature] = init.headers.authorization.replace("bearer ", "").split(".");
  assert.deepEqual(JSON.parse(Buffer.from(header, "base64url")), { alg: "ES256", kid: "KEY123" });
  assert.equal(JSON.parse(Buffer.from(claims, "base64url")).iss, "TEAM456");
  assert.ok(
    await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      apple.publicKey,
      base64urlToBytes(signature),
      new TextEncoder().encode(`${header}.${claims}`),
    ),
  );
});

test("a sandbox device is reached through Apple's sandbox", async () => {
  await register({ environment: "sandbox" });
  await announce("ada@example.org");
  assert.ok(sent[0].url.startsWith("https://api.sandbox.push.apple.com/"));
});

test("a burst of news is one push, and the next after the quiet time is another", async () => {
  await register();
  await announce("ada@example.org", { now: START + 1000 });
  await announce("ada@example.org", { now: START + 1500 });
  await announce("ada@example.org", { now: START + 1000 + QUIET - 1 });
  assert.equal(sent.length, 1);
  await announce("ada@example.org", { now: START + 1000 + QUIET });
  assert.equal(sent.length, 2);
});

test("news about an address nobody registered goes nowhere", async () => {
  await register();
  assert.equal((await announce("someone@else.example")).status, 204);
  assert.equal(sent.length, 0);
});

test("news without the secret is refused", async () => {
  await register();
  assert.equal((await announce("ada@example.org", {}, "wrong")).status, 403);
  assert.equal(sent.length, 0);
});

test("an announcement the relay cannot read is taken and dropped", async () => {
  const response = await call("POST", "/v1/gmail?token=pubsub-secret", { message: { data: "!!!" } });
  assert.equal(response.status, 204);
});

test("a device Apple no longer knows is forgotten", async () => {
  await register();
  const gone = network(() => Response.json({ reason: "Unregistered" }, { status: 410 }));
  await announce("ada@example.org", { fetcher: gone });
  assert.equal(rows().length, 0);
});

test("a push Apple refuses for another reason keeps the device", async () => {
  await register();
  const busy = network(() => Response.json({ reason: "TooManyRequests" }, { status: 429 }));
  await announce("ada@example.org", { fetcher: busy });
  assert.equal(rows().length, 1);
});

test("a registration not renewed in a month is forgotten, not pushed to", async () => {
  await register();
  await announce("ada@example.org", { now: START + STALE + 1 });
  assert.equal(sent.length, 0);
  assert.equal(rows().length, 0);
});

test("a device unregisters with the same proof", async () => {
  await register();
  const response = await call("DELETE", "/v1/devices", { idToken: await idToken(), deviceToken: DEVICE });
  assert.deepEqual(await response.json(), { removed: true });
  assert.equal(rows().length, 0);
  const refused = await call("DELETE", "/v1/devices", { idToken: "x.y.z", deviceToken: DEVICE });
  assert.equal(refused.status, 401);
});

test("an address keeps only its newest devices", async () => {
  for (let index = 0; index < MOST_DEVICES + 2; index += 1) {
    const token = index.toString(16).padStart(2, "0").repeat(32);
    await register({ deviceToken: token }, { now: START + index });
  }
  assert.equal(rows().length, MOST_DEVICES);
  assert.equal(rows()[0].updated_at, START + 2);
});

test("anything else is not found", async () => {
  assert.equal((await call("GET", "/v1/devices")).status, 404);
  assert.equal((await call("GET", "/")).status, 200);
});

// --- Mail servers ---

const serverRows = () => env.DB.sqlite.prepare("SELECT * FROM server_devices ORDER BY updated_at").all();

const registerForServer = async (overrides = {}, options) =>
  (
    await call(
      "POST",
      "/v1/server-devices",
      { deviceToken: DEVICE, environment: "production", bundleId: TOPIC, ...overrides },
      options,
    )
  ).json();

const notify = (key, body = {}, options = {}) =>
  handle(
    new Request("https://relay.example/v1/notify", {
      method: "POST",
      headers: key ? { authorization: `Bearer ${key}` } : {},
      body: JSON.stringify(body),
    }),
    env,
    { now: START, fetcher: network(), ...options },
  );

test("a device gets a key for its server, and only the key's hash is kept", async () => {
  const { key } = await registerForServer();
  assert.match(key, /^[A-Za-z0-9_-]{40,}$/);
  const [row] = serverRows();
  assert.equal(row.device_token, DEVICE);
  assert.ok(!JSON.stringify(row).includes(key));
});

test("a server with the key has the device told there is news, in the relay's own words", async () => {
  const { key } = await registerForServer();
  const response = await notify(key, { badge: 3, aps: { alert: "anything" }, text: "mail" });
  assert.deepEqual(await response.json(), { status: "sent" });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].url, `https://api.push.apple.com/3/device/${DEVICE}`);
  assert.equal(sent[0].init.headers["apns-push-type"], "background");
  // Whatever the server sent, the push is the relay's: news and a number.
  assert.deepEqual(JSON.parse(sent[0].init.body), {
    aps: { "content-available": 1, badge: 3 },
    minus: { event: "mailbox" },
  });
});

test("without a number the push is the plain one", async () => {
  const { key } = await registerForServer();
  await notify(key, { badge: "many" });
  assert.equal(sent[0].init.body, NEWS);
});

test("a wrong key, or none, tells no device anything", async () => {
  await registerForServer();
  assert.equal((await notify("not-the-key")).status, 401);
  assert.equal((await notify(null)).status, 401);
  assert.equal(sent.length, 0);
});

test("a server asking again at once is told the device has just been told", async () => {
  const { key } = await registerForServer();
  await notify(key);
  const again = await notify(key, {}, { now: START + QUIET - 1 });
  assert.equal(again.status, 202);
  assert.equal(sent.length, 1);
  assert.equal((await notify(key, {}, { now: START + QUIET })).status, 200);
  assert.equal(sent.length, 2);
});

test("a key is renewed by the device it was given to, and by no other", async () => {
  const { key } = await registerForServer();
  const renewed = await registerForServer({ key }, { now: START + 5000 });
  assert.equal(renewed.key, key);
  assert.equal(serverRows().length, 1);
  assert.equal(serverRows()[0].updated_at, START + 5000);

  // Another device presenting the key gets one of its own.
  const other = await registerForServer({ key, deviceToken: "ef".repeat(32) });
  assert.notEqual(other.key, key);
  assert.equal(serverRows().length, 2);
});

test("a key not renewed in a month stops working", async () => {
  const { key } = await registerForServer();
  assert.equal((await notify(key, {}, { now: START + STALE + 1 })).status, 401);
  assert.equal(serverRows().length, 0);
});

test("a key for a device Apple no longer knows is dropped", async () => {
  const { key } = await registerForServer();
  const gone = network(() => Response.json({ reason: "Unregistered" }, { status: 410 }));
  assert.equal((await notify(key, {}, { fetcher: gone })).status, 410);
  assert.equal(serverRows().length, 0);
});

test("a device keeps only its newest keys, and another app is refused", async () => {
  for (let index = 0; index < MOST_KEYS + 2; index += 1) {
    await registerForServer({}, { now: START + index });
  }
  assert.equal(serverRows().length, MOST_KEYS);
  const refused = await call("POST", "/v1/server-devices", { deviceToken: DEVICE, bundleId: "com.other.app" });
  assert.equal(refused.status, 403);
  const bad = await call("POST", "/v1/server-devices", { deviceToken: "nope", bundleId: TOPIC });
  assert.equal(bad.status, 400);
});

// --- Sealed alerts ---

const SEALED = "AU".repeat(120);

test("a sealed alert is passed on as it came, under the relay's own words", async () => {
  const { key } = await registerForServer();
  const response = await notify(key, { badge: 2, sealed: SEALED, collapse: "0123abcd", aps: { alert: "mine" } });
  assert.deepEqual(await response.json(), { status: "sent" });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].init.headers["apns-push-type"], "alert");
  assert.equal(sent[0].init.headers["apns-priority"], "10");
  assert.equal(sent[0].init.headers["apns-collapse-id"], "0123abcd");
  assert.deepEqual(JSON.parse(sent[0].init.body), {
    aps: { alert: { title: UNOPENED }, sound: "default", "mutable-content": 1, "content-available": 1, badge: 2 },
    minus: { event: "mailbox" },
    sealed: SEALED,
  });
});

test("alerts are not held back by the quiet time, and do not start one", async () => {
  const { key } = await registerForServer();
  await notify(key, { badge: 1 });
  assert.equal((await notify(key, { sealed: SEALED }, { now: START + 1 })).status, 200);
  assert.equal((await notify(key, { sealed: SEALED }, { now: START + 2 })).status, 200);
  assert.equal(sent.length, 3);
  assert.equal(sent[1].init.headers["apns-collapse-id"], undefined);
  // The silent push still keeps its own quiet time.
  assert.equal((await notify(key, {}, { now: START + 3 })).status, 202);
});

test("a key carries only so many alerts in a minute", async () => {
  const { key } = await registerForServer();
  const minute = Math.ceil(START / 60000) * 60000;
  for (let index = 0; index < MOST_ALERTS; index += 1) {
    assert.equal((await notify(key, { sealed: SEALED }, { now: minute + index })).status, 200);
  }
  assert.equal((await notify(key, { sealed: SEALED }, { now: minute + 59_000 })).status, 429);
  assert.equal(sent.length, MOST_ALERTS);
  assert.equal((await notify(key, { sealed: SEALED }, { now: minute + 60_000 })).status, 200);
});

test("what is not a sealed alert is only news", async () => {
  const { key } = await registerForServer();
  const not = [
    { sealed: "short" },
    { sealed: "has spaces ".repeat(20) },
    { sealed: "A".repeat(LONGEST_SEALED + 1) },
    { sealed: { title: "readable" } },
  ];
  for (const [index, body] of not.entries()) {
    await notify(key, body, { now: START + index * QUIET });
    assert.equal(sent[index].init.headers["apns-push-type"], "background");
    assert.equal(sent[index].init.body, NEWS);
  }
  // A name the relay would not pass to Apple is left out.
  await notify(key, { sealed: SEALED, collapse: "not a name!" });
  assert.equal(sent.at(-1).init.headers["apns-collapse-id"], undefined);
  assert.equal(sent.at(-1).init.headers["apns-push-type"], "alert");
});

test("a sealed alert for a device Apple no longer knows drops the key", async () => {
  const { key } = await registerForServer();
  const gone = network(() => Response.json({ reason: "Unregistered" }, { status: 410 }));
  assert.equal((await notify(key, { sealed: SEALED }, { fetcher: gone })).status, 410);
  assert.equal(serverRows().length, 0);
});
