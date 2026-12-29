// The relay: the one service the app's publisher has to run, because only
// the publisher can send notifications to an App Store app.
//
// It keeps which devices want to hear about which address, hears from the
// mail service that an address has news, and tells those devices so. It
// never holds mail or a sign-in that can read mail: a device proves its
// address with a Google id token, and a push says only "go and look", or
// carries an alert a mail server sealed for the device, which the relay
// passes on without being able to read it.

import { sendNews, sendSealed } from "./apns.js";
import { accountKey, sameSecret, base64urlToBytes, bytesToBase64url, bytesToHex } from "./encoding.js";
import { verifiedEmail } from "./google.js";

/** A device hears at most this often about one address. */
export const QUIET = 10 * 1000;
/** A registration the app has not renewed for this long is forgotten. */
export const STALE = 30 * 24 * 60 * 60 * 1000;
/** No address is heard about on more devices than this. */
export const MOST_DEVICES = 12;

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

const list = (text) =>
  String(text ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

async function readJSON(request) {
  try {
    const text = await request.text();
    return text.length > 16 * 1024 ? null : JSON.parse(text);
  } catch {
    return null;
  }
}

/** Who is asking and for which device; a Response when the request is refused. */
async function identify(request, env, options) {
  const body = await readJSON(request);
  if (!body || typeof body !== "object") {
    return json({ error: "The request could not be read." }, 400);
  }
  const deviceToken = String(body.deviceToken ?? "").toLowerCase();
  if (!/^[0-9a-f]{64,200}$/.test(deviceToken)) {
    return json({ error: "That is not a device token." }, 400);
  }
  const email = await verifiedEmail(body.idToken, list(env.GOOGLE_CLIENT_IDS), options);
  if (!email) {
    return json({ error: "The sign-in could not be confirmed." }, 401);
  }
  return { body, deviceToken, account: await accountKey(email, env.HASH_KEY) };
}

async function register(request, env, options) {
  const who = await identify(request, env, options);
  if (who instanceof Response) {
    return who;
  }
  const topic = String(who.body.bundleId ?? "");
  if (!list(env.APNS_TOPICS).includes(topic)) {
    return json({ error: "This app is not one the relay serves." }, 403);
  }
  const environment = who.body.environment === "sandbox" ? "sandbox" : "production";
  const now = options.now ?? Date.now();
  await env.DB.prepare(
    `INSERT INTO devices (account, device_token, environment, topic, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT (account, device_token)
     DO UPDATE SET environment = ?3, topic = ?4, updated_at = ?5`,
  )
    .bind(who.account, who.deviceToken, environment, topic, now)
    .run();
  // The oldest go when an address has more devices than anyone has.
  await env.DB.prepare(
    `DELETE FROM devices WHERE account = ?1 AND device_token NOT IN (
       SELECT device_token FROM devices WHERE account = ?1 ORDER BY updated_at DESC LIMIT ?2
     )`,
  )
    .bind(who.account, MOST_DEVICES)
    .run();
  return json({ topic: env.GMAIL_TOPIC });
}

async function unregister(request, env, options) {
  const who = await identify(request, env, options);
  if (who instanceof Response) {
    return who;
  }
  await env.DB.prepare("DELETE FROM devices WHERE account = ?1 AND device_token = ?2")
    .bind(who.account, who.deviceToken)
    .run();
  return json({ removed: true });
}

/**
 * Gmail's announcement, delivered by Pub/Sub: an address and a point in its
 * history. Always answered as received once the secret is right, so that
 * Pub/Sub does not deliver it again.
 */
async function gmailNews(request, env, options) {
  const url = new URL(request.url);
  if (!env.PUBSUB_TOKEN || !(await sameSecret(url.searchParams.get("token") ?? "", env.PUBSUB_TOKEN))) {
    return new Response(null, { status: 403 });
  }
  const body = await readJSON(request);
  let email = null;
  try {
    const data = JSON.parse(new TextDecoder().decode(base64urlToBytes(String(body.message.data))));
    email = typeof data.emailAddress === "string" ? data.emailAddress : null;
  } catch {
    // Not an announcement the relay understands.
  }
  if (!email) {
    return new Response(null, { status: 204 });
  }
  const now = options.now ?? Date.now();
  const account = await accountKey(email, env.HASH_KEY);
  const { results } = await env.DB.prepare(
    "SELECT device_token, environment, topic, updated_at, pushed_at FROM devices WHERE account = ?1",
  )
    .bind(account)
    .all();
  for (const device of results ?? []) {
    if (now - device.updated_at > STALE) {
      await forget(env, account, device.device_token);
      continue;
    }
    if (now - device.pushed_at < QUIET) {
      continue;
    }
    // Marked before it is sent: announcements come in bursts, and each
    // burst should be one push.
    await env.DB.prepare("UPDATE devices SET pushed_at = ?3 WHERE account = ?1 AND device_token = ?2")
      .bind(account, device.device_token, now)
      .run();
    const outcome = await sendNews(device, env, options).catch((error) => {
      console.log(`apns error ${error}`);
      return "failed";
    });
    if (outcome === "gone") {
      await forget(env, account, device.device_token);
    }
  }
  return new Response(null, { status: 204 });
}

// ---------------------------------------------------------------------------
// Mail servers. A server someone runs themselves has no key of the
// publisher's, so it cannot send to the app. The device asks the relay for
// a key of its own and hands it to its server; with it the server may ask
// for that one device to be told there is news. It may also hand over an
// alert sealed with a key the device made for it: the relay cannot read
// it, and only the device that gave the server its key can. What the
// relay writes itself is still all that is readable in any push.

/** A server may ask this many keys of one device: one per account, with room. */
export const MOST_KEYS = 8;
/** A key carries at most this many sealed alerts in one minute. */
export const MOST_ALERTS = 30;
/** Apple takes four kilobytes; this leaves room for the relay's part. */
export const LONGEST_SEALED = 3400;

/** A sealed alert as the request gave it, or null when there is none. */
function sealedAlert(body) {
  const sealed = body?.sealed;
  if (typeof sealed !== "string" || sealed.length > LONGEST_SEALED || !/^[A-Za-z0-9_-]{80,}$/.test(sealed)) {
    return null;
  }
  const collapse = typeof body.collapse === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(body.collapse) ? body.collapse : null;
  return { sealed, collapse };
}

async function keyHash(key) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key)));
}

async function registerForServer(request, env, options) {
  const body = await readJSON(request);
  if (!body || typeof body !== "object") {
    return json({ error: "The request could not be read." }, 400);
  }
  const deviceToken = String(body.deviceToken ?? "").toLowerCase();
  if (!/^[0-9a-f]{64,200}$/.test(deviceToken)) {
    return json({ error: "That is not a device token." }, 400);
  }
  const topic = String(body.bundleId ?? "");
  if (!list(env.APNS_TOPICS).includes(topic)) {
    return json({ error: "This app is not one the relay serves." }, 403);
  }
  const environment = body.environment === "sandbox" ? "sandbox" : "production";
  const now = options.now ?? Date.now();

  // A key the device already has is renewed; it must be this device's.
  if (typeof body.key === "string" && body.key) {
    const hash = await keyHash(body.key);
    const row = await env.DB.prepare("SELECT device_token FROM server_devices WHERE key_hash = ?1")
      .bind(hash)
      .all();
    if (row.results?.[0]?.device_token === deviceToken) {
      await env.DB.prepare(
        "UPDATE server_devices SET environment = ?2, topic = ?3, updated_at = ?4 WHERE key_hash = ?1",
      )
        .bind(hash, environment, topic, now)
        .run();
      return json({ key: body.key });
    }
  }

  const key = bytesToBase64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare(
    `INSERT INTO server_devices (key_hash, device_token, environment, topic, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5)`,
  )
    .bind(await keyHash(key), deviceToken, environment, topic, now)
    .run();
  await env.DB.prepare(
    `DELETE FROM server_devices WHERE device_token = ?1 AND key_hash NOT IN (
       SELECT key_hash FROM server_devices WHERE device_token = ?1 ORDER BY updated_at DESC LIMIT ?2
     )`,
  )
    .bind(deviceToken, MOST_KEYS)
    .run();
  return json({ key });
}

async function notify(request, env, options) {
  const given = (request.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
  if (!given || given.length > 200) {
    return json({ error: "A key is needed." }, 401);
  }
  const hash = await keyHash(given);
  const { results } = await env.DB.prepare(
    `SELECT device_token, environment, topic, updated_at, pushed_at, alert_minute, alert_count
     FROM server_devices WHERE key_hash = ?1`,
  )
    .bind(hash)
    .all();
  const device = results?.[0];
  const now = options.now ?? Date.now();
  if (!device || now - device.updated_at > STALE) {
    if (device) {
      await env.DB.prepare("DELETE FROM server_devices WHERE key_hash = ?1").bind(hash).run();
    }
    return json({ error: "The relay does not know this key." }, 401);
  }
  const body = await readJSON(request);
  const badge = Number.isInteger(body?.badge) && body.badge >= 0 && body.badge < 100000 ? body.badge : null;
  const alert = sealedAlert(body);
  let push;
  if (alert) {
    // Each alert is a message of its own, so the quiet time is not for
    // these. A count per minute keeps a key from being a firehose.
    const minute = Math.floor(now / 60000);
    const count = device.alert_minute === minute ? device.alert_count : 0;
    if (count >= MOST_ALERTS) {
      return json({ error: "Too many alerts for this device in a minute." }, 429);
    }
    await env.DB.prepare("UPDATE server_devices SET alert_minute = ?2, alert_count = ?3 WHERE key_hash = ?1")
      .bind(hash, minute, count + 1)
      .run();
    push = sendSealed(device, env, { ...options, badge, ...alert });
  } else {
    if (now - device.pushed_at < QUIET) {
      // The device was told a moment ago and has yet to look.
      return json({ status: "quiet" }, 202);
    }
    await env.DB.prepare("UPDATE server_devices SET pushed_at = ?2 WHERE key_hash = ?1").bind(hash, now).run();
    push = sendNews(device, env, { ...options, badge });
  }
  const outcome = await push.catch((error) => {
    console.log(`apns error ${error}`);
    return "failed";
  });
  if (outcome === "gone") {
    await env.DB.prepare("DELETE FROM server_devices WHERE key_hash = ?1").bind(hash).run();
    return json({ error: "Apple no longer knows this device." }, 410);
  }
  return outcome === "sent" ? json({ status: "sent" }) : json({ error: "Apple did not take the push." }, 502);
}

function forget(env, account, deviceToken) {
  return env.DB.prepare("DELETE FROM devices WHERE account = ?1 AND device_token = ?2")
    .bind(account, deviceToken)
    .run();
}

/** `options` is for tests: a clock and a network that are not the real ones. */
export async function handle(request, env, options = {}) {
  const { pathname } = new URL(request.url);
  if (pathname === "/v1/devices" && request.method === "POST") {
    return register(request, env, options);
  }
  if (pathname === "/v1/devices" && request.method === "DELETE") {
    return unregister(request, env, options);
  }
  if (pathname === "/v1/server-devices" && request.method === "POST") {
    return registerForServer(request, env, options);
  }
  if (pathname === "/v1/notify" && request.method === "POST") {
    return notify(request, env, options);
  }
  if (pathname === "/v1/gmail" && request.method === "POST") {
    return gmailNews(request, env, options);
  }
  if (pathname === "/" && request.method === "GET") {
    return new Response("Minus relay\n", { headers: { "content-type": "text/plain" } });
  }
  return new Response(null, { status: 404 });
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      console.log(`relay error ${error}`);
      return json({ error: "The relay could not do that." }, 500);
    }
  },
};
