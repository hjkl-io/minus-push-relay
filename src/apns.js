// Apple's push service: a token signed with the publisher's key, and one
// request per device. What is sent says only "there is news", or carries
// an alert sealed by a mail server for the device, which the relay cannot
// read.

import { base64urlToBytes, bytesToBase64url, textToBase64url } from "./encoding.js";

const HOSTS = {
  production: "https://api.push.apple.com",
  sandbox: "https://api.sandbox.push.apple.com",
};

// Apple refuses a token older than an hour and objects to a new one more
// often than every twenty minutes.
const TOKEN_LIFETIME = 40 * 60 * 1000;
let cachedToken = null;
let cachedAt = 0;

function pemToBytes(pem) {
  const body = String(pem)
    .replace(/-----[A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  return base64urlToBytes(body.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
}

/** The provider token APNs asks for: an ES256 JWT. */
export async function providerToken(env, now = Date.now()) {
  if (cachedToken && now - cachedAt < TOKEN_LIFETIME) {
    return cachedToken;
  }
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(env.APNS_PRIVATE_KEY),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const header = textToBase64url(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID }));
  const claims = textToBase64url(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: Math.floor(now / 1000) }));
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(`${header}.${claims}`),
  );
  cachedToken = `${header}.${claims}.${bytesToBase64url(signature)}`;
  cachedAt = now;
  return cachedToken;
}

/** For tests: forget the token made before. */
export function forgetProviderToken() {
  cachedToken = null;
  cachedAt = 0;
}

/** What every push from the relay says: the mailbox changed, go and look. */
export const NEWS = JSON.stringify({
  aps: { "content-available": 1 },
  minus: { event: "mailbox" },
});

/**
 * Tells one device there is news. Answers "sent", "gone" (Apple no longer
 * knows the device: forget it) or "failed".
 */
export async function sendNews(device, env, { fetcher = fetch, now = Date.now(), badge = null } = {}) {
  return send(device, env, { fetcher, now }, { "apns-push-type": "background", "apns-priority": "5" },
    // A mail server may add the number for the app's icon. Nothing else.
    Number.isInteger(badge)
      ? JSON.stringify({ aps: { "content-available": 1, badge }, minus: { event: "mailbox" } })
      : NEWS,
  );
}

/** What an alert says when the device cannot open what was sealed for it. */
export const UNOPENED = "New mail";

/**
 * Hands a device an alert a mail server sealed for it. The relay's own
 * words are all it can write: the app's extension opens `sealed` on the
 * device and shows what is inside in their place. `collapse` is the
 * server's name for what the alert is about, so a later one replaces it.
 */
export async function sendSealed(
  device,
  env,
  { fetcher = fetch, now = Date.now(), badge = null, sealed, collapse = null } = {},
) {
  const aps = { alert: { title: UNOPENED }, sound: "default", "mutable-content": 1, "content-available": 1 };
  if (Number.isInteger(badge)) {
    aps.badge = badge;
  }
  const headers = { "apns-push-type": "alert", "apns-priority": "10" };
  if (collapse) {
    headers["apns-collapse-id"] = collapse;
  }
  return send(device, env, { fetcher, now }, headers, JSON.stringify({ aps, minus: { event: "mailbox" }, sealed }));
}

async function send(device, env, { fetcher, now }, headers, body) {
  const host = HOSTS[device.environment] ?? HOSTS.production;
  const response = await fetcher(`${host}/3/device/${device.device_token}`, {
    method: "POST",
    headers: {
      authorization: `bearer ${await providerToken(env, now)}`,
      "apns-topic": device.topic,
      ...headers,
      "content-type": "application/json",
    },
    body,
  });
  if (response.status === 200) {
    return "sent";
  }
  let reason = "";
  try {
    reason = (await response.json()).reason ?? "";
  } catch {
    // No body to read.
  }
  if (response.status === 410 || reason === "BadDeviceToken" || reason === "DeviceTokenNotForTopic") {
    return "gone";
  }
  console.log(`apns ${response.status} ${reason}`);
  return "failed";
}
