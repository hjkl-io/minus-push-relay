// Proof of an address: a Google id token, which says who signed in to the
// app and gives no access to anything. It is checked against Google's
// published keys; the relay never sees a token that can read mail.

import { base64urlToBytes } from "./encoding.js";

const KEYS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const ISSUERS = new Set(["accounts.google.com", "https://accounts.google.com"]);

let cachedKeys = null;
let cachedUntil = 0;

async function googleKeys(fetcher, now) {
  if (cachedKeys && now < cachedUntil) {
    return cachedKeys;
  }
  const response = await fetcher(KEYS_URL);
  if (!response.ok) {
    throw new Error("Google's keys could not be read");
  }
  cachedKeys = (await response.json()).keys ?? [];
  cachedUntil = now + 60 * 60 * 1000;
  return cachedKeys;
}

/** For tests: forget the keys read before. */
export function forgetGoogleKeys() {
  cachedKeys = null;
  cachedUntil = 0;
}

/**
 * The verified address in an id token, lowercased; null when the token is
 * not Google's, not for one of `clientIds`, out of date, or names an
 * address Google has not verified.
 */
export async function verifiedEmail(token, clientIds, { fetcher = fetch, now = Date.now() } = {}) {
  const parts = String(token ?? "").split(".");
  if (parts.length !== 3) {
    return null;
  }
  let header;
  let claims;
  try {
    header = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[1])));
  } catch {
    return null;
  }
  if (header.alg !== "RS256" || !header.kid) {
    return null;
  }
  const jwk = (await googleKeys(fetcher, now)).find((key) => key.kid === header.kid);
  if (!jwk) {
    return null;
  }
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const signed = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, base64urlToBytes(parts[2]), signed);
  if (!valid) {
    return null;
  }
  const seconds = Math.floor(now / 1000);
  if (!ISSUERS.has(claims.iss) || !clientIds.includes(claims.aud)) {
    return null;
  }
  if (typeof claims.exp !== "number" || claims.exp < seconds - 60) {
    return null;
  }
  if (claims.email_verified !== true && claims.email_verified !== "true") {
    return null;
  }
  return typeof claims.email === "string" && claims.email.includes("@") ? claims.email.toLowerCase() : null;
}
