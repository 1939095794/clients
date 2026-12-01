/**
 * Local token helpers for WebDAV accounts.
 *
 * Bitwarden's client code always decodes the access token to learn the user id, so WebDAV logins
 * mint an unsigned (alg: none) JWT locally. This matches the Android client's `WebDavLoginUtils`.
 */

const TOKEN_LIFETIME_SECONDS = 315_360_000; // 10 years, same as the Android client.

function base64UrlEncode(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(value: string): string {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

/** Builds a locally signed (alg: none) access token for a WebDAV account. */
export function createWebDavAccessToken(userId: string, email: string): string {
  const issuedAt = Math.floor(Date.now() / 1000);
  const header = { alg: "none", typ: "JWT" };
  const payload = {
    sub: userId,
    email,
    email_verified: true,
    name: email,
    sstamp: "webdav",
    premium: true,
    amr: ["Application"],
    iat: issuedAt,
    exp: issuedAt + TOKEN_LIFETIME_SECONDS,
  };

  return `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(
    JSON.stringify(payload),
  )}.`;
}

/** Returns the `sub` claim of an access token, or null when it cannot be read. */
export function decodeUserIdFromToken(token: string): string | null {
  try {
    const parts = token.split(".");
    if (parts.length < 2) {
      return null;
    }
    const payload = JSON.parse(base64UrlDecode(parts[1])) as { sub?: string };
    return payload.sub ?? null;
  } catch {
    return null;
  }
}

/** Extracts the user id from a request's `Authorization` header. */
export function decodeUserIdFromAuthorizationHeader(header: string | null): string | null {
  if (!header) {
    return null;
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? decodeUserIdFromToken(match[1]) : null;
}
