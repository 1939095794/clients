/**
 * Remembers the WebDAV credentials needed to talk to the configured server.
 *
 * Bitwarden issues requests that are not related to the vault document as well (the server config,
 * for example) and those hit the same origin with no Authorization header. A WebDAV server answers
 * such a request with 401 plus a WWW-Authenticate challenge, and the browser then shows its native
 * credential dialog on top of the extension. Keeping the credentials here lets the fetch patch below
 * answer that challenge before the browser ever sees it.
 */

const SERVER_AUTHORIZATIONS = new Map<string, string>();

function normalizeServerUrl(value: string): string {
  return (value ?? "").trim().replace(/\/+$/, "");
}

function toBase64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** Stores the basic authorization of one WebDAV server. */
export function rememberWebDavAuthorization(
  serverUrl: string,
  username: string,
  password: string,
): void {
  const base = normalizeServerUrl(serverUrl);
  if (base === "") {
    return;
  }
  SERVER_AUTHORIZATIONS.set(base, "Basic " + toBase64(username + ":" + password));
}

/** Drops the stored authorization of one WebDAV server. */
export function forgetWebDavAuthorization(serverUrl: string): void {
  SERVER_AUTHORIZATIONS.delete(normalizeServerUrl(serverUrl));
}

/** Returns the authorization header that belongs to a request url, if one is known. */
export function findWebDavAuthorization(url: string): string | null {
  for (const [base, authorization] of SERVER_AUTHORIZATIONS) {
    if (url.startsWith(base + "/") || url === base) {
      return authorization;
    }
  }
  return null;
}

const PATCH_FLAG = "__bitwardenWebDavAuthPatch";

/**
 * Makes sure every request that goes to the configured WebDAV origin carries the basic credentials.
 *
 * Without this the browser shows its own "sign in to access this site" dialog whenever Bitwarden
 * asks that origin for something that is not the vault document. Installation is idempotent and the
 * patch is transparent for every other origin.
 */
export function installWebDavAuthPatch(): void {
  const scope = globalThis as { fetch?: typeof fetch } & Record<string, unknown>;
  if (scope[PATCH_FLAG] || typeof scope.fetch !== "function") {
    return;
  }

  const originalFetch = scope.fetch.bind(scope) as typeof fetch;
  scope[PATCH_FLAG] = true;

  scope.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    let patched: Request | null = null;
    try {
      const request = input instanceof Request ? input.clone() : new Request(input, init);
      const authorization = findWebDavAuthorization(request.url);
      if (authorization !== null && !request.headers.has("authorization")) {
        const headers = new Headers(request.headers);
        headers.set("Authorization", authorization);
        patched = new Request(request, { headers });
      }
    } catch {
      // Requests that cannot be inspected are forwarded untouched.
    }

    return patched === null ? originalFetch(input, init) : originalFetch(patched);
  };
}
