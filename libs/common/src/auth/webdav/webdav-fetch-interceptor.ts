import { installWebDavAuthPatch } from "./webdav-auth-cache";
import { tryHandleWebDavRequest } from "./webdav-api-router";

/**
 * Installs the global fetch interceptor that serves Bitwarden api traffic out of the WebDAV vault.
 *
 * The wasm SDK issues its own HTTP requests, so wrapping `globalThis.fetch` is the only single place
 * that covers both the plain api service and the SDK. Installation is idempotent.
 */

const INSTALLED_FLAG = "__bitwardenWebDavFetchInstalled";
const ORIGINAL_FETCH = "__bitwardenWebDavOriginalFetch";

/** The fetch implementation captured before the interceptor was installed. */
export function getOriginalFetch(): typeof fetch {
  const scope = globalThis as any;
  return (scope[ORIGINAL_FETCH] ?? scope.fetch) as typeof fetch;
}

/** Installs the interceptor, if it has not been installed already. */
export function installWebDavFetchInterceptor(): void {
  installWebDavAuthPatch();

  const scope = globalThis as any;
  if (scope[INSTALLED_FLAG]) {
    return;
  }
  if (typeof scope.fetch !== "function") {
    return;
  }

  const originalFetch = scope.fetch.bind(scope) as typeof fetch;
  scope[ORIGINAL_FETCH] = originalFetch;
  scope[INSTALLED_FLAG] = true;

  scope.fetch = async (input: any, init?: any): Promise<Response> => {
    let request: Request;
    try {
      request = input instanceof Request ? input.clone() : new Request(input, init);
    } catch {
      // Requests that cannot be inspected are forwarded untouched.
      return originalFetch(input, init);
    }

    const handled = await tryHandleWebDavRequest(request, originalFetch);
    if (handled !== null) {
      return handled;
    }

    return originalFetch(input, init);
  };
}