import { getActiveWebDavAccount, getWebDavAccount } from "./webdav-storage";
import { createWebDavAccessToken, decodeUserIdFromAuthorizationHeader } from "./webdav-token";
import { WebDavAccountEntry, WebDavVaultDocument } from "./webdav.types";
import { WebDavVaultStore, createWebDavVaultStore } from "./webdav-vault-store";

/**
 * Serves the Bitwarden api surface that the client (and the wasm SDK) uses for vault data out of a
 * single WebDAV document.
 *
 * The client talks to two different stacks: plain `ApiService` calls (sync, folders, …) and the wasm
 * SDK, which performs its own HTTP requests for ciphers. Both ultimately go through `fetch`, so this
 * router sits behind a global fetch interceptor and synthesises server-style responses instead of
 * letting anything reach a Bitwarden server.
 */

interface WebDavResponseOptions {
  status?: number;
  contentType?: string | null;
}

function jsonResponse(body: unknown, options: WebDavResponseOptions = {}): Response {
  const status = options.status ?? 200;
  const contentType = options.contentType === undefined ? "application/json" : options.contentType;
  const headers = new Headers();
  if (contentType !== null) {
    headers.set("Content-Type", contentType);
  }
  const payload = JSON.stringify(body);
  // The wasm http client reads the length header while decoding the body.
  headers.set("Content-Length", String(new TextEncoder().encode(payload).byteLength));
  return new Response(payload, { status, headers });
}

function emptyResponse(status = 200): Response {
  return new Response(null, { status });
}

function generateId(): string {
  const cryptoApi = (globalThis as any).crypto;
  if (cryptoApi && typeof cryptoApi.randomUUID === "function") {
    return cryptoApi.randomUUID() as string;
  }
  const bytes = new Uint8Array(16);
  if (cryptoApi && typeof cryptoApi.getRandomValues === "function") {
    cryptoApi.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function readJsonBody(request: Request): Promise<any> {
  try {
    const text = await request.clone().text();
    return text.trim() === "" ? {} : JSON.parse(text);
  } catch {
    return {};
  }
}

interface RequestContext {
  userId: string;
  entry: WebDavAccountEntry;
}

/**
 * Finds the WebDAV account a request belongs to.
 *
 * Requests carrying a bearer token are only intercepted when that token belongs to a WebDAV
 * account, so regular Bitwarden accounts keep working untouched. Requests without a token (the
 * identity token refresh, for example) fall back to the account that most recently logged in.
 */
async function resolveContext(request: Request): Promise<RequestContext | null> {
  const headerUserId = decodeUserIdFromAuthorizationHeader(request.headers.get("authorization"));
  if (headerUserId) {
    const entry = await getWebDavAccount(headerUserId);
    if (entry !== null) {
      return { userId: headerUserId, entry };
    }
    // WebDAV diagnostic: a background service worker can be torn down and restarted between the
    // login (which saved the account) and the sync request, so the token's user id may no longer
    // resolve against the account map. Without a fallback the sync request is treated as a regular
    // Bitwarden call and released to the real network, where it hangs until the popup's 30s
    // "Sync timed out." kills it. Fall back to the active WebDAV account when one exists.
    const active = await getActiveWebDavAccount();
    return active === null ? null : { userId: active.userId, entry: active.entry };
  }

  const active = await getActiveWebDavAccount();
  return active === null ? null : { userId: active.userId, entry: active.entry };
}

function buildProfile(context: RequestContext): any {
  const { userId, entry } = context;
  const createdAt = entry.accountData.createdAt || new Date().toISOString();

  return {
    id: userId,
    name: entry.config.username,
    email: entry.config.username,
    emailVerified: true,
    premium: true,
    premiumFromOrganization: false,
    culture: "en-US",
    twoFactorEnabled: false,
    key: entry.accountData.encryptedUserKey,
    privateKey: entry.accountData.encryptedPrivateKey,
    securityStamp: "webdav",
    forcePasswordReset: false,
    usesKeyConnector: false,
    verifyDevices: false,
    avatarColor: "blue",
    creationDate: createdAt,
    organizations: [],
    organizationsNew: [],
    providers: [],
    providerOrganizations: [],
    accountKeys: {
      publicKeyEncryptionKeyPair: {
        publicKey: entry.accountData.publicKey,
        wrappedPrivateKey: entry.accountData.encryptedPrivateKey,
      },
    },
  };
}

function buildUserDecryption(context: RequestContext): any {
  const { entry } = context;
  // The wrapped user key in the vault document is bound to a specific salt (the lowercased vault
  // e-mail, normalised by master-password.service.ts:208 at encryption time). Reusing the raw
  // WebDAV username here is unsafe: if it differs from that e-mail in case or spelling, sync would
  // overwrite the correctly-derived MASTER_PASSWORD_UNLOCK_DATA with a mismatched salt, and every
  // unlock after a lock/sync would fail with "invalid password" (while a fresh login still works).
  // Prefer the salt persisted at login time; fall back to the lowercased e-mail for accounts saved
  // before the salt field existed.
  const salt =
    entry.config.salt ??
    (entry.config.username ?? "").trim().toLowerCase();
  return {
    masterPasswordUnlock: {
      salt,
      kdf: {
        kdfType: 0,
        iterations: entry.config.kdfIterations,
      },
      masterKeyEncryptedUserKey: entry.accountData.encryptedUserKey,
    },
  };
}

/**
 * CipherRequest serialises attachments as a {id: encryptedFileName} dictionary, but the sync
 * response parser (CipherResponse, cipher.response.ts:131-134) expects an array and calls .map()
 * on it. An imported cipher carrying the dictionary shape therefore throws a TypeError while
 * new SyncResponse() is being constructed, which aborts the whole sync before any cipher is
 * written to local state. Normalise both shapes into the array the parser expects.
 */
function normalizeAttachments(attachments: any): any[] | null {
  if (attachments == null) {
    return null;
  }
  if (Array.isArray(attachments)) {
    return attachments;
  }
  if (typeof attachments === "object") {
    return Object.entries(attachments).map(([id, fileName]) => ({
      id,
      fileName: fileName ?? null,
      url: null,
      key: null,
      size: null,
      sizeName: null,
    } as any));
  }
  return null;
}

function normalizeCipher(raw: any, existing?: any): any {
  const now = new Date().toISOString();
  const source = { ...(existing ?? {}), ...(raw ?? {}) };

  const cipher: any = {
    ...source,
    id: source.id ?? generateId(),
    organizationId: source.organizationId ?? null,
    folderId: source.folderId ? source.folderId : null,
    type: source.type ?? 1,
    name: source.name ?? null,
    notes: source.notes ?? null,
    favorite: source.favorite === true,
    edit: true,
    viewPassword: true,
    permissions: source.permissions ?? { delete: true, restore: true },
    organizationUseTotp: false,
    collectionIds: Array.isArray(source.collectionIds) ? source.collectionIds : [],
    revisionDate: now,
    creationDate: source.creationDate ?? now,
    deletedDate: source.deletedDate ?? null,
    archivedDate: source.archivedDate ?? null,
    reprompt: typeof source.reprompt === "number" ? source.reprompt : 0,
    login: source.login ?? null,
    card: source.card ?? null,
    identity: source.identity ?? null,
    secureNote: source.secureNote ?? null,
    sshKey: source.sshKey ?? null,
    bankAccount: source.bankAccount ?? null,
    driversLicense: source.driversLicense ?? null,
    passport: source.passport ?? null,
    fields: source.fields ?? null,
    attachments: normalizeAttachments(source.attachments),
    passwordHistory: source.passwordHistory ?? null,
    key: source.key ?? null,
    data: source.data ?? null,
  };

  // Sibling clients require every uri entry to carry the full shape; the client itself only sends
  // the address, so the remaining fields are filled in here.
  if (cipher.login != null && Array.isArray(cipher.login.uris)) {
    cipher.login.uris = cipher.login.uris.map((uri: any) => ({
      match: typeof uri?.match === "number" ? uri.match : null,
      uri: uri?.uri ?? null,
      uriChecksum: uri?.uriChecksum ?? null,
    }));
  }

  return cipher;
}

function normalizeFolder(raw: any, existing?: any): any {
  const source = { ...(existing ?? {}), ...(raw ?? {}) };
  return {
    id: source.id ?? generateId(),
    name: source.name ?? null,
    revisionDate: new Date().toISOString(),
  };
}

function indexById(items: any[]): Map<string, number> {
  const map = new Map<string, number>();
  items.forEach((item, index) => map.set(item?.id, index));
  return map;
}

function listResponse(items: unknown[]): Response {
  return jsonResponse({ data: items, continuationToken: null, object: "list" });
}

async function handleCipherRequest(
  request: Request,
  path: string,
  store: WebDavVaultStore,
): Promise<Response | null> {
  const method = request.method.toUpperCase();
  const segments = path.split("/").filter((s) => s !== "");

  if (method === "GET" && path === "/ciphers") {
    return await store.query((document) => listResponse(document.ciphers));
  }

  if (method === "GET" && segments.length === 2 && segments[0] === "ciphers") {
    const id = segments[1];
    return await store.query((document) => {
      const cipher = document.ciphers.find((c: any) => c?.id === id);
      return cipher === undefined ? emptyResponse(404) : jsonResponse(cipher);
    });
  }

  if (method === "PUT" && path === "/ciphers/delete") {
    const body = await readJsonBody(request);
    const ids: string[] = Array.isArray(body?.ids) ? body.ids : [];
    const now = new Date().toISOString();
    await store.update((document) => {
      for (const cipher of document.ciphers as any[]) {
        if (ids.includes(cipher?.id)) {
          cipher.deletedDate = now;
          cipher.revisionDate = now;
        }
      }
    });
    return emptyResponse(200);
  }

  if (method === "PUT" && path === "/ciphers/restore") {
    const body = await readJsonBody(request);
    const ids: string[] = Array.isArray(body?.ids) ? body.ids : [];
    const now = new Date().toISOString();
    await store.update((document) => {
      for (const cipher of document.ciphers as any[]) {
        if (ids.includes(cipher?.id)) {
          cipher.deletedDate = null;
          cipher.revisionDate = now;
        }
      }
    });
    return emptyResponse(200);
  }

  if (method === "PUT" && path === "/ciphers/move") {
    const body = await readJsonBody(request);
    const ids: string[] = Array.isArray(body?.ids) ? body.ids : [];
    const folderId: string | null = body?.folderId ? body.folderId : null;
    await store.update((document) => {
      for (const cipher of document.ciphers as any[]) {
        if (ids.includes(cipher?.id)) {
          cipher.folderId = folderId;
          cipher.revisionDate = new Date().toISOString();
        }
      }
    });
    return emptyResponse(200);
  }

  if (method === "PUT" && path === "/ciphers/purge") {
    const body = await readJsonBody(request);
    const ids: string[] = Array.isArray(body?.ids) ? body.ids : [];
    await store.update((document) => {
      document.ciphers = document.ciphers.filter((c: any) => !ids.includes(c?.id));
    });
    return emptyResponse(200);
  }

  if (
    method === "PUT" &&
    (path === "/ciphers/share" ||
      path === "/ciphers/bulk-collections" ||
      path === "/ciphers/archive" ||
      path === "/ciphers/unarchive")
  ) {
    // Collection sharing and archiving are not modelled in the WebDAV document; acknowledge them
    // so the client does not treat the operation as a failure.
    return emptyResponse(200);
  }

  // /ciphers/create and legacy POST /ciphers
  if (path === "/ciphers/create" || (method === "POST" && path === "/ciphers")) {
    const body = await readJsonBody(request);
    const cipher = normalizeCipher(body);
    await store.update((document) => {
      document.ciphers.push(cipher);
    });
    return jsonResponse(cipher);
  }

  // Bulk import (POST /ciphers/import, and the organization variant) is how the client persists an
  // original Bitwarden JSON export. The body carries already-encrypted ciphers/folders plus index
  // based folderRelationships ([cipherIndex, folderIndex]); the router must write them into the
  // WebDAV document, otherwise the client reports success while nothing is actually stored.
  if (method === "POST" && (path === "/ciphers/import" || path === "/ciphers/import-organization")) {
    const body = await readJsonBody(request);
    const incomingFolders: any[] = Array.isArray(body?.folders) ? body.folders : [];
    const incomingCiphers: any[] = Array.isArray(body?.ciphers) ? body.ciphers : [];
    const relationships: any[] = Array.isArray(body?.folderRelationships) ? body.folderRelationships : [];
    await store.update((document) => {
      // Write the imported folders first so their generated ids can be referenced by ciphers.
      const importedFolders: any[] = [];
      for (const rawFolder of incomingFolders) {
        const folder = normalizeFolder(rawFolder);
        document.folders.push(folder);
        importedFolders.push(folder);
      }

      // folderRelationships values are indices into the imported folders array (not ids) and keys
      // are indices into the imported ciphers array. Keep the first relationship per cipher.
      const cipherFolderIds = new Map<number, string | null>();
      for (const relation of relationships) {
        const key = relation?.key;
        if (!Number.isInteger(key) || key < 0 || key >= incomingCiphers.length) {
          continue;
        }
        if (cipherFolderIds.has(key)) {
          continue;
        }
        const folder = importedFolders[relation?.value];
        cipherFolderIds.set(key, folder?.id ?? null);
      }

      for (let i = 0; i < incomingCiphers.length; i++) {
        const cipher = normalizeCipher({
          ...incomingCiphers[i],
          folderId: cipherFolderIds.has(i) ? cipherFolderIds.get(i) : null,
        });
        document.ciphers.push(cipher);
      }
    });
    // postImportCiphers sends hasResponse=false, so an empty 200 is the expected acknowledgement.
    return emptyResponse(200);
  }

  // /ciphers/{id}/delete and /ciphers/{id}/restore
  if (segments.length === 3 && segments[0] === "ciphers" && method === "PUT") {
    const id = segments[1];
    const action = segments[2];
    if (action === "delete" || action === "restore") {
      const now = new Date().toISOString();
      return await store.update((document) => {
        const cipher = document.ciphers.find((c: any) => c?.id === id) as any;
        if (!cipher) {
          return emptyResponse(404);
        }
        if (action === "delete") {
          cipher.deletedDate = now;
        } else {
          cipher.deletedDate = null;
        }
        cipher.revisionDate = now;
        return emptyResponse(200);
      });
    }
    return emptyResponse(200);
  }

  if (segments.length === 2 && segments[0] === "ciphers" && method === "PUT") {
    const id = segments[1];
    const body = await readJsonBody(request);
    return await store.update((document) => {
      const map = indexById(document.ciphers);
      const index = map.get(id);
      const existing = index === undefined ? undefined : (document.ciphers[index] as any);
      const cipher = normalizeCipher({ ...body, id }, existing);
      if (index === undefined) {
        document.ciphers.push(cipher);
      } else {
        document.ciphers[index] = cipher;
      }
      return jsonResponse(cipher);
    });
  }

  if (segments.length === 2 && segments[0] === "ciphers" && method === "DELETE") {
    const id = segments[1];
    await store.update((document) => {
      document.ciphers = document.ciphers.filter((c: any) => c?.id !== id);
    });
    return emptyResponse(200);
  }

  return null;
}

async function handleFolderRequest(
  request: Request,
  path: string,
  store: WebDavVaultStore,
): Promise<Response | null> {
  const method = request.method.toUpperCase();
  const segments = path.split("/").filter((s) => s !== "");

  if (method === "GET" && path === "/folders") {
    return await store.query((document) => listResponse(document.folders));
  }

  if (method === "GET" && segments.length === 2 && segments[0] === "folders") {
    const id = segments[1];
    return await store.query((document) => {
      const folder = document.folders.find((f: any) => f?.id === id);
      return folder === undefined ? emptyResponse(404) : jsonResponse(folder);
    });
  }

  if (method === "POST" && path === "/folders") {
    const body = await readJsonBody(request);
    const folder = normalizeFolder(body);
    await store.update((document) => {
      document.folders.push(folder);
    });
    return jsonResponse(folder);
  }

  if (method === "PUT" && segments.length === 2) {
    const id = segments[1];
    const body = await readJsonBody(request);
    return await store.update((document) => {
      const map = indexById(document.folders);
      const index = map.get(id);
      const existing = index === undefined ? undefined : (document.folders[index] as any);
      const folder = normalizeFolder({ ...body, id }, existing);
      if (index === undefined) {
        document.folders.push(folder);
      } else {
        document.folders[index] = folder;
      }
      return jsonResponse(folder);
    });
  }

  if (method === "DELETE" && path === "/folders/all") {
    await store.update((document) => {
      document.folders = [];
    });
    return emptyResponse(200);
  }

  if (method === "DELETE" && path === "/folders") {
    const body = await readJsonBody(request);
    const ids: string[] = Array.isArray(body?.ids) ? body.ids : [];
    await store.update((document) => {
      document.folders = document.folders.filter((f: any) => !ids.includes(f?.id));
    });
    return emptyResponse(200);
  }

  if (method === "DELETE" && segments.length === 2) {
    const id = segments[1];
    await store.update((document) => {
      document.folders = document.folders.filter((f: any) => f?.id !== id);
    });
    return emptyResponse(200);
  }

  return null;
}

async function buildSyncResponse(
  context: RequestContext,
  store: WebDavVaultStore,
): Promise<Response> {
  const document: WebDavVaultDocument = await store.read();
  // Ciphers imported before this fix carry attachments as a {id: fileName} dictionary (the
  // CipherRequest wire shape). The sync parser calls .map() on attachments, so normalise that
  // single field on read as well; leave every other field (especially revisionDate) untouched to
  // avoid turning an incremental sync into a full one.
  const ciphers = document.ciphers.map((cipher: any) => ({
    ...cipher,
    attachments: normalizeAttachments(cipher?.attachments),
  }));
  return jsonResponse({
    profile: buildProfile(context),
    folders: document.folders,
    collections: [],
    ciphers,
    domains: null,
    policies: [],
    policiesNew: [],
    sends: [],
    userDecryption: buildUserDecryption(context),
  });
}

/** The identity token endpoint response, used for the refresh-token round trip. */
function buildTokenResponse(context: RequestContext): Response {
  const accessToken = createWebDavAccessToken(context.userId, context.entry.config.username);
  return jsonResponse({
    access_token: accessToken,
    expires_in: 3600,
    token_type: "Bearer",
    refresh_token: "webdav-refresh-token",
    Key: context.entry.accountData.encryptedUserKey,
    PrivateKey: context.entry.accountData.encryptedPrivateKey,
    Kdf: 0,
    KdfIterations: context.entry.config.kdfIterations,
  });
}

/**
 * Attempts to answer a request from WebDAV.
 *
 * Returns `null` when the request does not belong to a WebDAV account, in which case the caller
 * must forward it to the real network stack.
 */
async function tryHandleWebDavRequestInternal(
  request: Request,
  originalFetch: typeof fetch,
): Promise<Response | null> {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return null;
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return null;
  }

  // Performance: resolveContext() awaits chrome.storage.local and JSON-parses the whole account
  // map (including encrypted keys). Every fetch on every page goes through this router — icons,
  // update checks, third-party traffic, the vault document GET — so calling it before the cheap
  // URL check used to read localStorage for every single request. Pre-filter on the path segment
  // first: Bitwarden api/identity calls always end in "/api/..." or "/identity/..." (optionally
  // under a self-hosted base path such as /dav/bw). Requests without either segment can never be
  // modelled by this router, so bail out without touching storage.
  const pathSegments = url.pathname.split("/").filter((segment) => segment !== "");
  if (!pathSegments.includes("api") && !pathSegments.includes("identity")) {
    return null;
  }

  const context = await resolveContext(request);
  if (context === null) {
    return null;
  }

  // Only the api surfaces of the Bitwarden client are modelled here. Every other destination (the
  // icon services, update checks, third party traffic, and the vault document GET itself) must
  // reach the real network stack.
  //
  // A self-hosted WebDAV server may live under a path prefix (e.g. 坚果云 at
  // https://dav.jianguoyun.com/dav/bw). The client derives its api urls from the configured base,
  // so they look like /dav/bw/api/sync rather than /api/sync. Deriving the expected prefix from the
  // account's own serverUrl handles both the prefixed and root-mounted cases without intercepting
  // unrelated traffic that merely happens to contain an "api" segment.
  let serverBasePath = "";
  try {
    serverBasePath = new URL(context.entry.config.serverUrl).pathname.replace(/\/+$/, "");
  } catch {
    serverBasePath = "";
  }
  const apiRoot = `${serverBasePath}/api`;
  const identityRoot = `${serverBasePath}/identity`;
  const underApi = url.pathname === apiRoot || url.pathname.startsWith(`${apiRoot}/`);
  const underIdentity =
    url.pathname === identityRoot || url.pathname.startsWith(`${identityRoot}/`);
  if (!underApi && !underIdentity) {
    return null;
  }

  // NOTE: do NOT skip interception for requests whose URL starts with the WebDAV server URL.
  // The self-hosted environment points its api/identity base at that same server, so those requests
  // would otherwise escape to the real WebDAV server and fail. The check above already keeps the
  // vault-document GET (which is not under the api/identity prefix) on the real network stack.

  const store = createWebDavVaultStore(context.entry.config, originalFetch);

  // Strip the configured base path plus the api/identity segment before matching: this router models
  // the api surface itself, not the base paths the client prefixes onto it. When the pathname is
  // exactly the api root (the config request), the remaining segment list is empty → "/".
  const matchedRoot = underApi ? apiRoot : identityRoot;
  const rest = url.pathname.slice(matchedRoot.length).replace(/^\/+/, "");
  const rawSegments = rest.split("/").filter((segment) => segment !== "");
  const path = rawSegments.length === 0 ? "/" : "/" + rawSegments.join("/");

  if (path === "/connect/token") {
    return buildTokenResponse(context);
  }

  if (path === "/sync") {
    return await buildSyncResponse(context, store);
  }

  if (path === "/accounts/revision-date") {
    // Always staler than the last sync, which forces a full re-read of the document (same trick as
    // the Android client).
    return jsonResponse(Date.now());
  }

  if (path === "/accounts/profile") {
    return jsonResponse(buildProfile(context));
  }

  if (path === "/config") {
    // A WebDAV account has no server configuration endpoint; an empty object keeps the client from
    // waiting on a request that can never be answered.
    return jsonResponse({});
  }

  const cipherResponse = await handleCipherRequest(request, path, store);
  if (cipherResponse !== null) {
    return cipherResponse;
  }

  const folderResponse = await handleFolderRequest(request, path, store);
  if (folderResponse !== null) {
    return folderResponse;
  }

  // Anything else must not leave the machine. Empty list responses keep collection style endpoints
  // (sends, organizations, …) functional without a server.
  const method = request.method.toUpperCase();
  if (method === "GET") {
    return listResponse([]);
  }
  return emptyResponse(200);
}

export async function tryHandleWebDavRequest(
  request: Request,
  originalFetch: typeof fetch,
): Promise<Response | null> {
  const response = await tryHandleWebDavRequestInternal(request, originalFetch);
  if (response !== null) {
    // The wasm http client (reqwest) parses the final response url. A synthesised Response reports
    // an empty url, which makes every wasm request fail with "url parse", so the request url is
    // exposed here.
    try {
      Object.defineProperty(response, "url", { value: request.url, configurable: true });
      Object.defineProperty(response, "redirected", { value: false, configurable: true });
    } catch {
      // The plain Response is still usable; it just does not carry the request url.
    }
  }
  return response;
}
