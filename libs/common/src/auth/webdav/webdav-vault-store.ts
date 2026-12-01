import { WebDavConfig, WebDavVaultDocument, emptyVaultDocument } from "./webdav.types";

/**
 * Reads and writes the single WebDAV vault document.
 *
 * The layout mirrors the Android client: one JSON file named `bitwarden-vault.json` inside the
 * configured WebDAV directory, protected with HTTP basic authentication. All bitwarden field
 * payloads are stored verbatim (still encrypted), so TOTP secrets and passkeys survive the round
 * trip without this layer having to understand them.
 */

const VAULT_DOCUMENT_NAME = "bitwarden-vault.json";
const REQUEST_TIMEOUT_MS = 30_000;

/** Serialises read-modify-write cycles per document url, mirroring Android's Mutex. */
const documentLocks = new Map<string, Promise<unknown>>();

function toBase64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function isVaultDocument(value: unknown): value is WebDavVaultDocument {
  if (value === null || typeof value !== "object") {
    return false;
  }
  const candidate = value as Partial<WebDavVaultDocument>;
  // The document is shared with the Android client and older writers, which only persist the keys
  // they actually touched. A missing folder list therefore means "no folders", not "not a vault".
  const folders = (candidate as { folders?: unknown }).folders;
  if (folders !== undefined && !Array.isArray(folders)) {
    return false;
  }
  return Array.isArray(candidate.ciphers);
}

/**
 * Resolves the effective fetch implementation.
 *
 * The interceptor stores the original `fetch` on the global object so that requests issued by this
 * store never re-enter the interceptor (which would recurse forever).
 */
function resolveFetch(): typeof fetch {
  const scope = globalThis as any;
  const candidate = scope.__bitwardenWebDavOriginalFetch ?? scope.fetch.bind(scope);
  return candidate as typeof fetch;
}

async function withTimeout<T>(work: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await work(controller.signal);
  } finally {
    clearTimeout(timer);
  }
}

export class WebDavVaultStore {
  private readonly documentUrl: string;
  private readonly authorization: string;
  private readonly fetchImpl: typeof fetch;

  constructor(
    config: WebDavConfig,
    fetchImpl?: typeof fetch,
  ) {
    this.documentUrl = `${config.serverUrl.replace(/\/+$/, "")}/${VAULT_DOCUMENT_NAME}`;
    this.authorization = `Basic ${toBase64(`${config.username}:${config.password}`)}`;
    this.fetchImpl = fetchImpl ?? resolveFetch();
  }

  /** The absolute url of the vault document. */
  get url(): string {
    return this.documentUrl;
  }

  /** Reads the vault document, treating a missing file as an empty vault. */
  async read(): Promise<WebDavVaultDocument> {
    return await withTimeout(async (signal) => {
      const response = await this.fetchImpl(this.documentUrl, {
        method: "GET",
        headers: {
          Authorization: this.authorization,
          Accept: "application/json",
        },
        signal,
      });

      if (response.status === 404) {
        return emptyVaultDocument();
      }

      if (!response.ok) {
        throw new Error(
          `WebDAV vault document could not be read (${response.status} ${response.statusText})`,
        );
      }

      const text = await response.text();
      if (text.trim() === "") {
        return emptyVaultDocument();
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error("WebDAV vault document is not valid JSON");
      }

      if (!isVaultDocument(parsed)) {
        return emptyVaultDocument();
      }

      return {
        folders: parsed.folders ?? [],
        ciphers: parsed.ciphers,
        account: parsed.account ?? null,
      };
    });
  }

  /** Writes the vault document back to the server. */
  async write(document: WebDavVaultDocument): Promise<void> {
    await withTimeout(async (signal) => {
      const response = await this.fetchImpl(this.documentUrl, {
        method: "PUT",
        headers: {
          Authorization: this.authorization,
          "Content-Type": "application/json; charset=utf-8",
        },
        body: JSON.stringify({
          folders: document.folders,
          ciphers: document.ciphers,
          account: document.account ?? null,
        }),
        signal,
      });

      if (!response.ok) {
        throw new Error(
          `WebDAV vault document could not be written (${response.status} ${response.statusText})`,
        );
      }
    });
  }

  /**
   * Applies a synchronous mutation to the document and persists the result atomically with respect
   * to other requests targeting the same document.
   */
  async update<T>(mutate: (document: WebDavVaultDocument) => T): Promise<T> {
    const previous = documentLocks.get(this.documentUrl) ?? Promise.resolve();
    const current = previous
      .catch((): void => {})
      .then(async () => {
        const document = await this.read();
        const result = mutate(document);
        await this.write(document);
        return result;
      });

    documentLocks.set(
      this.documentUrl,
      current.catch((): void => {}),
    );

    try {
      return await current;
    } finally {
      if (documentLocks.get(this.documentUrl) === current) {
        documentLocks.delete(this.documentUrl);
      }
    }
  }

  /** Reads the document and returns a derived value without writing it back. */
  async query<T>(select: (document: WebDavVaultDocument) => T): Promise<T> {
    return select(await this.read());
  }
}

/** Creates a store for the given configuration. */
export function createWebDavVaultStore(config: WebDavConfig, fetchImpl?: typeof fetch): WebDavVaultStore {
  return new WebDavVaultStore(config, fetchImpl);
}

/** Builds the document url for a server url, exposed for diagnostics and tests. */
export function webDavVaultUrl(serverUrl: string): string {
  return `${serverUrl.replace(/\/+$/, "")}/${VAULT_DOCUMENT_NAME}`;
}
