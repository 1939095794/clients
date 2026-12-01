import { WebDavAccountEntry, WebDavPendingConfig } from "./webdav.types";

/**
 * Persistence for WebDAV account configuration.
 *
 * The configuration has to be reachable from every extension context (popup, options, background
 * service worker), so `chrome.storage.local` is preferred when available. Plain web pages and unit
 * tests fall back to `localStorage`, and finally to an in-memory map.
 */

const ACCOUNTS_KEY = "__bitwarden_webdav_accounts";
const ACTIVE_USER_KEY = "__bitwarden_webdav_active_user";
const PENDING_CONFIG_KEY = "__bitwarden_webdav_pending";

type AccountsMap = Record<string, WebDavAccountEntry>;

const memory = new Map<string, unknown>();

interface StorageBackend {
  get<T>(key: string): Promise<T | undefined>;
  set(key: string, value: unknown): Promise<void>;
}

function getChromeStorage(): any | undefined {
  const chromeApi = (globalThis as any).chrome;
  if (chromeApi?.storage?.local) {
    return chromeApi.storage.local;
  }
  const browserApi = (globalThis as any).browser;
  if (browserApi?.storage?.local) {
    return browserApi.storage.local;
  }
  return undefined;
}

function createChromeBackend(store: any): StorageBackend {
  return {
    get<T>(key: string): Promise<T | undefined> {
      return new Promise((resolve) => {
        try {
          store.get([key], (result: Record<string, unknown>) => {
            resolve(result?.[key] as T | undefined);
          });
        } catch {
          resolve(undefined);
        }
      });
    },
    set(key: string, value: unknown): Promise<void> {
      return new Promise((resolve) => {
        try {
          store.set({ [key]: value }, () => resolve());
        } catch {
          resolve();
        }
      });
    },
  };
}

function createLocalStorageBackend(store: Storage): StorageBackend {
  return {
    async get<T>(key: string): Promise<T | undefined> {
      try {
        const raw = store.getItem(key);
        return raw === null ? undefined : (JSON.parse(raw) as T);
      } catch {
        return undefined;
      }
    },
    async set(key: string, value: unknown): Promise<void> {
      try {
        store.setItem(key, JSON.stringify(value));
      } catch {
        // Quota or serialization problems are not fatal for the login flow.
      }
    },
  };
}

function createMemoryBackend(): StorageBackend {
  return {
    async get<T>(key: string): Promise<T | undefined> {
      return memory.get(key) as T | undefined;
    },
    async set(key: string, value: unknown): Promise<void> {
      memory.set(key, value);
    },
  };
}

function getBackend(): StorageBackend {
  const chromeStorage = getChromeStorage();
  if (chromeStorage) {
    return createChromeBackend(chromeStorage);
  }

  const local = (globalThis as any).localStorage as Storage | undefined;
  if (local && typeof local.getItem === "function") {
    return createLocalStorageBackend(local);
  }

  return createMemoryBackend();
}

/**
 * Reads the WebDAV server configured on the self-hosted environment screen, if any.
 *
 * The configuration is intentionally stored without a user id: it describes the server the client
 * talks to, not an account. Both the login and the sign-up screen use it to decide whether they
 * should talk to WebDAV instead of the Bitwarden servers.
 */
export async function getPendingWebDavConfig(): Promise<WebDavPendingConfig | null> {
  const config = await getBackend().get<WebDavPendingConfig>(PENDING_CONFIG_KEY);
  return config ?? null;
}

/** Stores (or replaces) the WebDAV server configured on the self-hosted environment screen. */
export async function savePendingWebDavConfig(config: WebDavPendingConfig): Promise<void> {
  await getBackend().set(PENDING_CONFIG_KEY, config);
}

/** Forgets the configured WebDAV server so that the client talks to Bitwarden again. */
export async function clearPendingWebDavConfig(): Promise<void> {
  await getBackend().set(PENDING_CONFIG_KEY, null);
}

/** Reads every stored WebDAV account. */
export async function readWebDavAccounts(): Promise<AccountsMap> {
  const accounts = await getBackend().get<AccountsMap>(ACCOUNTS_KEY);
  return accounts ?? {};
}

async function writeWebDavAccounts(accounts: AccountsMap): Promise<void> {
  await getBackend().set(ACCOUNTS_KEY, accounts);
}

/** Returns the stored entry for a user id, if any. */
export async function getWebDavAccount(userId: string): Promise<WebDavAccountEntry | null> {
  const accounts = await readWebDavAccounts();
  return accounts[userId] ?? null;
}

/** Creates or replaces the stored entry for a user id. */
export async function saveWebDavAccount(
  userId: string,
  entry: WebDavAccountEntry,
): Promise<void> {
  const accounts = await readWebDavAccounts();
  accounts[userId] = entry;
  await writeWebDavAccounts(accounts);
}

/** Removes a stored WebDAV account. */
export async function removeWebDavAccount(userId: string): Promise<void> {
  const accounts = await readWebDavAccounts();
  if (accounts[userId] === undefined) {
    return;
  }
  delete accounts[userId];
  await writeWebDavAccounts(accounts);
}

/** The user id of the WebDAV account currently driving the api layer, if any. */
export async function getActiveWebDavUserId(): Promise<string | null> {
  const userId = await getBackend().get<string>(ACTIVE_USER_KEY);
  return userId ?? null;
}

/** Marks a user id as the one whose requests are served from WebDAV. */
export async function setActiveWebDavUserId(userId: string | null): Promise<void> {
  await getBackend().set(ACTIVE_USER_KEY, userId);
}

/** Convenience lookup used by the api router when a request carries no bearer token. */
export async function getActiveWebDavAccount(): Promise<{
  userId: string;
  entry: WebDavAccountEntry;
} | null> {
  const userId = await getActiveWebDavUserId();
  if (userId === null) {
    return null;
  }
  const entry = await getWebDavAccount(userId);
  return entry === null ? null : { userId, entry };
}

/** True when the given user id belongs to a WebDAV account. */
export async function isWebDavUser(userId: string | null | undefined): Promise<boolean> {
  if (!userId) {
    return false;
  }
  return (await getWebDavAccount(userId)) !== null;
}
