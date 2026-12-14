/**
 * Types shared by the WebDAV login flow and the WebDAV backed vault store.
 *
 * The on-the-wire format matches the Android client: a single JSON document
 * (`bitwarden-vault.json`) sitting next to the configured WebDAV directory,
 * shaped like `{ "folders": [...], "ciphers": [...] }` where the entries are
 * the regular Bitwarden server response objects (still encrypted).
 */

/** Connection settings for a WebDAV account. */
export interface WebDavConfig {
  /** Base url of the WebDAV directory, e.g. `https://dav.example.com/vault`. */
  serverUrl: string;
  /** WebDAV username, also used as the vault email / login name. */
  username: string;
  /** WebDAV password. */
  password: string;
  /** PBKDF2 iterations used to derive the local master key. */
  kdfIterations: number;
  /**
   * Master-key derivation salt (the lowercased vault e-mail), persisted at login time.
   *
   * The sync response's `userDecryption` must reuse exactly this salt: the wrapped user key in the
   * vault document was encrypted with the lowercased e-mail, so if sync were to rebuild the salt from
   * the raw WebDAV username (which may differ from the e-mail in case or spelling) the master key no
   * longer matches the ciphertext and every unlock after a lock/sync fails with "invalid password".
   * Optional for backwards compatibility with accounts saved before this field existed.
   */
  salt?: string;
}

/**
 * Cryptographic material for a WebDAV account.
 *
 * `encryptedUserKey` is the user key wrapped with the master key and is persisted inside the
 * WebDAV document, exactly like the encrypted user key a Bitwarden server keeps for an account.
 * Without it every login would mint a brand new user key and previously stored ciphers would be
 * undecryptable. The remainder (public key, wrapped private key) is cached locally as well.
 */
export interface WebDavAccountData {
  /** Base64 encoded (SPKI) RSA public key of the account key pair. */
  publicKey: string;
  /** EncString of the account private key, wrapped with the user key. */
  encryptedPrivateKey: string;
  /** EncString of the user key, wrapped with the master key. */
  encryptedUserKey: string;
  /** PBKDF2 iterations used when the material above was created. */
  kdfIterations: number;
  /** ISO timestamp of the first login, reused as the profile creation date. */
  createdAt: string;
}

/**
 * Connection settings of a WebDAV server that was configured on the self-hosted environment screen
 * but not logged into yet.
 *
 * A pending configuration only marks "this client talks to that WebDAV server"; the account itself
 * is created by the regular sign-up screen and unlocked by the regular login screen, exactly like
 * the Android client does it.
 */
export interface WebDavPendingConfig {
  /** Base url of the WebDAV directory. */
  serverUrl: string;
  /** WebDAV username used for HTTP basic authentication. */
  username: string;
  /** WebDAV password used for HTTP basic authentication. */
  password: string;
}

/** A stored WebDAV account: connection settings plus the local key material. */
export interface WebDavAccountEntry {
  config: WebDavConfig;
  accountData: WebDavAccountData;
}

/** The single document persisted on the WebDAV server. */
export interface WebDavVaultDocument {
  folders: unknown[];
  ciphers: unknown[];
  /**
   * Account key material, stored on the server so that a second login (or another device) can
   * unwrap the user key with the master key instead of generating a new one.
   */
  account?: WebDavAccountData | null;
}

/** An empty vault document. */
export function emptyVaultDocument(): WebDavVaultDocument {
  return { folders: [], ciphers: [], account: null };
}
