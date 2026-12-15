import { Injectable } from "@angular/core";
import { firstValueFrom } from "rxjs";

import {
  InternalUserDecryptionOptionsServiceAbstraction,
  UserDecryptionOptions,
} from "@bitwarden/auth/common";
import { KdfConfigService } from "@bitwarden/key-management";
// eslint-disable-next-line no-restricted-imports
import { LegacyCompatKeyService, PBKDF2KdfConfig } from "@bitwarden/legacy-crypto";
import { UnlockService } from "@bitwarden/unlock";

import { InternalOrganizationServiceAbstraction } from "../../admin-console/abstractions/organization/organization.service.abstraction";
import { AccountService } from "../../auth/abstractions/account.service";
import { TokenService } from "../../auth/abstractions/token.service";
import { BillingAccountProfileStateService } from "../../billing/abstractions/account/billing-account-profile-state.service";
import { AccountCryptographicStateService } from "../../key-management/account-cryptography/account-cryptographic-state.service";
import { KeyConnectorService } from "../../key-management/key-connector/abstractions/key-connector.service";
import { InternalMasterPasswordServiceAbstraction } from "../../key-management/master-password/abstractions/master-password.service.abstraction";
import {
  MasterKeyWrappedUserKey,
  MasterPasswordSalt,
  MasterPasswordUnlockData,
} from "../../key-management/master-password/types/master-password.types";
import {
  VaultTimeoutAction,
  VaultTimeoutSettingsService,
} from "../../key-management/vault-timeout";
import { EnvironmentService } from "../../platform/abstractions/environment.service";
import { LogService } from "../../platform/abstractions/log.service";
import { MessagingService } from "../../platform/abstractions/messaging.service";
import { SyncService } from "../../platform/sync/sync.service";
import { UserId } from "../../types/guid";
import { MasterKey } from "../../types/key";
import { rememberWebDavAuthorization } from "./webdav-auth-cache";
import { webDavUserId } from "./webdav-md5";
import {
  getPendingWebDavConfig,
  saveWebDavAccount,
  setActiveWebDavUserId,
  removeWebDavAccount,
} from "./webdav-storage";
import { createWebDavAccessToken } from "./webdav-token";
import { WebDavVaultStore, createWebDavVaultStore } from "./webdav-vault-store";
import { WebDavAccountData } from "./webdav.types";

/** Refresh token value used by the WebDAV account; purely local, never validated by a server. */
export const WEBDAV_REFRESH_TOKEN = "webdav-refresh-token";

/**
 * Token the sign-up flow receives instead of a real e-mail verification token.
 *
 * A WebDAV account has no mail server behind it, so the "verify your e-mail" step is skipped and the
 * regular sign-up screen jumps straight to the master password entry, exactly like the Android
 * client does with its local verification token.
 */
export const WEB_DAV_LOCAL_VERIFICATION_TOKEN = "webdav-local-verification-token";

/** Credentials collected by the dedicated WebDAV login form. */
export interface WebDavLoginCredentials {
  serverUrl: string;
  username: string;
  password: string;
}

/** The three WebDAV coordinates used to reach a vault document. */
export interface WebDavConnection {
  serverUrl: string;
  username: string;
  password: string;
}

/** Normalizes a user supplied WebDAV server url (trimmed, without trailing slashes). */
export function normalizeWebDavServerUrl(value: string): string {
  return (value ?? "").trim().replace(/\/+$/, "");
}

/**
 * Logs a user into a purely local account whose vault lives in a WebDAV document.
 *
 * Everything that would normally be produced by the Bitwarden identity/registration endpoints is
 * generated locally: the user id (uuid v3 over the WebDAV coordinates, identical to the Android
 * client), the master key, the user key, the RSA key pair and the account cryptographic state.
 * Only the resulting configuration and key material is persisted locally; the vault itself is
 * never written to local storage.
 *
 * Three entry points share the same machinery:
 *
 * - `login`: the dedicated WebDAV form, where the WebDAV username doubles as the vault email.
 * - `loginWithPendingConfig`: the regular login screen once a server was connected on the
 *   self-hosted environment screen. The e-mail typed by the user is the key derivation salt, which
 *   is what the Android client does as well.
 * - `registerWithPendingConfig`: the regular sign-up screen, which writes the freshly created
 *   account key material into the WebDAV document instead of a Bitwarden server.
 */
@Injectable({ providedIn: "root" })
export class WebDavLoginService {
  /** PBKDF2 iterations used for locally derived WebDAV accounts. */
  static readonly DEFAULT_KDF_ITERATIONS = 600_000;

  constructor(
    private accountService: AccountService,
    private environmentService: EnvironmentService,
    private tokenService: TokenService,
    private kdfConfigService: KdfConfigService,
    private masterPasswordService: InternalMasterPasswordServiceAbstraction,
    private userDecryptionOptionsService: InternalUserDecryptionOptionsServiceAbstraction,
    private billingAccountProfileStateService: BillingAccountProfileStateService,
    private accountCryptographicStateService: AccountCryptographicStateService,
    private organizationService: InternalOrganizationServiceAbstraction,
    private keyConnectorService: KeyConnectorService,
    private vaultTimeoutSettingsService: VaultTimeoutSettingsService,
    private legacyCompatKeyService: LegacyCompatKeyService,
    private unlockService: UnlockService,
    private syncService: SyncService,
    private messagingService: MessagingService,
    private logService: LogService,
  ) {}

  /**
   * Performs a complete WebDAV login from the dedicated form, where the WebDAV username is also the
   * address of the account.
   */
  async login(credentials: WebDavLoginCredentials): Promise<UserId> {
    const serverUrl = normalizeWebDavServerUrl(credentials.serverUrl);
    const username = (credentials.username ?? "").trim();
    const password = credentials.password ?? "";
    this.assertConnection({ serverUrl, username, password });

    return await this.completeLogin({
      serverUrl,
      webDavUsername: username,
      webDavPassword: password,
      email: username,
      masterPassword: password,
    });
  }

  /**
   * Logs into the WebDAV account using the credentials entered on the regular login screen.
   *
   * The WebDAV server coordinates come from the self-hosted environment screen and never change per
   * account; the e-mail is only used as the master key salt (matching the Android client) and the
   * password is the master password that unwraps the user key kept in the vault document.
   */
  async loginWithPendingConfig(email: string, masterPassword: string): Promise<UserId> {
    const normalizedEmail = (email ?? "").trim();
    if (normalizedEmail === "") {
      throw new Error("An e-mail address is required.");
    }
    if ((masterPassword ?? "") === "") {
      throw new Error("The master password is required.");
    }

    const pending = await getPendingWebDavConfig();
    if (pending === null) {
      throw new Error(
        "Connect a WebDAV server on the self-hosted environment screen before logging in.",
      );
    }

    const serverUrl = normalizeWebDavServerUrl(pending.serverUrl);
    const username = (pending.username ?? "").trim();
    const password = pending.password ?? "";
    this.assertConnection({ serverUrl, username, password });

    return await this.completeLogin({
      serverUrl,
      webDavUsername: username,
      webDavPassword: password,
      email: normalizedEmail,
      masterPassword,
    });
  }

  /**
   * Creates the account for a WebDAV server connected on the self-hosted environment screen.
   *
   * This is what the sign-up screen calls instead of the Bitwarden registration endpoint: the key
   * material that endpoint would have produced is generated locally and stored inside the vault
   * document, so any client (including the Android app) can unlock the same vault afterwards. The
   * account is then logged in through the very same path a later login uses.
   */
  async registerWithPendingConfig(email: string, masterPassword: string): Promise<UserId> {
    const normalizedEmail = (email ?? "").trim();
    if (normalizedEmail === "") {
      throw new Error("An e-mail address is required.");
    }
    if ((masterPassword ?? "") === "") {
      throw new Error("A master password is required.");
    }

    const pending = await getPendingWebDavConfig();
    if (pending === null) {
      throw new Error(
        "Connect a WebDAV server on the self-hosted environment screen before creating an account.",
      );
    }

    const serverUrl = normalizeWebDavServerUrl(pending.serverUrl);
    const username = (pending.username ?? "").trim();
    const password = pending.password ?? "";
    this.assertConnection({ serverUrl, username, password });

    const kdf = new PBKDF2KdfConfig(WebDavLoginService.DEFAULT_KDF_ITERATIONS);
    const salt = this.toSalt(normalizedEmail);
    const store = createWebDavVaultStore({
      serverUrl,
      username,
      password,
      kdfIterations: WebDavLoginService.DEFAULT_KDF_ITERATIONS,
    });

    const existing = await store.read();
    if (existing.account != null && existing.account.encryptedUserKey != null) {
      throw new Error("This WebDAV server already holds an account. Log in instead.");
    }

    const masterKey = await this.legacyCompatKeyService.makeMasterKey(masterPassword, salt, kdf);
    // makeUserKey also wraps the key, but that legacy wrapping is not what the SDK (or the Android
    // client) unwraps from a master password unlock, so only the user key is kept here.
    const [userKey] = await this.legacyCompatKeyService.makeUserKey(masterKey);
    const [publicKey, encryptedPrivateKey] =
      await this.legacyCompatKeyService.makeKeyPair(userKey);
    const unlockData = await this.masterPasswordService.makeMasterPasswordUnlockData(
      masterPassword,
      kdf,
      salt,
      userKey,
    );

    const newEncryptedPrivateKey = encryptedPrivateKey.encryptedString;
    if (newEncryptedPrivateKey == null) {
      throw new Error("Failed to derive the WebDAV account keys.");
    }

    const created: WebDavAccountData = {
      publicKey,
      encryptedPrivateKey: newEncryptedPrivateKey,
      encryptedUserKey: unlockData.masterKeyWrappedUserKey,
      kdfIterations: WebDavLoginService.DEFAULT_KDF_ITERATIONS,
      createdAt: new Date().toISOString(),
    };

    await store.update((document) => {
      document.account = created;
    });

    return await this.loginWithPendingConfig(normalizedEmail, masterPassword);
  }

  /**
   * Verifies that the given coordinates reach a readable vault document.
   *
   * Used by the self-hosted environment screen so a typo is reported before the user leaves the
   * screen, instead of failing later at login time.
   */
  async testConnection(connection: WebDavConnection): Promise<void> {
    const serverUrl = normalizeWebDavServerUrl(connection.serverUrl);
    const username = (connection.username ?? "").trim();
    const password = connection.password ?? "";
    this.assertConnection({ serverUrl, username, password });

    const store = createWebDavVaultStore({
      serverUrl,
      username,
      password,
      kdfIterations: WebDavLoginService.DEFAULT_KDF_ITERATIONS,
    });
    await store.read();
  }

  /** Removes the locally stored WebDAV credentials and key material for a user. */
  async forget(userId: UserId): Promise<void> {
    await removeWebDavAccount(userId);
  }

  /** Shared half of every login path: resolves the key material and initializes the account. */
  private async completeLogin(params: {
    serverUrl: string;
    webDavUsername: string;
    webDavPassword: string;
    email: string;
    masterPassword: string;
  }): Promise<UserId> {
    const { serverUrl, webDavUsername, webDavPassword, email, masterPassword } = params;

    const userId = webDavUserId(serverUrl, webDavUsername) as UserId;
    const kdf = new PBKDF2KdfConfig(WebDavLoginService.DEFAULT_KDF_ITERATIONS);
    // The e-mail is the key derivation salt, exactly like the Android client derives it. The SDK's
    // makeMasterPasswordUnlockData / unwrap routines always lowercase+trim the salt internally
    // (master-password.service.ts:208), so the ciphertext is bound to the LOWERCASED address. We must
    // derive with the same normalized value here, otherwise the stored salt and the ciphertext
    // disagree and every unlock after a lock/sync fails with "invalid password". Persist the salt so
    // that the sync response's userDecryption can reuse it verbatim.
    const salt = this.toSalt(email);

    // Derive the master key, then resolve the account key material. This mirrors what the
    // registration endpoint would have produced for a regular account, except that the user key is
    // kept on the WebDAV server so that a later login can unwrap it instead of minting a new one.
    const masterKey = await this.legacyCompatKeyService.makeMasterKey(masterPassword, salt, kdf);
    const store = createWebDavVaultStore({
      serverUrl,
      username: webDavUsername,
      password: webDavPassword,
      kdfIterations: WebDavLoginService.DEFAULT_KDF_ITERATIONS,
    });

    // The coordinates are correct by now; remember them so that later requests to this origin do
    // not trigger the browser's own basic-auth dialog.
    rememberWebDavAuthorization(serverUrl, webDavUsername, webDavPassword);

    const vaultDocument = await store.read();
    if (vaultDocument.account == null || vaultDocument.account.encryptedUserKey == null) {
      throw new Error("This WebDAV server does not hold an account yet. Create one first.");
    }

    const { accountData, unlockData } = await this.resolveAccountData(
      vaultDocument.account,
      masterKey,
      store,
      masterPassword,
      kdf,
      salt,
    );
    const encryptedPrivateKeyString = accountData.encryptedPrivateKey;

    // Connection settings and account key material are cached locally next to the account; the only
    // part that must also live on the server is the wrapped user key inside the vault document.
    await saveWebDavAccount(userId, {
      config: {
        serverUrl,
        username: webDavUsername,
        password: webDavPassword,
        kdfIterations: WebDavLoginService.DEFAULT_KDF_ITERATIONS,
        // Persist the exact salt the user key was wrapped with, so the sync response can reuse it.
        salt,
      },
      accountData,
    });
    await setActiveWebDavUserId(userId);

    // The following mirrors LoginStrategy.saveAccountInformation, but without contacting a server.
    await this.accountService.addAccount(userId, {
      name: email,
      email,
      emailVerified: true,
      creationDate: new Date(),
    });

    await this.environmentService.seedUserEnvironment(userId);
    await this.accountService.switchAccount(userId);

    // A WebDAV account never belongs to an organization and never uses a key connector, but the
    // state streams that the route guards await only emit once these values exist. Initialize them
    // the way a regular sync would, otherwise the guards wait forever and the popup never leaves the
    // login form.
    await this.organizationService.replace({}, userId);
    await this.keyConnectorService.setUsesKeyConnector(false, userId);

    const userDecryptionOptions = new UserDecryptionOptions();
    userDecryptionOptions.hasMasterPassword = true;
    await this.userDecryptionOptionsService.setUserDecryptionOptionsById(
      userId,
      userDecryptionOptions,
    );

    await this.masterPasswordService.setMasterPasswordUnlockData(unlockData, userId);

    const vaultTimeoutAction = (await firstValueFrom(
      this.vaultTimeoutSettingsService.getVaultTimeoutActionByUserId$(userId),
    )) as VaultTimeoutAction;
    const vaultTimeout = await firstValueFrom(
      this.vaultTimeoutSettingsService.getVaultTimeoutByUserId$(userId),
    );

    const accessToken = createWebDavAccessToken(userId, email);
    await this.tokenService.setTokens(
      accessToken,
      vaultTimeoutAction,
      vaultTimeout,
      WEBDAV_REFRESH_TOKEN,
    );

    await this.kdfConfigService.setKdfConfig(userId, kdf);
    await this.billingAccountProfileStateService.setHasPremium(true, false, userId);

    await this.accountCryptographicStateService.setAccountCryptographicState(
      { V1: { private_key: encryptedPrivateKeyString } } as any,
      userId,
    );

    // Pull the vault out of WebDAV *before* unlocking. The sync's crypto `on_sync` hook rebuilds
    // the SDK crypto state; running it on an already-unlocked client corrupts the persisted
    // master-password unlock data, so every later (post-lock) unlock fails with
    // EncryptionSettingsError ("The decryption operation failed"). This matches the official
    // Bitwarden order of sync-then-unlock as well.
    try {
      await this.syncService.fullSync(true);
    } catch (error) {
      // WebDAV diagnostic build: log the initial-sync error. A failed initial sync leaves the
      // vault empty; the UI-level sync entry points (vault-settings / desktop app) surface the
      // real reason to the user.
      this.logService.error("WebDAV login: initial sync failed", error);
    }

    await this.unlockService.unlockWithMasterPassword(userId, masterPassword);

    this.messagingService.send("loggedIn");
    return userId;
  }

  /**
   * Resolves the account key material, creating it on first login.
   *
   * The user key is the one secret that must survive clearing local storage: every cipher is
   * encrypted with it, and it is itself wrapped with the master key. It is wrapped and unwrapped
   * through the SDK helpers the rest of the app uses, so the stored value has exactly the shape a
   * regular Bitwarden account stores. That keeps the document readable by the Android client, which
   * only knows how to unwrap the SDK format. When the vault document already carries that value the
   * password unwraps it; otherwise the material is created once and written back, so later sessions
   * and other devices reuse the same user key.
   */
  private async resolveAccountData(
    existing: WebDavAccountData,
    masterKey: MasterKey,
    store: WebDavVaultStore,
    password: string,
    kdf: PBKDF2KdfConfig,
    salt: MasterPasswordSalt,
  ): Promise<{ accountData: WebDavAccountData; unlockData: MasterPasswordUnlockData }> {
    if (existing.encryptedUserKey != null) {
      const unlockData = new MasterPasswordUnlockData(
        salt,
        kdf,
        existing.encryptedUserKey as MasterKeyWrappedUserKey,
      );
      try {
        await this.masterPasswordService.unwrapUserKeyFromMasterPasswordUnlockData(
          password,
          unlockData,
        );
      } catch {
        throw new Error(
          "The WebDAV vault is protected by a different password, so its key material cannot be unlocked.",
        );
      }

      return { accountData: existing, unlockData };
    }

    // makeUserKey also wraps the key, but that legacy wrapping is not what the SDK (or the Android
    // client) unwraps from a master password unlock, so only the user key is kept here.
    const [userKey] = await this.legacyCompatKeyService.makeUserKey(masterKey);
    const [publicKey, encryptedPrivateKey] =
      await this.legacyCompatKeyService.makeKeyPair(userKey);
    const unlockData = await this.masterPasswordService.makeMasterPasswordUnlockData(
      password,
      kdf,
      salt,
      userKey,
    );

    const newEncryptedPrivateKey = encryptedPrivateKey.encryptedString;
    if (newEncryptedPrivateKey == null) {
      throw new Error("Failed to derive the WebDAV account keys.");
    }

    const created: WebDavAccountData = {
      publicKey,
      encryptedPrivateKey: newEncryptedPrivateKey,
      encryptedUserKey: unlockData.masterKeyWrappedUserKey,
      kdfIterations: WebDavLoginService.DEFAULT_KDF_ITERATIONS,
      createdAt: new Date().toISOString(),
    };

    await store.update((document) => {
      document.account = created;
    });

    return { accountData: created, unlockData };
  }

  /** Validates the three WebDAV coordinates; shared by every entry point. */
  private assertConnection(connection: WebDavConnection): void {
    const { serverUrl, username, password } = connection;
    if (serverUrl === "") {
      throw new Error("A WebDAV server url is required.");
    }
    if (!/^https?:\/\//i.test(serverUrl)) {
      throw new Error("The WebDAV server url must start with http:// or https://.");
    }
    if (username === "") {
      throw new Error("A WebDAV username is required.");
    }
    if (password === "") {
      throw new Error("A WebDAV password is required.");
    }
  }

  /**
   * Derives the branded master-password salt from an e-mail address.
   *
   * The SDK helpers (`makeMasterPasswordUnlockData`, `unwrapUserKeyFromMasterPasswordUnlockData`)
   * always lowercase+trim the salt before deriving the master key (master-password.service.ts:208).
   * The ciphertext in the vault document is therefore bound to the lowercased address. Every caller
   * must use the same normalized value or unlock fails after a lock/sync with "invalid password".
   */
  private toSalt(email: string): MasterPasswordSalt {
    return email.trim().toLowerCase() as unknown as MasterPasswordSalt;
  }
}