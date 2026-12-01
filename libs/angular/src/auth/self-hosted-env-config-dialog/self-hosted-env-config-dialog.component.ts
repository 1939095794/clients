import { CommonModule } from "@angular/common";
import { Component, inject, OnDestroy, OnInit } from "@angular/core";
import {
  AbstractControl,
  FormBuilder,
  FormControl,
  FormGroup,
  ReactiveFormsModule,
  ValidationErrors,
  ValidatorFn,
} from "@angular/forms";
import { Subject, firstValueFrom, take, filter, takeUntil } from "rxjs";

import {
  clearPendingWebDavConfig,
  forgetWebDavAuthorization,
  getPendingWebDavConfig,
  rememberWebDavAuthorization,
  savePendingWebDavConfig,
} from "@bitwarden/common/auth/webdav";
import {
  WebDavLoginService,
  normalizeWebDavServerUrl,
} from "@bitwarden/common/auth/webdav/webdav-login.service";
import { ClientType } from "@bitwarden/common/enums";
import {
  EnvironmentService,
  Region,
} from "@bitwarden/common/platform/abstractions/environment.service";
import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { PlatformUtilsService } from "@bitwarden/common/platform/abstractions/platform-utils.service";
import {
  DialogRef,
  AsyncActionsModule,
  ButtonModule,
  DialogModule,
  DialogService,
  FormFieldModule,
  IconModule,
  LinkModule,
  TypographyModule,
} from "@bitwarden/components";

import { JslibModule } from "../../jslib.module";

/**
 * Validator for self-hosted environment settings form.
 * It enforces that at least one URL is provided.
 */
function selfHostedEnvSettingsFormValidator(): ValidatorFn {
  return (control: AbstractControl): ValidationErrors | null => {
    const formGroup = control as FormGroup;
    const baseUrl = formGroup.get("baseUrl")?.value;
    const webVaultUrl = formGroup.get("webVaultUrl")?.value;
    const apiUrl = formGroup.get("apiUrl")?.value;
    const identityUrl = formGroup.get("identityUrl")?.value;
    const iconsUrl = formGroup.get("iconsUrl")?.value;
    const notificationsUrl = formGroup.get("notificationsUrl")?.value;
    const sendUrl = formGroup.get("sendUrl")?.value;
    const webDavServerUrl = formGroup.get("webDavServerUrl")?.value;

    if (
      webDavServerUrl ||
      baseUrl ||
      webVaultUrl ||
      apiUrl ||
      identityUrl ||
      iconsUrl ||
      notificationsUrl ||
      sendUrl
    ) {
      return null; // valid
    } else {
      return { atLeastOneUrlIsRequired: true }; // invalid
    }
  };
}

function onlyHttpsValidator(): ValidatorFn {
  const i18nService = inject(I18nService);
  const platformUtilsService = inject(PlatformUtilsService);

  return (control: AbstractControl): ValidationErrors | null => {
    const url = control.value as string;

    if (url && !url.startsWith("https://") && !platformUtilsService.isDev()) {
      return {
        onlyHttpsAllowed: {
          message: i18nService.t("selfHostedEnvMustUseHttps"),
        },
      }; // invalid
    }

    return null; // valid
  };
}

/**
 * Dialog for configuring self-hosted environment settings.
 */
// FIXME(https://bitwarden.atlassian.net/browse/CL-764): Migrate to OnPush
// eslint-disable-next-line @angular-eslint/prefer-on-push-component-change-detection
@Component({
  selector: "self-hosted-env-config-dialog",
  templateUrl: "self-hosted-env-config-dialog.component.html",
  imports: [
    CommonModule,
    JslibModule,
    DialogModule,
    ButtonModule,
    IconModule,
    LinkModule,
    TypographyModule,
    ReactiveFormsModule,
    FormFieldModule,
    AsyncActionsModule,
  ],
})
export class SelfHostedEnvConfigDialogComponent implements OnInit, OnDestroy {
  /**
   * Opens the dialog.
   * @param dialogService - Dialog service.
   * @returns Promise that resolves to true if the dialog was closed with a successful result, false otherwise.
   */
  static async open(dialogService: DialogService): Promise<boolean> {
    const dialogRef = dialogService.open<boolean>(SelfHostedEnvConfigDialogComponent, {
      disableClose: false,
    });

    const dialogResult = await firstValueFrom(dialogRef.closed);

    return dialogResult ?? false;
  }

  formGroup = this.formBuilder.group(
    {
      baseUrl: ["", [onlyHttpsValidator()]],
      webVaultUrl: ["", [onlyHttpsValidator()]],
      apiUrl: ["", [onlyHttpsValidator()]],
      identityUrl: ["", [onlyHttpsValidator()]],
      iconsUrl: ["", [onlyHttpsValidator()]],
      notificationsUrl: ["", [onlyHttpsValidator()]],
      sendUrl: ["", [onlyHttpsValidator()]],
      // WebDAV connection fields. They are intentionally exempt from the https-only validator: a
      // self-hosted WebDAV server on the local network is often reachable over plain http.
      webDavServerUrl: [""],
      webDavUsername: [""],
      webDavPassword: [""],
    },
    { validators: selfHostedEnvSettingsFormValidator() },
  );

  get baseUrl(): FormControl {
    return this.formGroup.get("baseUrl") as FormControl;
  }

  get webVaultUrl(): FormControl {
    return this.formGroup.get("webVaultUrl") as FormControl;
  }

  get apiUrl(): FormControl {
    return this.formGroup.get("apiUrl") as FormControl;
  }

  get identityUrl(): FormControl {
    return this.formGroup.get("identityUrl") as FormControl;
  }

  get iconsUrl(): FormControl {
    return this.formGroup.get("iconsUrl") as FormControl;
  }

  get notificationsUrl(): FormControl {
    return this.formGroup.get("notificationsUrl") as FormControl;
  }

  get sendUrl(): FormControl {
    return this.formGroup.get("sendUrl") as FormControl;
  }

  get webDavServerUrl(): FormControl {
    return this.formGroup.get("webDavServerUrl") as FormControl;
  }

  get webDavUsername(): FormControl {
    return this.formGroup.get("webDavUsername") as FormControl;
  }

  get webDavPassword(): FormControl {
    return this.formGroup.get("webDavPassword") as FormControl;
  }

  showCustomEnv = false;
  showErrorSummary = false;

  /** Whether this client can talk to a WebDAV server (only the browser extension installs the router). */
  readonly webDavSupported: boolean;

  /** True while the connectivity check of the entered WebDAV coordinates is running. */
  webDavConnecting = false;

  /**
   * True when a WebDAV server is configured.
   *
   * Once configured, the regular login and sign-up screens talk to that server instead of the
   * Bitwarden identity/registration endpoints.
   */
  webDavConnected = false;

  /** Error reported by the last connectivity check, rendered inline below the WebDAV fields. */
  webDavErrorMessage: string | null = null;

  private destroy$ = new Subject<void>();

  constructor(
    private dialogRef: DialogRef<boolean>,
    private formBuilder: FormBuilder,
    private environmentService: EnvironmentService,
    private webDavLoginService: WebDavLoginService,
    private platformUtilsService: PlatformUtilsService,
  ) {
    // WebDAV is available in the browser extension and the desktop app.
    const clientType = this.platformUtilsService.getClientType();
    this.webDavSupported = clientType === ClientType.Browser || clientType === ClientType.Desktop;
  }

  ngOnInit() {
    if (this.webDavSupported) {
      void this.loadWebDavConfig();
    }

    // Populate the form with the current self-hosted environment settings.
    // Use the global environment because the user-scoped environment is not set until authentication is complete.
    this.environmentService.globalEnvironment$
      .pipe(
        take(1),
        filter((env) => {
          const region = env.getRegion();
          return region === Region.SelfHosted;
        }),
        takeUntil(this.destroy$),
      )
      .subscribe({
        next: (env) => {
          const urls = env.getUrls();
          this.formGroup.patchValue({
            baseUrl: urls.base || "",
            webVaultUrl: urls.webVault || "",
            apiUrl: urls.api || "",
            identityUrl: urls.identity || "",
            iconsUrl: urls.icons || "",
            notificationsUrl: urls.notifications || "",
            sendUrl: urls.send || "",
          });
        },
      });
  }
  /** Fills the WebDAV fields from the configuration stored by an earlier visit. */
  private async loadWebDavConfig(): Promise<void> {
    const pending = await getPendingWebDavConfig();
    if (pending === null) {
      return;
    }

    this.webDavConnected = true;
    rememberWebDavAuthorization(pending.serverUrl, pending.username, pending.password);
    this.formGroup.patchValue({
      webDavServerUrl: pending.serverUrl,
      webDavUsername: pending.username,
      webDavPassword: pending.password,
    });
  }

  /**
   * Verifies the entered WebDAV coordinates, stores them and points the client at that server.
   *
   * Nothing is logged in here: the credentials only describe the server. Accounts are created by the
   * regular sign-up screen and unlocked by the regular login screen, both of which check the stored
   * configuration.
   */
  async connectWebDav(): Promise<void> {
    if (this.webDavConnecting) {
      return;
    }

    const serverUrl = normalizeWebDavServerUrl(this.webDavServerUrl.value);
    const username = (this.webDavUsername.value ?? "").trim();
    const password = this.webDavPassword.value ?? "";

    this.webDavErrorMessage = null;
    if (serverUrl === "") {
      this.webDavErrorMessage = "请输入 WebDAV 服务器地址。";
      return;
    }
    if (username === "") {
      this.webDavErrorMessage = "请输入 WebDAV 用户名。";
      return;
    }
    if (password === "") {
      this.webDavErrorMessage = "请输入 WebDAV 密码。";
      return;
    }

    this.webDavConnecting = true;
    try {
      await this.webDavLoginService.testConnection({ serverUrl, username, password });
      await savePendingWebDavConfig({ serverUrl, username, password });
      // Every later request to that origin must carry the credentials, otherwise the browser shows
      // its own basic-auth dialog for the requests that are not the vault document.
      rememberWebDavAuthorization(serverUrl, username, password);
      // Desktop/production builds reject non-https request URLs in ApiService.fetch() before the
      // WebDAV fetch interceptor ever sees them (InsecureUrlNotAllowedError). The interceptor routes
      // solely by pathname (/api/, /identity/) and ignores the host, so expose the environment base
      // with an https scheme while keeping the original host/port. The vault document GET still uses
      // the real (http) serverUrl from the pending config, so it is unaffected.
      const apiBase = /^https?:\/\//i.test(serverUrl)
        ? serverUrl.replace(/^http:\/\//i, "https://")
        : "https://" + serverUrl;
      await this.environmentService.setEnvironment(Region.SelfHosted, { base: apiBase });

      this.webDavConnected = true;
      this.formGroup.patchValue({ webDavServerUrl: serverUrl });
      this.platformUtilsService.showToast("success", null, "已连接到 WebDAV 服务器。");
    } catch (error) {
      this.webDavConnected = false;
      this.webDavErrorMessage =
        "无法连接 WebDAV 服务器，请检查服务器地址、用户名和密码。" +
        (error instanceof Error ? "（" + error.message + "）" : "");
    } finally {
      this.webDavConnecting = false;
    }
  }

  /** Forgets the configured WebDAV server so that the client talks to Bitwarden again. */
  async disconnectWebDav(): Promise<void> {
    forgetWebDavAuthorization(normalizeWebDavServerUrl(this.webDavServerUrl.value));
    await clearPendingWebDavConfig();
    this.webDavConnected = false;
    this.webDavErrorMessage = null;
    this.formGroup.patchValue({
      webDavServerUrl: "",
      webDavUsername: "",
      webDavPassword: "",
    });
    this.platformUtilsService.showToast("success", null, "已断开 WebDAV 服务器。");
  }

  submit = async () => {
    this.formGroup.markAllAsTouched();
    this.showErrorSummary = false;

    if (this.formGroup.invalid) {
      this.showErrorSummary = Boolean(this.formGroup.errors?.["atLeastOneUrlIsRequired"]);
      return;
    }

    // Saving also verifies an entered WebDAV server, so a typo is reported before leaving the dialog.
    const webDavServerUrl = normalizeWebDavServerUrl(this.webDavServerUrl.value);
    if (this.webDavSupported && webDavServerUrl !== "") {
      await this.connectWebDav();
      if (this.webDavErrorMessage != null) {
        this.showErrorSummary = false;
        return;
      }
    }

    try {
      await this.environmentService.setEnvironment(Region.SelfHosted, {
        // A WebDAV-only setup leaves the base url empty; point it at the WebDAV server so the login
        // screen and the API router agree on where "self-hosted" lives.
        base: this.baseUrl.value || webDavServerUrl,
        api: this.apiUrl.value,
        identity: this.identityUrl.value,
        webVault: this.webVaultUrl.value,
        icons: this.iconsUrl.value,
        notifications: this.notificationsUrl.value,
        send: this.sendUrl.value,
      });
    } catch (error) {
      // The WebDAV coordinates are already stored at this point. A failing environment bootstrap
      // (for example an unreachable server config endpoint) must not trap the user in the dialog.
      // eslint-disable-next-line no-console
      console.warn("WebDAV: storing the self-hosted environment failed", error);
    }

    await this.dialogRef.close(true);
  };

  async cancel() {
    await this.dialogRef.close(false);
  }

  ngOnDestroy() {
    this.destroy$.next();
    this.destroy$.complete();
  }
}