import { CommonModule } from "@angular/common";
import { Component, inject } from "@angular/core";
import { FormBuilder, ReactiveFormsModule, Validators } from "@angular/forms";
import { Router } from "@angular/router";

import { JslibModule } from "@bitwarden/angular/jslib.module";
import { ButtonModule, FormFieldModule } from "@bitwarden/components";

import { WebDavLoginService } from "@bitwarden/common/auth/webdav/webdav-login.service";

/**
 * Login view for the WebDAV backend. It collects the three WebDAV coordinates, derives the account
 * keys locally and never contacts a Bitwarden server.
 */
@Component({
  selector: "app-webdav-login",
  templateUrl: "webdav-login.component.html",
  standalone: true,
  imports: [CommonModule, ReactiveFormsModule, ButtonModule, FormFieldModule, JslibModule],
})
export class WebDavLoginComponent {
  private readonly formBuilder = inject(FormBuilder);
  private readonly webDavLoginService = inject(WebDavLoginService);
  private readonly router = inject(Router);

  protected readonly form = this.formBuilder.group({
    serverUrl: ["", [Validators.required]],
    username: ["", [Validators.required]],
    password: ["", [Validators.required]],
  });

  protected submitting = false;
  protected errorMessage: string | null = null;

  protected async submit(): Promise<void> {
    if (this.submitting) {
      return;
    }

    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }

    const { serverUrl, username, password } = this.form.getRawValue();
    this.submitting = true;
    this.errorMessage = null;

    try {
      await this.webDavLoginService.login({
        serverUrl: serverUrl ?? "",
        username: username ?? "",
        password: password ?? "",
      });
      await this.router.navigate(["/tabs/vault"]);
    } catch (error) {
      this.errorMessage = error instanceof Error ? error.message : String(error);
    } finally {
      this.submitting = false;
    }
  }

  protected goBack(): void {
    void this.router.navigate(["/login"]);
  }
}