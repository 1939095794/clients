// FIXME: Update this file to be type safe and remove this and next line
// @ts-strict-ignore
import * as path from "path";

import { app, BrowserWindow, Menu, MenuItemConstructorOptions, nativeImage, Tray } from "electron";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { MessagingService } from "@bitwarden/common/platform/abstractions/messaging.service";
import { BiometricsService } from "@bitwarden/key-management";

import { DesktopSettingsService } from "../platform/services/desktop-settings.service";
import { isDev } from "../utils";

import { WindowMain } from "./window.main";

// WebDAV build: the Windows tray icon is loaded from an inlined PNG buffer rather than a file path.
// Rationale: Electron 45's Windows ICO loader (ReadICOFromPath) resolves asar-internal icon paths
// through CopyFileOut, which fails when a portable build's app.asar.unpacked/images directory is
// missing (e.g. a stale 7z package). PNG bytes decoded via createFromBuffer have no filesystem or
// asar dependency, so the tray works identically in --dir and portable builds.
const TRAY_ICON_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAEyUlEQVR4nMxXTWwbVRCe93Ztx44dJ8S4aTilrYAjXBAUcUNcUFSJcuDQIiE4cKkEBzjwU1oOFCFV/JwqIVBLe6NFQogjtBKiXJBASPy0UumhEKI0dZzY8c+u9w0z8/bFSbxObAg/T4nt3X1vvm++N29m1octByrYkaGw7xNIBqV/ZWBHB2r+2EzG7wWXCQiH50fHWrcyKhXRdRH+2lgGDD21MjLZhrNqdROGDLUZvHTo17u8VOZ1jDr7aXXWyqEUDLsZyH+IgqRSTeX5l6OwfXTx3J4r60moDeBPXrvTg9TXKpUtmaAOmu52jNiSiTggtpvL3z4Jb+hCp/PkT3MxgvDBxY/2XnWY8RYclzUa9QmVzpVMe6lFTqeDDsBYVoPvK/FFqX6eJpCgyZ0OwkrTgO8RiXY10JmJkg5qJ+jxQYfZNTk7lyuPN6+B9ssaQ6g3jX7o7ix+8NyUSvkWSOleBpiA7siG5MDT78zjV780VT6rjVEpYtJZWKhm98Jn0w2e6zspioUwQz/SaCJNIwqjCGfKvtp9W4y+Ju6gw24C2/jyR0StNBoTeYzBWMsADcb2XTAsNwxm8ohKa/LASNgFJKEhbyLaRHbebYH1UMEqyfvUyT+gUmeZlaUZS3LqyC6Y2Z2GdihqKLuGbBuDjBU7JDEgezEOXf9czPOHpgvWyBKwM5gU3ydb8O31NswvR5D2LYE47qEV2DlOPbGJ1iZjVWMo30mFOYJQZoPGSiVL7u7zd35EQ6GNPQS0Vsk26IZgxdvkw98cLKb7twSGWg4a/uPx/yaAw+oJvUlpOxs6GbjfxSAMMPF3PzOJBOTwxGfdBdYgPOQ8KbuWj6q9jtM4DEEA4zPfDIx808FZM7w1A65/CjJ0JLmGWBuxI2oIAnykMikFP/8eQBAam4yw600yNko2rFF2vG/fCNxRSkGrbeDKXCC2zDBbwBjZtIKffgvg0g8NARZJtwD3CJzTboEqyqtPTEoi4rVsg23hsAR4sNE3P65AFNlsaVxcxM9d5kuR5C1SKqTm4f0jU3DPviyVYgNvXaiIjfU2ByLA+22oEaESCpevtuCl0zdtsUGb/108SMNB92/VIxinlHz+xWk48EBBbLx8ZlHWsg221SercyqOczZXqLwLV+spez5R8OC9z6uQI2lfO3S7PAs77LUWRSoE/ui9o/D2M2XYM50WW8fP3ZQ1vJZt2NPkZCM3utUQ1oo9V6cyxHSQS7SRKzSWxBsk51ylAycJKJ/zoBPZ5H/q2V0we39eXFwhMi98uACnL67A5JgvaolF0V+LcwhrlVCQtOuKilSheNhAY8YK+fhhvPelog9nLtXg4VduwMXvV0X68YIPsyw5gX/xXR0eOXpD5vBcmwfsEUbpOVxbp1SxWw1VYksGJmSymm2QAeUWM2i9ZUScx/fn4fkDE3K83v10Cc5/U5eI4vLciWW3fTE7AlZS3duSxQSO0dJjpnz4+gWdLjzmmtKkFszTVtGlVQq8rI3hKp39iVFPAi1KfJ2RVMpN6YgJap8snJ056DD7tOXUGQe1vpFriVDXG8eST78j0z9LorTlBWrLGz1t+bYvJlYmacpguGHivYdBXkw2kpCfO/5qNrXdq9l6Ev/ey+k2jf4//3r+JwAAAP//xJI4QAAAAAZJREFUAwBkzp2OV/jqAAAAAABJRU5ErkJggg==";

export class TrayMain {
  contextMenu: Menu;

  private appName: string;
  private tray: Tray;
  private icon: string | Electron.NativeImage;
  private pressedIcon: Electron.NativeImage;
  // Cached so the close handler can decide synchronously whether to call preventDefault().
  private runInBackground = false;

  constructor(
    private windowMain: WindowMain,
    private i18nService: I18nService,
    private desktopSettingsService: DesktopSettingsService,
    private messagingService: MessagingService,
    private biometricService: BiometricsService,
  ) {
    if (process.platform === "win32") {
      // WebDAV build: decode the inlined PNG into a NativeImage so the tray never depends on an
      // on-disk ico/asar-unpack path (which breaks in portable builds with a stale/missing
      // app.asar.unpacked/images directory).
      this.icon = nativeImage.createFromBuffer(Buffer.from(TRAY_ICON_PNG_BASE64, "base64"));
    } else if (process.platform === "darwin") {
      const nImage = nativeImage.createFromPath(path.join(__dirname, "/images/icon-template.png"));
      nImage.setTemplateImage(true);
      this.icon = nImage;
      this.pressedIcon = nativeImage.createFromPath(
        path.join(__dirname, "/images/icon-highlight.png"),
      );
    } else {
      this.icon = path.join(__dirname, "/images/icon.png");
    }
  }

  async init(appName: string, additionalMenuItems: MenuItemConstructorOptions[] = null) {
    this.appName = appName;

    const menuItemOptions: MenuItemConstructorOptions[] = [
      {
        label: this.i18nService.t("show"),
        click: () => this.restoreFromTray(),
      },
      {
        visible: isDev(),
        label: "Fake Popup Select",
        click: () => this.fakePopup(),
      },
      {
        visible: isDev(),
        label: "Fake Popup Create",
        click: () => this.fakePopupCreate(),
      },
      { type: "separator" },
      {
        label: this.i18nService.t("exit"),
        click: () => this.closeWindow(),
      },
    ];

    if (additionalMenuItems != null) {
      menuItemOptions.splice(1, 0, ...additionalMenuItems);
    }

    this.contextMenu = Menu.buildFromTemplate(menuItemOptions);

    // The tray icon is shown only while "keep running in the background" is enabled.
    // React to the setting so toggling it shows/removes the tray without a restart.
    this.desktopSettingsService.runInBackground$.subscribe((runInBackground) => {
      this.runInBackground = runInBackground;
      if (runInBackground) {
        this.showTray();
      } else {
        this.removeTray(false);
      }
    });
  }

  setupWindowListeners(win: BrowserWindow) {
    win.on("restore", async () => {
      await this.biometricService.setShouldAutopromptNow(true);
    });

    win.on("close", (e: Event) => {
      if (this.windowMain.isQuitting) {
        return;
      }

      if (this.runInBackground) {
        // Keep running in the background: closing the window hides it to the tray.
        e.preventDefault();
        this.hideToTray(win);
      } else {
        // Not running in the background: closing the window quits the application.
        // Setting isQuitting ensures macOS also quits via the window-all-closed handler.
        this.windowMain.isQuitting = true;
      }
    });
  }

  removeTray(showWindow = true) {
    // Due to https://github.com/electron/electron/issues/17622
    // we cannot destroy the tray icon on linux.
    if (this.tray != null && process.platform !== "linux") {
      this.tray.destroy();
      this.tray = null;
    }

    if (showWindow && this.windowMain.win != null && !this.windowMain.win.isVisible()) {
      this.windowMain.win.show();
    }
  }

  hideToTray(win: BrowserWindow | null = this.windowMain.win) {
    this.showTray();
    if (win != null) {
      win.hide();
    }
    if (this.isDarwin()) {
      this.hideDock();
    }
  }

  /**
   * Brings the application to the foreground. Recreates the window if it was destroyed
   * (macOS), unminimizes it if minimized, then shows and focuses it. This never hides
   * the window - foregrounding is not a toggle.
   */
  async restoreFromTray() {
    if (this.windowMain.win == null) {
      // On macOS, closing the window via the red button destroys the BrowserWindow instance.
      await this.windowMain.createWindow();
      this.windowMain.win.show();
    } else {
      if (this.windowMain.win.isMinimized()) {
        this.windowMain.win.restore();
      }
      this.windowMain.show();
      this.windowMain.win.focus();
    }

    if (this.isDarwin()) {
      this.showDock();
    }
  }

  showTray() {
    if (this.tray != null) {
      return;
    }

    try {
      this.tray = new Tray(this.icon);
    } catch (e) {
      // WebDAV build: never let a tray-icon failure crash the whole main process (which would
      // surface as an "A JavaScript error occurred in the main process" dialog on close-to-tray).
      console.error("Failed to create tray icon, using an empty image instead", e);
      this.tray = new Tray(nativeImage.createEmpty());
    }
    this.tray.setToolTip(this.appName);
    this.tray.on("click", () => this.restoreFromTray());
    this.tray.on("right-click", () => this.tray.popUpContextMenu(this.contextMenu));

    if (this.pressedIcon != null) {
      this.tray.setPressedImage(this.pressedIcon);
    }
    if (this.contextMenu != null && !this.isDarwin()) {
      this.tray.setContextMenu(this.contextMenu);
    }
  }

  updateContextMenu() {
    if (this.tray != null && this.contextMenu != null && this.isLinux()) {
      this.tray.setContextMenu(this.contextMenu);
    }
  }

  private hideDock() {
    app.dock.hide();
  }

  private showDock() {
    // FIXME: Verify that this floating promise is intentional. If it is, add an explanatory comment and ensure there is proper error handling.
    // eslint-disable-next-line @typescript-eslint/no-floating-promises
    app.dock.show();
  }

  private isDarwin() {
    return process.platform === "darwin";
  }

  private isLinux() {
    return process.platform === "linux";
  }

  private closeWindow() {
    this.windowMain.isQuitting = true;
    if (this.windowMain.win != null) {
      this.windowMain.win.close();
    }
  }

  /**
   * This method is used to test modal behavior during development and could be removed in the future.
   * @returns
   */
  private async fakePopup() {
    await this.messagingService.send("loadurl", { url: "/passkeys", modal: true });
  }

  private async fakePopupCreate() {
    await this.messagingService.send("loadurl", { url: "/create-passkey", modal: true });
  }
}
