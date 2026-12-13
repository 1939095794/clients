import { BrowserApi } from "../platform/browser/browser-api";
import {
  WEBDAV_BUILD_NUMBER,
  WEBDAV_RELEASE_URL,
  WEBDAV_VERSION_JSON_URL,
} from "../webdav-update-constants";

const NOTIFICATION_ID = "bitwarden-webdav-update";
const NOTIFIED_BUILD_KEY = "webdavUpdateNotifiedBuildNumber";
const ALARM_NAME = "webdav-update-check";
const CHECK_INTERVAL_MINUTES = 12 * 60;

interface WebDavVersionInfo {
  schemaVersion?: number;
  product?: string;
  buildNumber?: number;
  versionName?: string;
  notes?: string;
}

/**
 * Fetches the published version metadata and, when a newer build exists, shows a soft-update
 * notification that opens the release page on click.
 *
 * This is a best-effort check: any network, parsing or notification failure is swallowed so it can
 * never interfere with background startup. The extension cannot download/install a CRX itself
 * (Chrome/Edge platform restriction), so the notification only directs the user to the release.
 */
export async function checkForUpdate(): Promise<void> {
  try {
    // The global fetch is already wrapped by installWebDavFetchInterceptor; GitHub URLs pass
    // through unchanged, and fetch follows the release-asset redirect by default.
    const response = await fetch(WEBDAV_VERSION_JSON_URL);
    if (!response.ok) {
      return;
    }

    const info = (await response.json()) as WebDavVersionInfo;
    if (info.product != null && info.product !== "browser") {
      return;
    }

    const buildNumber = Number(info.buildNumber);
    if (!Number.isFinite(buildNumber) || buildNumber <= WEBDAV_BUILD_NUMBER) {
      return;
    }

    // Avoid notifying more than once for the same build.
    const notifiedBuild = await BrowserApi.getFromLocalStorage<number>(NOTIFIED_BUILD_KEY);
    if (notifiedBuild === buildNumber) {
      return;
    }

    const versionName = info.versionName ?? "unknown";
    const message = info.notes
      ? `发现新版本 ${versionName}，点击打开发布页面手动安装。\n\n${info.notes}`
      : `发现新版本 ${versionName}，点击打开发布页面手动安装。`;

    let notified = false;
    try {
      await BrowserApi.createNotification(NOTIFICATION_ID, {
        type: "basic",
        iconUrl: BrowserApi.getRuntimeURL("images/icon128.png"),
        title: "Bitwarden WebDAV 有新版本",
        message,
      });
      notified = true;
    } catch {
      // Notifications are unavailable on some mobile browsers; fall back to a badge hint.
    }

    // WebDAV mobile optimization: if no notification could be shown (common on
    // mobile browsers), set a badge on the toolbar icon so the update is still
    // discoverable. The notification click handler below opens the release page.
    if (!notified) {
      try {
        await BrowserApi.setBadgeText("新");
      } catch {
        // Badge API unavailable: nothing more we can do in that browser.
      }
    }

    await BrowserApi.setInLocalStorage(NOTIFIED_BUILD_KEY, buildNumber);
  } catch {
    // Network failure, malformed JSON or an unavailable notifications API: ignore silently.
  }
}

/**
 * Starts the update check: runs once immediately, schedules a recurring 12h alarm, and routes
 * notification clicks to the release page. Safe to call from the service worker entry point.
 */
export function initWebDavUpdateCheck(): void {
  try {
    BrowserApi.addListener(chrome.notifications.onClicked, (notificationId: string): void => {
      if (notificationId === NOTIFICATION_ID) {
        void BrowserApi.createNewTab(WEBDAV_RELEASE_URL).catch((): undefined => undefined);
      }
    });
  } catch {
    // Notifications API may be unavailable on some browsers (e.g. Safari).
  }

  try {
    BrowserApi.addListener(chrome.alarms.onAlarm, (alarm: chrome.alarms.Alarm): void => {
      if (alarm.name === ALARM_NAME) {
        void checkForUpdate();
      }
    });
    void BrowserApi.createAlarm(ALARM_NAME, {
      delayInMinutes: CHECK_INTERVAL_MINUTES,
      periodInMinutes: CHECK_INTERVAL_MINUTES,
    }).catch((): undefined => undefined);
  } catch {
    // Alarms API may be unavailable.
  }

  void checkForUpdate();
}
