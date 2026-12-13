/**
 * Windows portable 版的 GitHub 自动更新（WebDAV 修改版）。
 *
 * electron-updater 对 portable exe 原生不支持自更新，因此这里实现一套独立流程：
 *   启动延迟 + 每 12h 检查 version.json → 比对 buildNumber → 弹窗确认
 *   → 并发测速选线路 → 下载(支持断线/低速切线路续传) → SHA256 校验
 *   → 生成 .cmd 脚本在退出后原子替换 exe 并重启。
 *
 * 所有网络/文件操作都做了 try/catch，任何失败都不会冒泡到主流程。
 */

import { spawn } from "child_process";
import { createHash } from "crypto";
import {
  createReadStream,
  createWriteStream,
  existsSync,
  rmSync,
  statSync,
  writeFileSync,
} from "fs";
import type { WriteStream } from "fs";
import * as http from "http";
import type { IncomingHttpHeaders, IncomingMessage } from "http";
import * as https from "https";
import { tmpdir } from "os";
import * as path from "path";

import { app, BrowserWindow, dialog } from "electron";
import log from "electron-log";

import { isDev } from "../utils";

import { isWindowsPortable } from "./platform-utils.main";
import {
  WEBDAV_ASSET_PREFIX,
  WEBDAV_BUILD_NUMBER,
  WEBDAV_OWNER,
  WEBDAV_REPO,
} from "./webdav-update-constants";

const LOG_TAG = "[WebDAVUpdate]";

const PROBE_RANGE_BYTES = 262143; // Range: bytes=0-262143（前 256KB）
const PROBE_TIMEOUT_MS = 4000; // 探测 4s 超时
const DOWNLOAD_TTFB_TIMEOUT_MS = 15 * 1000; // 下载阶段首字节超时
const SLOW_SPEED_BYTES_PER_SEC = 100 * 1024; // 100 KB/s 慢速阈值
const SLOW_TICKS_BEFORE_SWITCH = 5; // 持续 5s 低于阈值则切换线路
const IDLE_TICKS_BEFORE_SWITCH = 15; // 15s 无任何数据视为断线
const MAX_REDIRECTS = 5;

interface WebDavVersionAsset {
  name: string;
  sha256: string;
  size: number;
}

interface WebDavVersionInfo {
  schemaVersion: number;
  product: string;
  buildNumber: number;
  versionName: string;
  publishedAt?: string;
  commit?: string;
  assets: WebDavVersionAsset[];
  notes?: string;
}

interface HttpGetResult {
  response: IncomingMessage;
  statusCode: number;
  headers: IncomingHttpHeaders;
  ttfbMs: number;
  finalUrl: string;
}

interface RouteProbeResult {
  id: string;
  prefix: string;
  ok: boolean;
  status: number;
  ttfbMs: number;
  throughputBytesPerSec: number;
  finalUrl: string;
  reason?: string;
}

/** 内置候选线路前缀（direct 的 prefix 为空）。 */
const CANDIDATE_PREFIXES = [
  "",
  "https://gh-proxy.com/",
  "https://gh-proxy.org/",
  "https://xsadwsd.kdns.fr/",
  "https://github.ednovas.xyz/",
  "https://tvv.tw/",
  "https://ghproxy.imciel.com/",
  "https://fastgit.cc/",
  "https://ghfast.top/",
];

export class WebDavUpdater {
  private checking = false;

  /**
   * @param getWindow 用于把 dialog 挂到主窗口；返回 null 时 dialog 不带父窗口。
   */
  constructor(private readonly getWindow: () => BrowserWindow | null = () => null) {}

  /** 记录初始化；调度统一由 UpdaterMain 在 portable 分支委托给 checkForUpdate。 */
  init(): void {
    this.logInfo("WebDAV 自动更新器已就绪");
  }

  /** 是否应在当前平台启用这套 portable 更新逻辑。 */
  isEnabled(): boolean {
    return isWindowsPortable() && !isDev();
  }

  /**
   * 检查更新。手动触发（菜单"检查更新"）与后台定时检查都走这里。
   * 任何异常都被吞掉，只记录日志。
   */
  async checkForUpdate(withFeedback = false): Promise<void> {
    if (!this.isEnabled()) {
      return;
    }
    if (this.checking) {
      return;
    }
    this.checking = true;

    try {
      const info = await this.fetchVersionInfo();
      if (info == null || typeof info.buildNumber !== "number") {
        this.logWarn("version.json 格式无效，忽略本次检查");
        return;
      }

      this.logInfo(
        `远端 buildNumber=${info.buildNumber}, 本地=${WEBDAV_BUILD_NUMBER}, versionName=${info.versionName}`,
      );

      if (info.buildNumber <= WEBDAV_BUILD_NUMBER) {
        return;
      }

      const asset = (info.assets ?? []).find(
        (a) =>
          typeof a?.name === "string" &&
          a.name.startsWith(WEBDAV_ASSET_PREFIX) &&
          a.name.toLowerCase().endsWith(".exe"),
      );
      if (asset == null) {
        this.logWarn(`version.json 中未找到以 ${WEBDAV_ASSET_PREFIX} 开头且以 .exe 结尾的资产`);
        return;
      }

      const versionText = info.versionName ? info.versionName : `build ${info.buildNumber}`;
      const result = await dialog.showMessageBox(this.getWindow() ?? undefined, {
        type: "info",
        title: "发现新版本",
        message: `发现新版本 ${versionText}，是否立即更新？`,
        detail: typeof info.notes === "string" && info.notes.length > 0 ? info.notes : undefined,
        buttons: ["立即更新", "稍后"],
        defaultId: 0,
        cancelId: 1,
        noLink: true,
      });

      if (result.response !== 0) {
        this.logInfo("用户选择稍后更新");
        return;
      }

      await this.performUpdate(info, asset);
    } catch (error) {
      // 后台检查失败保持静默；菜单手动检查失败时给出提示。
      this.logError("检查更新失败", error);
      if (withFeedback) {
        dialog.showErrorBox("检查更新失败", `无法检查更新：${this.errorMessage(error)}`);
      }
    } finally {
      this.checking = false;
    }
  }

  private versionInfoUrl(): string {
    return `https://github.com/${WEBDAV_OWNER}/${WEBDAV_REPO}/releases/download/webdav-latest/desktop-version.json`;
  }

  private buildDownloadUrl(fileName: string): string {
    return `https://github.com/${WEBDAV_OWNER}/${WEBDAV_REPO}/releases/download/webdav-latest/${encodeURIComponent(fileName)}`;
  }

  /** 读取 version.json，跟随 302。 */
  private async fetchVersionInfo(): Promise<WebDavVersionInfo | null> {
    const { response, statusCode } = await this.httpGet(
      this.versionInfoUrl(),
      { Accept: "application/json" },
      DOWNLOAD_TTFB_TIMEOUT_MS,
    );

    if (statusCode < 200 || statusCode >= 300) {
      response.resume();
      throw new Error(`version.json HTTP ${statusCode}`);
    }

    const chunks: Buffer[] = [];
    await new Promise<void>((resolve, reject) => {
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("end", resolve);
      response.on("error", reject);
    });

    const text = Buffer.concat(chunks).toString("utf8");
    return JSON.parse(text) as WebDavVersionInfo;
  }

  /** 并发探测所有候选线路，返回按吞吐降序排列的可用线路。 */
  private async probeRoutes(targetUrl: string): Promise<RouteProbeResult[]> {
    const results = await Promise.all(
      CANDIDATE_PREFIXES.map((prefix) => this.probeRoute(prefix, targetUrl)),
    );
    return results
      .filter((r) => r.ok)
      .sort((a, b) => b.throughputBytesPerSec - a.throughputBytesPerSec);
  }

  /** 单条线路探测：Range GET 前 256KB，4s 超时，手动跟随 302（≤5 次）。 */
  private async probeRoute(prefix: string, targetUrl: string): Promise<RouteProbeResult> {
    const url = prefix + targetUrl;
    const result: RouteProbeResult = {
      id: prefix === "" ? "direct" : prefix,
      prefix,
      ok: false,
      status: 0,
      ttfbMs: -1,
      throughputBytesPerSec: 0,
      finalUrl: url,
    };

    try {
      const started = Date.now();
      const { response, statusCode, headers, ttfbMs, finalUrl } = await this.httpGet(
        url,
        { Range: `bytes=0-${PROBE_RANGE_BYTES}` },
        PROBE_TIMEOUT_MS,
      );
      result.status = statusCode;
      result.ttfbMs = ttfbMs;
      result.finalUrl = finalUrl;

      if (statusCode !== 200 && statusCode !== 206) {
        response.resume();
        result.reason = `HTTP ${statusCode}`;
        return result;
      }

      let bytes = 0;
      const head = Buffer.alloc(512);
      let headLen = 0;
      await new Promise<void>((resolve) => {
        let done = false;
        const complete = () => {
          if (done) {
            return;
          }
          done = true;
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(() => {
          if (!response.destroyed) {
            response.destroy();
          }
          complete();
        }, PROBE_TIMEOUT_MS);

        response.on("data", (chunk: Buffer) => {
          if (headLen < head.length) {
            const n = Math.min(chunk.length, head.length - headLen);
            chunk.copy(head, headLen, 0, n);
            headLen += n;
          }
          bytes += chunk.length;
          if (bytes >= PROBE_RANGE_BYTES + 1) {
            if (!response.destroyed) {
              response.destroy();
            }
            complete();
          }
        });
        response.on("end", complete);
        response.on("error", complete);
        response.on("close", complete);
      });

      const elapsedMs = Math.max(1, Date.now() - started);
      const sample = head.subarray(0, headLen).toString("utf8");

      // 排除 HTML/JSON 错误页等"假成功"
      if (!this.looksBinary(String(headers["content-type"] ?? ""), sample)) {
        result.reason = "返回非二进制内容（疑似错误页）";
        return result;
      }
      if (bytes < 1024) {
        result.reason = "返回内容过小";
        return result;
      }

      result.ok = true;
      result.throughputBytesPerSec = Math.round((bytes / elapsedMs) * 1000);
      return result;
    } catch (error) {
      result.reason = this.errorMessage(error);
      return result;
    }
  }

  /** 下载 + 校验 + 替换 + 重启的完整流程。 */
  private async performUpdate(info: WebDavVersionInfo, asset: WebDavVersionAsset): Promise<void> {
    try {
      const targetUrl = this.buildDownloadUrl(asset.name);
      const available = await this.probeRoutes(targetUrl);
      this.logInfo(
        available.length > 0
          ? `线路探测结果: ${available.map((r) => `${r.id}=${r.throughputBytesPerSec}B/s`).join(", ")}`
          : "线路探测无可用线路，尝试直连",
      );

      const routes: RouteProbeResult[] =
        available.length > 0
          ? available
          : [
              {
                id: "direct",
                prefix: "",
                ok: false,
                status: 0,
                ttfbMs: -1,
                throughputBytesPerSec: 0,
                finalUrl: targetUrl,
                reason: "探测均失败，强制直连尝试",
              },
            ];

      const tempExe = path.join(
        tmpdir(),
        `bitwarden-webdav-${Date.now()}-${path.basename(asset.name)}`,
      );

      await this.downloadWithFailover(routes, targetUrl, tempExe, asset.size);
      this.logInfo(`下载完成: ${tempExe}`);

      const actualSha = await this.sha256File(tempExe);
      const expectedSha = (asset.sha256 ?? "").trim().toLowerCase();
      if (actualSha !== expectedSha) {
        rmSync(tempExe, { force: true });
        throw new Error(`SHA256 校验失败（期望 ${expectedSha}，实际 ${actualSha}），已删除下载文件`);
      }
      this.logInfo("SHA256 校验通过");

      this.replaceAndRestart(tempExe);
    } catch (error) {
      this.logError("更新失败", error);
      dialog.showErrorBox(
        "更新失败",
        `自动更新未能完成：${this.errorMessage(error)}。当前版本未受影响。`,
      );
    }
  }

  /**
   * 逐线路下载，写入临时文件并支持 Range 续传。
   * 实时速度 <100KB/s 持续 5s 或连接中断时切换下一条线路续传。
   */
  private async downloadWithFailover(
    routes: RouteProbeResult[],
    targetUrl: string,
    destPath: string,
    expectedSize: number,
  ): Promise<void> {
    let lastError: unknown = null;
    for (const route of routes) {
      try {
        this.logInfo(`尝试线路 ${route.id} 下载`);
        const completed = await this.downloadFromRoute(route.prefix + targetUrl, destPath, expectedSize);
        if (completed) {
          return;
        }
        this.logWarn(`线路 ${route.id} 未完成，切换下一条`);
      } catch (error) {
        lastError = error;
        this.logWarn(`线路 ${route.id} 下载异常: ${this.errorMessage(error)}`);
      }
    }
    throw lastError ?? new Error("所有线路均下载失败");
  }

  /** 单线路下载：返回 true 表示文件已完整下载。 */
  private downloadFromRoute(url: string, destPath: string, expectedSize: number): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      let existing = 0;
      try {
        existing = existsSync(destPath) ? statSync(destPath).size : 0;
      } catch {
        existing = 0;
      }
      if (expectedSize > 0 && existing >= expectedSize) {
        resolve(true);
        return;
      }

      const headers: Record<string, string> = existing > 0 ? { Range: `bytes=${existing}-` } : {};

      let settled = false;
      let writeStream: WriteStream | null = null;
      let response: IncomingMessage | null = null;
      let monitor: ReturnType<typeof setInterval> | null = null;
      let downloaded = existing;
      let lastTickBytes = existing;
      let slowTicks = 0;
      let idleTicks = 0;

      const closeStream = (cb?: () => void) => {
        if (writeStream != null && !writeStream.destroyed && !writeStream.writableEnded) {
          writeStream.end(cb);
        } else if (cb != null) {
          cb();
        }
      };

      const finish = (ok: boolean) => {
        if (settled) {
          return;
        }
        settled = true;
        if (monitor != null) {
          clearInterval(monitor);
        }
        if (response != null && !response.destroyed) {
          response.destroy();
        }
        if (ok) {
          closeStream(() => resolve(true));
        } else {
          closeStream();
          resolve(false);
        }
      };

      const fail = (reason: string) => {
        this.logWarn(`下载中断（${reason}），已下载 ${downloaded}/${expectedSize}`);
        finish(false);
      };

      this.httpGet(url, headers, DOWNLOAD_TTFB_TIMEOUT_MS).then(
        ({ response: res, statusCode }) => {
          if (settled) {
            res.resume();
            return;
          }
          response = res;

          if (statusCode !== 200 && statusCode !== 206) {
            fail(`HTTP ${statusCode}`);
            return;
          }

          // 服务器忽略 Range（返回 200）时从头覆盖；206 才续传。
          const append = statusCode === 206 && existing > 0;
          if (!append) {
            downloaded = 0;
            lastTickBytes = 0;
          }
          writeStream = createWriteStream(destPath, { flags: append ? "a" : "w" });

          monitor = setInterval(() => {
            const delta = downloaded - lastTickBytes;
            lastTickBytes = downloaded;
            if (delta <= 0) {
              idleTicks++;
            } else {
              idleTicks = 0;
            }
            if (delta < SLOW_SPEED_BYTES_PER_SEC) {
              slowTicks++;
            } else {
              slowTicks = 0;
            }
            if (idleTicks >= IDLE_TICKS_BEFORE_SWITCH) {
              fail("连接空闲超时");
            } else if (slowTicks >= SLOW_TICKS_BEFORE_SWITCH) {
              fail("速度持续低于 100KB/s");
            }
          }, 1000);

          res.on("data", (chunk: Buffer) => {
            if (settled) {
              return;
            }
            downloaded += chunk.length;
            if (!writeStream!.write(chunk)) {
              res.pause();
              writeStream!.once("drain", () => res.resume());
            }
            if (expectedSize > 0 && downloaded >= expectedSize) {
              finish(true);
            }
          });
          res.on("end", () => {
            if (settled) {
              return;
            }
            if (expectedSize > 0 && downloaded < expectedSize) {
              fail("连接提前结束，文件未下载完整");
            } else {
              finish(true);
            }
          });
          res.on("error", (error) => fail(this.errorMessage(error)));
        },
        (error) => fail(this.errorMessage(error)),
      );
    });
  }

  /**
   * 底层 GET：支持 http/https、手动跟随 302（≤5 次）、TTFB 超时。
   * 返回的 response 尚未被消费，由调用方决定如何读取。
   */
  private httpGet(
    url: string,
    headers: Record<string, string>,
    timeoutMs: number,
    redirectsLeft = MAX_REDIRECTS,
  ): Promise<HttpGetResult> {
    return new Promise<HttpGetResult>((resolve, reject) => {
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch (error) {
        reject(error);
        return;
      }

      const transport = parsed.protocol === "https:" ? https : http;
      const started = Date.now();
      let settled = false;

      const req = transport.request(
        parsed,
        { method: "GET", headers },
        (res) => {
          const statusCode = res.statusCode ?? 0;
          if (
            statusCode >= 300 &&
            statusCode < 400 &&
            res.headers.location != null &&
            redirectsLeft > 0
          ) {
            res.resume();
            clearTimeout(timer);
            const location = Array.isArray(res.headers.location)
              ? res.headers.location[0]
              : res.headers.location;
            try {
              const nextUrl = new URL(location, parsed).toString();
              this.httpGet(nextUrl, headers, timeoutMs, redirectsLeft - 1).then(resolve, reject);
            } catch (error) {
              reject(error);
            }
            return;
          }
          if (settled) {
            res.resume();
            return;
          }
          settled = true;
          clearTimeout(timer);
          resolve({
            response: res,
            statusCode,
            headers: res.headers,
            ttfbMs: Date.now() - started,
            finalUrl: url,
          });
        },
      );

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          req.destroy(new Error(`请求超时（${timeoutMs}ms）`));
          reject(new Error(`请求超时（${timeoutMs}ms）`));
        }
      }, timeoutMs);

      req.on("error", (error) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(error);
        }
      });
      req.end();
    });
  }

  /** 简单判断响应是否像二进制文件，排除 HTML/JSON/XML 错误页。 */
  private looksBinary(contentType: string, sample: string): boolean {
    const ct = contentType.toLowerCase();
    if (
      ct.includes("json") ||
      ct.includes("html") ||
      ct.includes("xml") ||
      ct.startsWith("text/")
    ) {
      return false;
    }
    const trimmed = sample.trimStart();
    if (trimmed.startsWith("<") || trimmed.startsWith("{") || trimmed.startsWith("<?")) {
      return false;
    }
    return true;
  }

  /** 流式计算文件 SHA256。 */
  private async sha256File(filePath: string): Promise<string> {
    const hash = createHash("sha256");
    await new Promise<void>((resolve, reject) => {
      const stream = createReadStream(filePath);
      stream.on("data", (chunk: Buffer) => hash.update(chunk));
      stream.on("end", resolve);
      stream.on("error", reject);
    });
    return hash.digest("hex").toLowerCase();
  }

  /**
   * 生成一个 .cmd 脚本：等待本进程退出 → 备份旧 exe → 用新 exe 替换 → 重启。
   * 随后退出应用，由脚本完成替换（portable exe 运行时无法直接覆盖）。
   */
  private replaceAndRestart(tempExe: string): void {
    const currentExe = process.argv[0] || app.getPath("exe");
    const pid = process.pid;
    const backupExe = `${currentExe}.bak`;
    const cmdPath = path.join(tmpdir(), `bitwarden-webdav-update-${Date.now()}.cmd`);
    const q = (p: string) => `"${p}"`;

    const script = [
      "@echo off",
      "setlocal",
      ":wait",
      `tasklist /FI "PID eq ${pid}" 2>nul | findstr /I /C:"${pid}" >nul`,
      "if not errorlevel 1 (",
      "  timeout /t 1 /nobreak >nul",
      "  goto :wait",
      ")",
      `if exist ${q(backupExe)} del /F /Q ${q(backupExe)}`,
      `move /Y ${q(currentExe)} ${q(backupExe)}`,
      "if errorlevel 1 goto :fail",
      `move /Y ${q(tempExe)} ${q(currentExe)}`,
      "if errorlevel 1 goto :rollback",
      `start "" ${q(currentExe)}`,
      'del /F /Q "%~f0"',
      "exit /b 0",
      ":rollback",
      `move /Y ${q(backupExe)} ${q(currentExe)}`,
      ":fail",
      `if exist ${q(tempExe)} del /F /Q ${q(tempExe)}`,
      'del /F /Q "%~f0"',
      "exit /b 1",
      "",
    ].join("\r\n");

    writeFileSync(cmdPath, script, "utf8");
    this.logInfo(`已生成更新脚本 ${cmdPath}，准备退出应用完成替换`);

    try {
      const child = spawn("cmd.exe", ["/c", cmdPath], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      });
      child.unref();
      app.quit();
    } catch (error) {
      this.logError("启动更新脚本失败", error);
      dialog.showErrorBox("更新失败", `无法启动替换脚本：${this.errorMessage(error)}`);
    }
  }

  private errorMessage(error: unknown): string {
    if (error instanceof Error) {
      return error.message;
    }
    return String(error);
  }

  private logInfo(message: string): void {
    log.info(`${LOG_TAG} ${message}`);
  }

  private logWarn(message: string): void {
    log.warn(`${LOG_TAG} ${message}`);
  }

  private logError(message: string, error?: unknown): void {
    if (error != null) {
      log.error(`${LOG_TAG} ${message}`, error);
    } else {
      log.error(`${LOG_TAG} ${message}`);
    }
  }
}
