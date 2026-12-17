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
  mkdirSync,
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
import { pipeline } from "stream/promises";

import { app, BrowserWindow, dialog, ipcMain, Notification } from "electron";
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

// 阶段 3：分片并行下载参数
const CHUNK_COUNT = 6; // 默认分片数（4~8 之间）
const MAX_CHUNK_RETRIES = 2; // 单个分片最大重试次数
const UPDATE_TOTAL_TIMEOUT_MS = 30 * 60 * 1000; // 整个更新流程总超时（30 分钟），兜底防 checking 卡死
const PROGRESS_THROTTLE_MS = 200; // 进度回调节流间隔
const MIN_CHUNK_SIZE = 1024 * 1024; // 小于该大小的文件不分片，走单连接

/** 主进程 → 渲染进程的下载进度负载。 */
export interface WebDavUpdateProgress {
  phase: "downloading" | "verifying" | "done" | "error" | "cancelled";
  downloaded: number;
  total: number;
  percent: number;
  speedBps: number;
  route?: string;
  message?: string;
}

/** 单个下载分片的任务描述。 */
interface DownloadChunk {
  index: number;
  start: number;
  end: number; // 闭区间字节偏移
  chunkPath: string;
  assignedPrefix: string; // 该分片使用的线路前缀
}

/** 分片下载结果。 */
interface ChunkResult {
  chunk: DownloadChunk;
  ok: boolean;
  error?: string;
}

/** 单次 HTTP Range 请求的参数（供分片/降级复用）。 */
interface DownloadRange {
  start: number;
  end: number;
  chunkPath: string;
}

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
  private cancelled = false;
  private cancelListenerRegistered = false;

  // 进度聚合与节流
  private progressBytes = 0;
  private progressWindowBytes = 0;
  private progressWindowStart = 0;
  private lastProgressSentAt = 0;

  // 当前更新产生的临时文件（失败/取消时清理）
  private tempPaths: string[] = [];

  /**
   * @param getWindow 用于把 dialog 挂到主窗口；返回 null 时 dialog 不带父窗口。
   */
  constructor(private readonly getWindow: () => BrowserWindow | null = () => null) {}

  /** 记录初始化；调度统一由 UpdaterMain 在 portable 分支委托给 checkForUpdate。 */
  init(): void {
    this.registerCancelListener();
    this.logInfo("WebDAV 自动更新器已就绪");
  }

  /** 渲染进程可通过该 channel 取消正在进行的下载。 */
  private registerCancelListener(): void {
    if (this.cancelListenerRegistered) {
      return;
    }
    this.cancelListenerRegistered = true;
    ipcMain.on("webdavUpdateCancel", () => {
      this.logInfo("收到取消下载请求");
      this.cancelled = true;
    });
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

  /**
   * 下载 + 校验 + 替换 + 重启的完整流程。
   * 整个流程套一层总超时兜底：任何路径（含底层 Promise 永不 settle）都不会让 checking 永久为 true。
   * 临时目录名基于 asset.name 的稳定 hash（而非 Date.now），使中断后 Range 续传真正生效。
   */
  private async performUpdate(info: WebDavVersionInfo, asset: WebDavVersionAsset): Promise<void> {
    const nameHash = createHash("sha256").update(asset.name).digest("hex").slice(0, 16);
    const tempDir = path.join(tmpdir(), `bitwarden-webdav-${nameHash}`);
    try {
      mkdirSync(tempDir, { recursive: true });
    } catch (error) {
      this.logWarn(`创建临时目录失败: ${this.errorMessage(error)}`);
    }
    const tempExe = path.join(tempDir, path.basename(asset.name));

    this.tempPaths = [tempDir];
    this.progressBytes = 0;
    this.progressWindowBytes = 0;
    this.progressWindowStart = Date.now();
    this.lastProgressSentAt = 0;
    this.cancelled = false;

    const versionText = info.versionName ? info.versionName : `build ${info.buildNumber}`;

    try {
      await this.runWithTimeout(this.doUpdate(asset, tempExe, versionText), UPDATE_TOTAL_TIMEOUT_MS);
    } catch (error) {
      if (this.cancelled) {
        this.sendProgress(this.progressBytes, asset.size, "cancelled");
        this.logInfo("更新已取消或超时，当前版本未受影响");
      } else {
        this.logError("更新失败", error);
        this.sendProgress(this.progressBytes, asset.size, "error", this.errorMessage(error));
        dialog.showErrorBox(
          "更新失败",
          `自动更新未能完成：${this.errorMessage(error)}。当前版本未受影响。`,
        );
      }
      this.cleanupTempFiles();
    }
  }

  /** 实际更新流程，被 performUpdate 的总超时包裹。 */
  private async doUpdate(
    asset: WebDavVersionAsset,
    tempExe: string,
    versionText: string,
  ): Promise<void> {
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

    await this.downloadWithFailover(routes, targetUrl, tempExe, asset.size);
    if (this.cancelled) {
      throw new Error("下载已取消");
    }
    this.logInfo(`下载完成: ${tempExe}`);

    this.sendProgress(asset.size, asset.size, "verifying");
    const actualSha = await this.sha256File(tempExe);
    const expectedSha = (asset.sha256 ?? "").trim().toLowerCase();
    if (actualSha !== expectedSha) {
      rmSync(tempExe, { force: true });
      throw new Error(`SHA256 校验失败（期望 ${expectedSha}，实际 ${actualSha}），已删除下载文件`);
    }
    this.logInfo("SHA256 校验通过");

    this.sendProgress(asset.size, asset.size, "done");
    this.notifyDownloadComplete(versionText);
    this.replaceAndRestart(tempExe);
  }

  /** 给 promise 套总超时；超时时置 cancelled 以中止底层下载，并保证 promise 一定 settle。 */
  private runWithTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.cancelled = true;
        reject(new Error(`更新超时（${ms}ms）`));
      }, ms);
      promise.then(
        (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        (error) => {
          clearTimeout(timer);
          reject(error);
        },
      );
    });
  }

  /** 下载完成时用系统通知提示（下载在主进程常驻，UI 最小化也能收到）。 */
  private notifyDownloadComplete(versionText: string): void {
    try {
      if (Notification.isSupported()) {
        new Notification({
          title: "更新已下载",
          body: `${versionText} 已下载完成并通过校验，即将重启完成安装。`,
        }).show();
      }
    } catch (error) {
      this.logWarn(`发送下载完成通知失败: ${this.errorMessage(error)}`);
    }
  }

  /** 失败/取消时清理本次更新产生的临时目录与分片文件。 */
  private cleanupTempFiles(): void {
    for (const p of this.tempPaths) {
      try {
        rmSync(p, { force: true, recursive: true });
      } catch (error) {
        this.logWarn(`清理临时文件失败 ${p}: ${this.errorMessage(error)}`);
      }
    }
    this.tempPaths = [];
  }

  /** 累加下载字节并节流上报进度到渲染进程 + 更新任务栏进度条。 */
  private addProgress(bytes: number, total: number): void {
    this.progressBytes += bytes;
    this.sendProgress(this.progressBytes, total, "downloading");
  }

  /**
   * 主进程 → 渲染进程进度上报：webContents.send("webdavUpdateProgress", payload)。
   * 200ms 节流；下载中用 setProgressBar(percent/100)，完成/失败/取消用 setProgressBar(-1)。
   * 所有 UI 操作都 try/catch，绝不因窗口销毁等击穿主进程。
   */
  private sendProgress(
    downloaded: number,
    total: number,
    phase: WebDavUpdateProgress["phase"],
    message?: string,
  ): void {
    const now = Date.now();
    const percent = total > 0 ? Math.min(100, Math.round((downloaded * 100) / total)) : 0;

    if (phase === "downloading" && now - this.lastProgressSentAt < PROGRESS_THROTTLE_MS) {
      return;
    }
    this.lastProgressSentAt = now;

    let speedBps = 0;
    const windowMs = now - this.progressWindowStart;
    if (windowMs >= PROGRESS_THROTTLE_MS && downloaded >= this.progressWindowBytes) {
      speedBps = Math.round(((downloaded - this.progressWindowBytes) * 1000) / windowMs);
      this.progressWindowBytes = downloaded;
      this.progressWindowStart = now;
    }

    const payload: WebDavUpdateProgress = {
      phase,
      downloaded,
      total,
      percent,
      speedBps,
      message,
    };
    try {
      const win = this.getWindow();
      win?.webContents.send("webdavUpdateProgress", payload);
      if (win != null && !win.isDestroyed()) {
        win.setProgressBar(phase === "downloading" ? percent / 100 : -1);
      }
    } catch (error) {
      // 窗口可能已关闭；进度上报失败不应影响下载本身
      this.logWarn(`上报下载进度失败: ${this.errorMessage(error)}`);
    }
  }

  /**
   * 下载调度器：按测速把分片分配到线路，Promise.allSettled 并发下载；
   * 小文件（<1MB）或不支持 Range 时降级为单连接。任何失败都不击穿主进程。
   */
  private async downloadWithFailover(
    routes: RouteProbeResult[],
    targetUrl: string,
    destPath: string,
    expectedSize: number,
  ): Promise<void> {
    // 单连接兜底：优先用探测最快线路，逐线路切换
    const downloadSingle = async () => {
      let lastError: unknown = null;
      for (const route of routes) {
        if (this.cancelled) {
          throw new Error("下载已取消");
        }
        try {
          this.logInfo(`单连接下载，线路 ${route.id}`);
          this.progressBytes = 0; // 切换线路时进度从零重新累计
          const completed = await this.downloadRange(route.prefix + targetUrl, {
            start: 0,
            end: expectedSize > 0 ? expectedSize - 1 : -1,
            chunkPath: destPath,
          }, expectedSize, false, route.id);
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
    };

    // 文件过小、大小未知、或只有一条线路 → 直接单连接
    if (expectedSize <= 0 || expectedSize < MIN_CHUNK_SIZE || routes.length < 2) {
      await downloadSingle();
      return;
    }

    const chunkCount = Math.min(CHUNK_COUNT, routes.length * 2);
    const chunkSize = Math.ceil(expectedSize / chunkCount);
    const sorted = [...routes].sort((a, b) => b.throughputBytesPerSec - a.throughputBytesPerSec);

    const chunks: DownloadChunk[] = [];
    for (let index = 0; index < chunkCount; index++) {
      const start = index * chunkSize;
      const end = Math.min(expectedSize - 1, start + chunkSize - 1);
      if (start > end) {
        break;
      }
      // 轮转分配线路：快线路优先承担更多分片
      const route = sorted[index % sorted.length];
      chunks.push({
        index,
        start,
        end,
        chunkPath: `${destPath}.part${index}`,
        assignedPrefix: route.prefix,
      });
    }
    if (chunks.length === 0 || chunks[chunks.length - 1].end < expectedSize - 1) {
      // 覆盖不完整，降级单连接
      await downloadSingle();
      return;
    }

    this.tempPaths.push(...chunks.map((c) => c.chunkPath));
    this.logInfo(`分片并行下载：${chunks.length} 段 / ${routes.length} 条线路`);

    // 记录每个分片已下载字节，用于进度聚合与失败续传
    const chunkDownloaded = new Map<number, number>();
    const updateAggregateProgress = () => {
      let total = 0;
      for (const bytes of chunkDownloaded.values()) {
        total += bytes;
      }
      this.addProgress(total - this.progressBytes, expectedSize);
    };

    const runChunk = async (chunk: DownloadChunk): Promise<ChunkResult> => {
      // 若上一次失败已产生部分分片，则从 existing 处续传
      for (let attempt = 0; attempt <= MAX_CHUNK_RETRIES; attempt++) {
        if (this.cancelled) {
          return { chunk, ok: false, error: "下载已取消" };
        }
        try {
          let existing = 0;
          try {
            existing = existsSync(chunk.chunkPath) ? statSync(chunk.chunkPath).size : 0;
          } catch {
            existing = 0;
          }
          if (existing >= chunk.end - chunk.start + 1) {
            chunkDownloaded.set(chunk.index, chunk.end - chunk.start + 1);
            updateAggregateProgress();
            return { chunk, ok: true };
          }
          const completed = await this.downloadRange(
            chunk.assignedPrefix + targetUrl,
            { start: chunk.start + existing, end: chunk.end, chunkPath: chunk.chunkPath },
            chunk.end - chunk.start + 1,
            existing > 0,
            `分片${chunk.index}/${chunk.assignedPrefix || "direct"}`,
            (bytes) => {
              chunkDownloaded.set(chunk.index, existing + bytes);
              updateAggregateProgress();
            },
            existing,
          );
          if (completed) {
            return { chunk, ok: true };
          }
          // completed=false：低速/断线切换线路重试该段
          const next = routes[(chunk.index + attempt + 1) % routes.length];
          chunk.assignedPrefix = next.prefix;
          this.logWarn(`分片 ${chunk.index} 切换线路重试（第 ${attempt + 1} 次）`);
        } catch (error) {
          if (attempt === MAX_CHUNK_RETRIES) {
            return { chunk, ok: false, error: this.errorMessage(error) };
          }
        }
      }
      return { chunk, ok: false, error: "分片重试次数已用尽" };
    };

    const results = await Promise.allSettled(chunks.map((chunk) => runChunk(chunk)));
    if (this.cancelled) {
      throw new Error("下载已取消");
    }

    const failed = results.filter(
      (r) => r.status === "rejected" || (r.status === "fulfilled" && !r.value.ok),
    );
    if (failed.length > 0) {
      const detail = failed
        .map((r) => (r.status === "fulfilled" ? r.value.error : String(r.reason)))
        .filter(Boolean)
        .join("; ");
      throw new Error(`${failed.length} 个分片下载失败：${detail || "未知原因"}`);
    }

    // 流式拼接所有分片到目标文件，再整体做 SHA256 校验
    await this.assembleChunks(chunks, destPath);
  }

  /** 把已下载分片按顺序流式拼接成目标文件。 */
  private async assembleChunks(chunks: DownloadChunk[], destPath: string): Promise<void> {
    const output = createWriteStream(destPath, { flags: "w" });
    try {
      for (const chunk of chunks) {
        await pipeline(createReadStream(chunk.chunkPath), output, { end: false });
      }
      output.end();
      await new Promise<void>((resolve, reject) => {
        output.on("finish", resolve);
        output.on("error", reject);
      });
      this.logInfo(`分片拼接完成: ${destPath}`);
    } catch (error) {
      output.destroy();
      throw error;
    }
  }

  /**
   * 单段下载：支持整个文件或一个 Range 分片。
   *  - range 非空时要求 206（200 视为服务器忽略 Range，回退从头写）；
   *  - writeStream 始终注册 error 监听（修复未捕获异常闪退）；
   *  - finish/fail 用 writeStream.destroy() 收尾，resolve 在写入 flush 完成后进行（修复卡死且不损坏数据）；
   *  - 监听 res close/aborted，低速/空闲主动放弃触发线路切换。
   */
  private downloadRange(
    url: string,
    range: { start: number; end: number; chunkPath: string },
    expectedBytes: number,
    append: boolean,
    routeName: string,
    onBytes?: (downloaded: number) => void,
    existingInChunk = 0,
  ): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      let settled = false;
      let writeStream: WriteStream | null = null;
      let response: IncomingMessage | null = null;
      let monitor: ReturnType<typeof setInterval> | null = null;
      let downloaded = 0; // 本次请求实际写入的字节数
      let lastTickBytes = 0;
      let slowTicks = 0;
      let idleTicks = 0;

      const headers: Record<string, string> =
        range.end >= range.start ? { Range: `bytes=${range.start}-${range.end}` } : {};

      const finish = (ok: boolean) => {
        if (settled) {
          return;
        }
        settled = true;
        if (monitor != null) {
          clearInterval(monitor);
        }
        if (ok) {
          // 成功：等待写入流 flush 完成后再 resolve，确保上层 SHA256 校验读到完整文件。
          // 用 once("finish") + 短超时兜底：正常路径靠 finish，异常路径靠超时避免 Promise 永不 settle。
          if (writeStream != null && !writeStream.destroyed && !writeStream.writableEnded) {
            const ws = writeStream;
            let flushed = false;
            const complete = (success: boolean) => {
              if (flushed) {
                return;
              }
              flushed = true;
              clearTimeout(timer);
              resolve(success);
            };
            const timer = setTimeout(() => complete(true), 3000); // 兜底：避免 finish 丢失导致卡死
            ws.once("finish", () => complete(true));
            ws.once("error", () => complete(false));
            ws.end();
          } else {
            resolve(true);
          }
        } else {
          // 失败：中断连接并直接 destroy 写流，不等 finish
          if (response != null && !response.destroyed) {
            response.destroy();
          }
          if (writeStream != null && !writeStream.destroyed) {
            writeStream.destroy();
          }
          resolve(false);
        }
      };

      const fail = (reason: string) => {
        this.logWarn(`下载中断（${reason}），${routeName} 已下载 ${downloaded}/${expectedBytes}`);
        finish(false);
      };

      this.httpGet(url, headers, DOWNLOAD_TTFB_TIMEOUT_MS).then(
        ({ response: res, statusCode }) => {
          if (settled) {
            res.resume();
            return;
          }
          response = res;

          const isRangeRequest = headers.Range != null;
          if (isRangeRequest && statusCode !== 206 && statusCode !== 200) {
            fail(`Range 请求返回 HTTP ${statusCode}`);
            return;
          }
          if (!isRangeRequest && statusCode !== 200) {
            fail(`HTTP ${statusCode}`);
            return;
          }

          // 服务器忽略 Range（返回 200）时从头覆盖；206 才续传。
          const useAppend = append && statusCode === 206;
          if (!useAppend) {
            // 从头写入：段内已存在字节作废，进度从零开始
            existingInChunk = 0;
            downloaded = 0;
          }
          lastTickBytes = downloaded;
          writeStream = createWriteStream(range.chunkPath, { flags: useAppend ? "a" : "w" });

          // 关键修复：writeStream 的 error 事件必须被监听，否则 ENOSPC/EACCES 击穿主进程
          writeStream.on("error", (error) => fail(`写入失败: ${this.errorMessage(error)}`));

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
            if (writeStream != null && !writeStream.write(chunk)) {
              res.pause();
              writeStream.once("drain", () => res.resume());
            }
            const totalInChunk = existingInChunk + downloaded;
            if (onBytes != null) {
              onBytes(totalInChunk);
            } else {
              // 单连接：直接把绝对进度上报（progressBytes 初始为 0）
              this.progressBytes = totalInChunk;
              this.sendProgress(this.progressBytes, expectedBytes, "downloading");
            }
            if (expectedBytes > 0 && totalInChunk >= expectedBytes) {
              finish(true);
            }
          });
          res.on("end", () => {
            if (settled) {
              return;
            }
            if (expectedBytes > 0 && existingInChunk + downloaded < expectedBytes) {
              fail("连接提前结束，文件未下载完整");
            } else {
              finish(true);
            }
          });
          res.on("error", (error) => fail(this.errorMessage(error)));
          // 关键修复：监听 close/aborted，连接被对端中断时主动收尾，避免 Promise 永不 settle
          res.on("aborted", () => fail("连接被对端中断"));
          res.on("close", () => {
            if (!settled && (response?.complete ?? false) === false) {
              fail("连接在传输完成前关闭");
            }
          });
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
