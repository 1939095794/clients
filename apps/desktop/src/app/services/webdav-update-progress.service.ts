import { Injectable, NgZone } from "@angular/core";

import { CenterPositionStrategy, DialogRef, DialogService } from "@bitwarden/components";
import { LogService } from "@bitwarden/logging";

import {
  WebdavUpdateProgressData,
  WebdavUpdateProgressDialogComponent,
  WebdavUpdateProgressDialogData,
} from "../components/webdav-update-progress-dialog.component";

/**
 * 监听主进程的 WebDAV 下载进度（webdavUpdateProgress channel），
 * 首次收到 downloading 时打开进度对话框，随后实时更新，终态后自动关闭对话框。
 */
@Injectable({ providedIn: "root" })
export class WebdavUpdateProgressService {
  private cleanup: (() => void) | null = null;
  private dialogRef: DialogRef<void, WebdavUpdateProgressDialogComponent> | null = null;
  private initialized = false;

  constructor(
    private ngZone: NgZone,
    private dialogService: DialogService,
    private logService: LogService,
  ) {}

  init(): void {
    if (this.initialized) {
      return;
    }
    this.initialized = true;

    try {
      this.cleanup = ipc.platform.onWebdavUpdateProgress((progress) => {
        this.ngZone.run(() => this.handleProgress(progress));
      });
    } catch (error) {
      this.logService.error("监听 WebDAV 更新进度失败", error);
    }
  }

  private handleProgress(progress: WebdavUpdateProgressData): void {
    if (this.dialogRef == null) {
      // 只有进入下载/校验阶段才弹框；完成/失败/取消的首帧不弹框。
      if (progress.phase !== "downloading" && progress.phase !== "verifying") {
        return;
      }
      this.dialogRef = this.dialogService.open<
        void,
        WebdavUpdateProgressDialogData,
        WebdavUpdateProgressDialogComponent
      >(WebdavUpdateProgressDialogComponent, {
        data: { initial: progress },
        positionStrategy: new CenterPositionStrategy(),
        disableClose: false,
      });
      // 用户手动关闭对话框时不重复打开；这里仅清空引用。
      void this.dialogRef.closed.subscribe(() => {
        this.dialogRef = null;
      });
      return;
    }

    const instance = this.dialogRef.componentInstance as WebdavUpdateProgressDialogComponent | null;
    instance?.update(progress);

    if (progress.phase === "done" || progress.phase === "error" || progress.phase === "cancelled") {
      // 终态保留对话框让用户看到结果，由用户点"关闭"关闭；这里不再自动关闭。
    }
  }

  ngOnDestroy(): void {
    this.cleanup?.();
    this.cleanup = null;
  }
}
