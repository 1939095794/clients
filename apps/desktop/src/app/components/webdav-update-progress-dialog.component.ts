import { Component, Inject, signal } from "@angular/core";

import {
  ButtonModule,
  DIALOG_DATA,
  DialogModule,
  DialogRef,
  ProgressBarComponent,
} from "@bitwarden/components";
import { I18nPipe } from "@bitwarden/ui-common";

/** 进度负载，由主进程 webdavUpdateProgress channel 推送。 */
export type WebdavUpdateProgressData = {
  phase: "downloading" | "verifying" | "done" | "error" | "cancelled";
  downloaded: number;
  total: number;
  percent: number;
  speedBps: number;
  route?: string;
  message?: string;
};

export type WebdavUpdateProgressDialogData = {
  /** 初始进度，通常是一条 downloading 消息。 */
  initial: WebdavUpdateProgressData;
};

// FIXME(https://bitwarden.atlassian.net/browse/CL-764): Migrate to OnPush
// eslint-disable-next-line @angular-eslint/prefer-on-push-component-change-detection
@Component({
  templateUrl: "webdav-update-progress-dialog.component.html",
  imports: [I18nPipe, ButtonModule, DialogModule, ProgressBarComponent],
})
export class WebdavUpdateProgressDialogComponent {
  /** signal 便于 service 从外部推送进度时触发模板更新。 */
  readonly progress = signal<WebdavUpdateProgressData>(this.data.initial);

  constructor(
    @Inject(DIALOG_DATA) protected data: WebdavUpdateProgressDialogData,
    protected dialogRef: DialogRef<void>,
  ) {}

  /** 由 service 调用以更新显示。 */
  update(progress: WebdavUpdateProgressData) {
    this.progress.set(progress);
  }

  /** 是否已进入终态（完成/失败/取消），用于显示关闭按钮。 */
  get isFinished(): boolean {
    const phase = this.progress().phase;
    return phase === "done" || phase === "error" || phase === "cancelled";
  }

  /** 人类可读的下载速度。 */
  get speedText(): string {
    const bps = this.progress().speedBps;
    if (bps >= 1024 * 1024) {
      return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
    }
    if (bps >= 1024) {
      return `${(bps / 1024).toFixed(0)} KB/s`;
    }
    return `${bps} B/s`;
  }

  cancel() {
    ipc.platform.cancelWebdavUpdate();
  }
}
