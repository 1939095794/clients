/**
 * WebDAV 版自动更新常量。
 *
 * 这些常量供 portable 桌面端的自动更新逻辑使用。除 WEBDAV_BUILD_NUMBER 外均为固定值；
 * WEBDAV_BUILD_NUMBER 会在 CI 构建期被脚本改写为 github.run_number（见下方行注释）。
 */
export const WEBDAV_OWNER = "1939095794";
export const WEBDAV_REPO = "clients";
export const WEBDAV_BUILD_NUMBER = 0; // CI 用 github.run_number 替换此处的 0
export const WEBDAV_ASSET_PREFIX = "Bitwarden-Portable-";
