// 可注入的模拟时钟：墙钟 / boot_id / boottime 三轴独立可控，
// 用于模拟回拨、前跳、跨 boot、暂停恢复（suspend：boottime 与墙钟
// 推进、进程未运行）。仅测试与场景脚本使用，非生产组件。
export class FakeClock {
  constructor({ wallMs, bootId = 'boot-1', boottimeMs = 0 } = {}) {
    this.wallMs = wallMs;
    this.bootIdValue = bootId;
    this.boottimeMsValue = boottimeMs;
  }
  nowWallMs() { return this.wallMs; }
  bootId() { return this.bootIdValue; }
  boottimeMs() { return this.boottimeMsValue; }

  // 正常流逝：墙钟与 boottime 同步推进。
  advance(ms) { this.wallMs += ms; this.boottimeMsValue += ms; return this; }
  // 墙钟回拨（NTP 校正/人为）：boottime 不受影响。
  rollbackWall(ms) { this.wallMs -= ms; return this; }
  forwardWall(ms) { this.wallMs += ms; return this; }
  setWall(ms) { this.wallMs = ms; return this; }
  // 暂停恢复：suspend 期间 boottime 与墙钟都流逝，进程未执行。
  suspend(ms) { this.wallMs += ms; this.boottimeMsValue += ms; return this; }
  // 跨 boot（VM 重启/替换）：新 boot_id，boottime 重置，墙钟任意。
  reboot({ bootId, wallMs } = {}) {
    this.bootIdValue = bootId;
    this.boottimeMsValue = 0;
    if (wallMs !== undefined) this.wallMs = wallMs;
    return this;
  }
}
