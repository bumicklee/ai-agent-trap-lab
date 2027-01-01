// 알림. JSONL 파일에 남기고, 저장소가 있으면 SQLite events 표에도 넣는다(관리 화면이 읽는다).
// 운영에서는 이 자리에 메일, 메신저, SNS를 붙인다.
import { appendFileSync, existsSync, readFileSync } from "node:fs";

export class AlertSink {
  constructor(path, { echo = false, store = null } = {}) {
    this.path = path;
    this.echo = echo;
    this.store = store;
  }

  send(level, client, message, detail = {}) {
    const now = Date.now();
    const rec = { ts: new Date(now).toISOString(), level, client, message, ...detail };
    appendFileSync(this.path, JSON.stringify(rec) + "\n");
    this.store?.insertEvent(now, client, level, message, {
      method: detail.method ?? null, path: detail.path ?? null, event: detail.event ?? null, trapKind: detail.trap_kind ?? null,
    });
    if (this.echo && level !== "watched_request") console.error(`[ALERT:${level}] ${client} ${message}`);
    return rec;
  }

  read() {
    if (!existsSync(this.path)) return [];
    return readFileSync(this.path, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  }
}
