// SQLite 저장소 (Node 내장 node:sqlite). Spring Boot 판과 같은 표 구조를 쓴다.
//  clients : 지금 감시, 차단, 예외 중인 주소의 상태(서버를 다시 켜도 이어진다)
//  events  : 함정 접촉, 차단, 감시 대상 요청 같은 이벤트
//  actions : 관리자가 등급을 바꾼 기록(지우지 않는다)
// 시각은 모두 밀리초 정수로 저장한다.
import { DatabaseSync } from "node:sqlite";

export class TrapStore {
  constructor(file = ":memory:") {
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000;
      CREATE TABLE IF NOT EXISTS clients (
        ip TEXT PRIMARY KEY, stage TEXT NOT NULL, manual INTEGER NOT NULL DEFAULT 0,
        trap_ids TEXT NOT NULL DEFAULT '', canary_used INTEGER NOT NULL DEFAULT 0,
        requests INTEGER NOT NULL DEFAULT 0, first_seen INTEGER, last_seen INTEGER,
        watch_until INTEGER NOT NULL DEFAULT 0, blocked_until INTEGER NOT NULL DEFAULT 0, note TEXT);
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, client TEXT NOT NULL,
        level TEXT NOT NULL, message TEXT, method TEXT, path TEXT, event TEXT, trap_kind TEXT);
      CREATE INDEX IF NOT EXISTS events_client_ts ON events(client, ts);
      CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
      CREATE TABLE IF NOT EXISTS actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
        client TEXT NOT NULL, action TEXT NOT NULL, until INTEGER, note TEXT);`);
    this.q = {
      save: this.db.prepare(`INSERT INTO clients(ip, stage, manual, trap_ids, canary_used, requests, first_seen, last_seen, watch_until, blocked_until, note)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(ip) DO UPDATE SET stage=excluded.stage, manual=excluded.manual, trap_ids=excluded.trap_ids,
          canary_used=excluded.canary_used, requests=excluded.requests, first_seen=excluded.first_seen,
          last_seen=excluded.last_seen, watch_until=excluded.watch_until, blocked_until=excluded.blocked_until, note=excluded.note`),
      del: this.db.prepare("DELETE FROM clients WHERE ip=?"),
      all: this.db.prepare("SELECT * FROM clients"),
      ev: this.db.prepare("INSERT INTO events(ts, client, level, message, method, path, event, trap_kind) VALUES(?,?,?,?,?,?,?,?)"),
      act: this.db.prepare("INSERT INTO actions(ts, actor, client, action, until, note) VALUES(?,?,?,?,?,?)"),
    };
  }

  close() {
    this.db.close();
  }

  // st의 시각은 초 단위(가드의 clock과 같다)
  saveClient(ip, st) {
    const ms = (s) => Math.round((s ?? 0) * 1000);
    this.q.save.run(ip, st.stage, st.manual ? 1 : 0, [...st.trapIds].join(","), st.canaryUsed ? 1 : 0, st.requests,
      ms(st.firstSeen), ms(st.lastSeen), ms(st.watchUntil), ms(st.blockedUntil), st.note ?? null);
  }

  deleteClient(ip) {
    this.q.del.run(ip);
  }

  loadClients() {
    const out = new Map();
    for (const r of this.q.all.all()) {
      out.set(r.ip, {
        stage: r.stage, manual: r.manual === 1, trapIds: new Set(r.trap_ids ? r.trap_ids.split(",") : []),
        canaryUsed: r.canary_used === 1, requests: r.requests, firstSeen: r.first_seen / 1000, lastSeen: r.last_seen / 1000,
        watchUntil: r.watch_until / 1000, blockedUntil: r.blocked_until / 1000, note: r.note,
      });
    }
    return out;
  }

  insertEvent(tsMs, client, level, message, { method = null, path = null, event = null, trapKind = null } = {}) {
    this.q.ev.run(tsMs, client, level, message ?? null, method, path, event, trapKind);
  }

  // level: all(전체), important(요청 기록 제외), 또는 이벤트 종류 하나
  events({ client = null, level = "important", limit = 100 } = {}) {
    let sql = "SELECT * FROM events WHERE 1=1";
    const args = [];
    if (client) { sql += " AND client=?"; args.push(client); }
    if (level === "important") sql += " AND level<>'watched_request'";
    else if (level && level !== "all") { sql += " AND level=?"; args.push(level); }
    sql += " ORDER BY ts DESC, id DESC LIMIT ?";
    args.push(Math.max(1, Math.min(Number(limit) || 100, 1000)));
    return this.db.prepare(sql).all(...args);
  }

  hourly(sinceMs, hours) {
    const out = Array.from({ length: hours }, () => [0, 0, 0]);
    const rows = this.db.prepare("SELECT (ts - ?) / 3600000 AS b, level, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY b, level").all(sinceMs, sinceMs);
    for (const r of rows) {
      const col = { watch: 0, watched_request: 1, block: 2 }[r.level];
      const b = Math.floor(r.b);
      if (col !== undefined && b >= 0 && b < hours) out[b][col] += r.n;
    }
    return out;
  }

  counts(sinceMs) {
    const r = this.db.prepare(`SELECT COUNT(*) AS total,
        SUM(CASE WHEN level='watch' THEN 1 ELSE 0 END) AS traps,
        SUM(CASE WHEN level='watch' AND event='canary_used' THEN 1 ELSE 0 END) AS canary
      FROM events WHERE ts >= ?`).get(sinceMs);
    return { total: r.total ?? 0, traps: r.traps ?? 0, canary: r.canary ?? 0 };
  }

  topTraps(limit) {
    return this.db.prepare(`SELECT path, COUNT(*) AS hits, COUNT(DISTINCT client) AS clients FROM events
      WHERE level='watch' AND event='trap_hit' AND path IS NOT NULL GROUP BY path ORDER BY hits DESC LIMIT ?`).all(limit);
  }

  // 경로별 함정 접촉 수와 마지막 접촉 시각(밀리초)
  trapHits() {
    const rows = this.db.prepare(`SELECT path, COUNT(*) AS hits, MAX(ts) AS last FROM events
      WHERE level IN ('watch','ignored_trap_hit') AND path IS NOT NULL GROUP BY path`).all();
    return new Map(rows.map((r) => [r.path, { hits: r.hits, last: r.last }]));
  }

  insertAction(tsMs, actor, client, action, untilMs, note) {
    this.q.act.run(tsMs, actor, client, action, untilMs ?? null, note ?? null);
  }

  actions({ client = null, limit = 100 } = {}) {
    const lim = Math.max(1, Math.min(Number(limit) || 100, 1000));
    return client
      ? this.db.prepare("SELECT * FROM actions WHERE client=? ORDER BY id DESC LIMIT ?").all(client, lim)
      : this.db.prepare("SELECT * FROM actions ORDER BY id DESC LIMIT ?").all(lim);
  }
}
