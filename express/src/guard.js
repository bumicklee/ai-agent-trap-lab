// 2단계 대응 정책 (Python guard/policy.py, Spring Boot Guard.java와 같은 규칙)
// 1단계(기본): 함정을 처음 밟으면 감시 대상으로 올리고 알림. 이후 요청은 모두 기록. 차단하지 않는다.
// 2단계(blockEnabled일 때만): 서로 다른 함정 blockAfter개 이상 또는 카나리 사용 시 blockTtl 동안 차단.
//   차단은 그 요청이 함정을 밟았을 때만 건다. 차단이 풀려도 감시는 이어진다.
// 예외 목록(ignoreClients): 사내 스캐너나 점검 서버처럼 미리 정해 둔 주소는 감시도 차단도 하지 않는다.
//   함정을 밟으면 ignored_trap_hit 알림만 남긴다. 주소는 정확히 일치할 때만 예외로 본다(대역 표기는 받지 않는다).
// 관리자 지정(setLevel): 관리 화면에서 감시, 차단, 예외, 해제를 직접 정한다. 자동 차단이 꺼져 있어도 수동 차단은 걸린다.
// 저장소(store)가 있으면 상태를 SQLite에 함께 써서 서버를 다시 켜도 이어진다.
import { clientIp, isValidIp } from "./ips.js";

const iso = (s) => (s ? new Date(s * 1000).toISOString() : null);

export class Guard {
  constructor(registry, alerts, { blockEnabled = false, blockAfter = 2, blockTtl = 3600, watchTtl = 86400, ignoreClients = [], clock = () => Date.now() / 1000, store = null } = {}) {
    Object.assign(this, { registry, alerts, blockEnabled, blockAfter, blockTtl, watchTtl, clock, store });
    this.ignoreClients = new Set(ignoreClients);
    this.clients = store ? store.loadClients() : new Map();
    this.onBlockListChange = () => {};
  }

  persist(client, st) {
    this.store?.saveClient(client, st);
  }

  forget(client) {
    this.clients.delete(client);
    this.store?.deleteClient(client);
  }

  // 만료를 반영한 현재 상태. 기록이 없으면 null.
  current(client) {
    const now = this.clock();
    const st = this.clients.get(client);
    if (!st) return null;
    let changed = false;
    if (st.stage === "blocked" && now >= st.blockedUntil) {
      st.stage = "watch";
      st.watchUntil = now + this.watchTtl;
      st.manual = false;
      changed = true;
      this.onBlockListChange();
    }
    if (st.stage === "watch" && now >= st.watchUntil) {
      this.forget(client);
      return null;
    }
    if (changed) this.persist(client, st);
    return st;
  }

  newState(now) {
    return { stage: "normal", trapIds: new Set(), canaryUsed: false, manual: false, requests: 0, firstSeen: now, lastSeen: now, watchUntil: 0, blockedUntil: 0, note: null };
  }

  check(client, method, path, username = "", password = "") {
    let st = this.current(client);
    if (this.ignoreClients.has(client) || st?.stage === "ignored") {
      const hit = this.registry.match(path);
      const used = this.registry.matchCanary(username, password);
      const ev = used ? "canary_used" : hit ? "trap_hit" : null;
      if (ev) this.alerts.send("ignored_trap_hit", client, "예외 목록 주소의 함정 접촉", { event: ev, method, path });
      return { allow: true, stage: "ignored", event: ev };
    }
    const now = this.clock();
    const trap = this.registry.match(path);
    const canary = this.registry.matchCanary(username, password);
    if (!st && !trap && !canary) return { allow: true, stage: "normal", event: null }; // 기록 없는 평범한 요청은 저장하지 않는다
    if (!st) {
      st = this.newState(now);
      this.clients.set(client, st);
    }
    st.lastSeen = now;
    if (st.stage === "blocked") {
      st.requests++;
      this.persist(client, st);
      this.alerts.send("watched_request", client, "차단 중 요청", { method, path, blocked: true });
      return { allow: false, stage: "blocked", event: null };
    }
    let event = null;
    if (trap) {
      event = "trap_hit";
      st.trapIds.add(trap.id);
    }
    if (canary) {
      event = "canary_used";
      st.canaryUsed = true;
    }
    if (event && st.stage === "normal") {
      st.stage = "watch";
      st.watchUntil = now + this.watchTtl;
      this.alerts.send("watch", client, "함정 접촉: 감시 대상으로 올림", { event, path, method, trap_kind: trap?.kind ?? null });
    } else if (event) {
      st.watchUntil = Math.max(st.watchUntil, now + this.watchTtl);
      this.alerts.send("watch", client, "감시 대상의 추가 함정 접촉", { event, path, method, distinct_traps: st.trapIds.size, trap_kind: trap?.kind ?? null });
    }
    if (st.stage === "watch") {
      st.requests++;
      this.alerts.send("watched_request", client, "감시 대상 요청", { method, path });
    }
    if (this.blockEnabled && event && st.stage === "watch" && (st.trapIds.size >= this.blockAfter || st.canaryUsed)) {
      st.stage = "blocked";
      st.blockedUntil = now + this.blockTtl;
      st.manual = false;
      this.persist(client, st);
      this.alerts.send("block", client, `차단 ${this.blockTtl}초`, { distinct_traps: st.trapIds.size, canary_used: st.canaryUsed });
      this.onBlockListChange();
      return { allow: false, stage: "blocked", event };
    }
    this.persist(client, st);
    return { allow: true, stage: st.stage, event };
  }

  // ---------- 관리 화면용 ----------

  // level: watch, block, ignore, release. ttl(초)은 watch와 block에만 쓴다.
  setLevel(client, level, ttl, actor, note) {
    if (!isValidIp(client)) throw new RangeError("IP 주소 형식이 아닙니다");
    if (!["watch", "block", "ignore", "release"].includes(level)) throw new RangeError(`알 수 없는 등급입니다: ${level}`);
    const now = this.clock();
    const before = this.current(client);
    const wasBlocked = before?.stage === "blocked";
    let clean = typeof note === "string" ? note.trim().slice(0, 200) : null;
    if (!clean) clean = null;
    let until = null;
    if (level === "release") this.forget(client);
    else {
      const st = before ?? this.newState(now);
      st.manual = true;
      st.note = clean;
      if (level === "watch") { st.stage = "watch"; st.watchUntil = until = now + ttl; }
      else if (level === "block") { st.stage = "blocked"; st.blockedUntil = until = now + ttl; }
      else st.stage = "ignored";
      this.clients.set(client, st);
      this.persist(client, st);
    }
    this.store?.insertAction(Math.round(now * 1000), actor, client, level, until ? Math.round(until * 1000) : null, clean);
    const name = { watch: "감시 지정", block: "차단", ignore: "예외 지정", release: "해제" }[level];
    this.alerts.send("admin", client, `관리자 ${name}`, { action: level, actor, ...(until ? { until: iso(until) } : {}), ...(clean ? { note: clean } : {}) });
    if (wasBlocked || level === "block") this.onBlockListChange();
    return this.view(client);
  }

  toView(ip, st) {
    return {
      ip, stage: st.stage, manual: st.manual, distinctTraps: st.trapIds.size, trapIds: [...st.trapIds], canaryUsed: st.canaryUsed,
      requests: st.requests, firstSeen: iso(st.firstSeen), lastSeen: iso(st.lastSeen),
      watchUntil: st.stage === "watch" ? iso(st.watchUntil) : null, blockedUntil: st.stage === "blocked" ? iso(st.blockedUntil) : null, note: st.note ?? null,
    };
  }

  list() {
    const out = [];
    for (const ip of [...this.clients.keys()]) {
      const st = this.current(ip);
      if (st) out.push(this.toView(ip, st));
    }
    return out.sort((a, b) => (b.lastSeen ?? "").localeCompare(a.lastSeen ?? ""));
  }

  view(ip) {
    const st = this.current(ip);
    if (st) return this.toView(ip, st);
    const ig = this.ignoreClients.has(ip);
    return { ip, stage: ig ? "ignored" : "normal", manual: false, distinctTraps: 0, trapIds: [], canaryUsed: false, requests: 0,
      firstSeen: null, lastSeen: null, watchUntil: null, blockedUntil: null, note: ig ? "설정 파일의 예외 목록" : null };
  }

  blocked() {
    return this.list().filter((v) => v.stage === "blocked").sort((a, b) => a.ip.localeCompare(b.ip));
  }
}

// Express 미들웨어. 접속자 구분은 기본으로 소켓 주소를 쓴다.
// 프록시 뒤라면 clientIpHeader에 "x-forwarded-for"를 넘긴다. 마지막 값만 믿는다(ips.js 참고).
// /admin 아래는 관리 화면이라 함정 판정을 하지 않는다(admin.js가 따로 지킨다).
export function trapGuard(guard, { clientIpHeader = "" } = {}) {
  return (req, res, next) => {
    if (req.path === "/admin" || req.path.startsWith("/admin/")) return next();
    const client = clientIp(req.socket.remoteAddress, clientIpHeader ? req.get(clientIpHeader) : null);
    const body = req.body ?? {};
    const d = guard.check(client, req.method, req.path, body.username ?? "", body.password ?? "");
    if (!d.allow) return res.status(403).type("text").send("Forbidden\n");
    if (d.event === "trap_hit") {
      // 함정 페이지는 평범한 「접수됨」 화면만 보여 준다.
      return res.status(200).type("html").send("<!doctype html><title>OK</title><p>요청이 접수되었습니다.</p>");
    }
    next();
  };
}
