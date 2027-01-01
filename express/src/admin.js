// 관리 화면 (/admin). 화면 파일은 Spring Boot 판과 같은 ../../shared/admin-ui 를 쓴다.
//  1) 소켓 주소가 127.0.0.1(또는 ::1)이 아니면 404. 원격에서는 SSH 터널로 들어온다.
//  2) 보안 헤더: 외부 스크립트 금지(CSP), 다른 사이트 안에 띄우기 금지, 캐시 금지.
//  3) /admin/api 는 로그인 세션이 필요하고, 값을 바꾸는 요청은 CSRF 토큰과 JSON 본문이 있어야 한다.
//  4) 비밀번호가 없으면 켤 때마다 새로 만들어 콘솔에 한 번 보여 준다. 5번 틀리면 5분 잠근다.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { isLoopback, isValidIp } from "./ips.js";

const UI_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "shared", "admin-ui");
const COOKIE = "tg_admin";
const IDLE = 30 * 60 * 1000;
const ABSOLUTE = 8 * 3600 * 1000;
const MAX_FAILS = 5;
const LOCK = 5 * 60 * 1000;
const MIN_TTL = 60;
const MAX_TTL = 30 * 24 * 3600;

const sha = (s) => createHash("sha256").update(String(s), "utf8").digest();
const token = (n) => randomBytes(n).toString("base64url");
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const cookieOf = (req) => (req.headers.cookie ?? "").split(";").map((c) => c.trim().split("=")).find(([k]) => k === COOKIE)?.[1] ?? null;
const iso = (ms) => (ms == null ? null : new Date(ms).toISOString());

export function adminRouter({ guard, store, registry, exporter, rotator, settings, password }) {
  let pw = password;
  if (!pw) {
    pw = token(15);
    console.warn(`ADMIN_PASSWORD가 비어 있어 이번 실행에만 쓸 관리자 비밀번호를 만들었습니다: ${pw}`);
  } else if (pw.length < 12) console.warn("관리자 비밀번호가 12자보다 짧습니다. 운영에서는 길게 바꾸세요.");
  const pwHash = sha(pw);
  const sessions = new Map();
  const fails = new Map();
  const locked = new Map();

  const session = (t) => {
    const s = t && sessions.get(t);
    if (!s) return null;
    const now = Date.now();
    if (now > s.lastSeen + IDLE || now > s.created + ABSOLUTE) { sessions.delete(t); return null; }
    s.lastSeen = now;
    return s;
  };
  const setCookie = (req, res, value, maxAge) =>
    res.set("Set-Cookie", `${COOKIE}=${value}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${req.secure ? "; Secure" : ""}`);

  const r = express.Router();
  r.use((req, res, next) => {
    if (!isLoopback(req.socket.remoteAddress)) return res.status(404).end();
    res.set({
      "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
      "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    });
    next();
  });
  r.get("/", (req, res) => (req.originalUrl === "/admin" ? res.redirect("/admin/") : res.sendFile(join(UI_DIR, "index.html"))));
  r.use(express.static(UI_DIR, { index: false, dotfiles: "deny" }));

  const api = express.Router();
  api.use(express.json({ limit: "4kb" }));
  api.use((req, res, next) => {
    const write = !["GET", "HEAD"].includes(req.method);
    if (write && req.path !== "/logout" && !req.is("application/json")) return res.status(415).json({ error: "JSON 본문만 받습니다" });
    if (["/login", "/session"].includes(req.path)) return next();
    const s = session(cookieOf(req));
    if (!s) return res.status(401).json({ error: "로그인이 필요합니다" });
    if (write && !same(s.csrf, req.get("x-csrf-token"))) return res.status(403).json({ error: "CSRF 토큰이 맞지 않습니다. 화면을 새로 고치세요" });
    next();
  });

  api.get("/session", (req, res) => {
    const s = session(cookieOf(req));
    res.json(s ? { authenticated: true, csrf: s.csrf } : { authenticated: false });
  });
  api.post("/login", (req, res) => {
    const remote = req.socket.remoteAddress;
    const until = locked.get(remote) ?? 0;
    if (until > Date.now()) return res.status(429).json({ error: `로그인을 여러 번 틀려 잠시 막았습니다. ${Math.ceil((until - Date.now()) / 60000)}분 뒤에 다시 하세요` });
    const given = req.body?.password;
    if (typeof given !== "string" || !timingSafeEqual(sha(given), pwHash)) {
      const n = (fails.get(remote) ?? 0) + 1;
      if (n >= MAX_FAILS) { locked.set(remote, Date.now() + LOCK); fails.delete(remote); console.warn(`관리자 로그인 ${MAX_FAILS}번 실패로 ${remote} 주소를 5분 잠갔습니다`); }
      else fails.set(remote, n);
      return res.status(401).json({ error: "비밀번호가 맞지 않습니다" });
    }
    fails.delete(remote);
    const now = Date.now();
    const s = { token: token(32), csrf: token(24), created: now, lastSeen: now };
    sessions.set(s.token, s);
    setCookie(req, res, s.token, ABSOLUTE / 1000);
    res.json({ csrf: s.csrf });
  });
  api.post("/logout", (req, res) => {
    sessions.delete(cookieOf(req));
    setCookie(req, res, "", 0);
    res.json({ ok: true });
  });

  api.get("/summary", (req, res) => {
    const list = guard.list();
    const n = (s) => list.filter((v) => v.stage === s).length;
    const extraIgnored = [...guard.ignoreClients].filter((ip) => !list.some((v) => v.ip === ip)).length;
    const now = Date.now();
    const since = Math.floor(now / 3600000) * 3600000 - 23 * 3600000;
    const c = store.counts(now - 24 * 3600000);
    const hb = store.hourly(since, 24);
    res.json({
      server: "Express",
      stats: { watch: n("watch"), blocked: n("blocked"), ignored: n("ignored") + extraIgnored, events24h: c.total, trapHits24h: c.traps, canary24h: c.canary },
      settings: { ...settings, blockEnabled: guard.blockEnabled, blockAfter: guard.blockAfter, blockTtlSeconds: guard.blockTtl, watchTtlSeconds: guard.watchTtl, ignoreIps: [...guard.ignoreClients].sort(), exportDir: exporter.exportDir ?? "", rotateDays: rotator.rotateDays, retiredKeepDays: rotator.keepDays },
      hourly: hb.map(([trap, watched, block], i) => ({ hour: iso(since + i * 3600000), trap, watched, block })),
      topTraps: store.topTraps(6).map((t) => ({ path: t.path, kind: registry.match(t.path)?.kind ?? null, hits: t.hits, clients: t.clients })),
      trapCount: registry.traps.length,
    });
  });

  api.get("/clients", (req, res) => {
    const all = guard.list();
    for (const ip of guard.ignoreClients) if (!all.some((v) => v.ip === ip)) all.push(guard.view(ip));
    const stage = String(req.query.stage ?? "all");
    const q = String(req.query.q ?? "").trim();
    const counts = { all: all.length, watch: 0, blocked: 0, ignored: 0 };
    for (const v of all) if (v.stage in counts) counts[v.stage]++;
    res.json({ counts, items: all.filter((v) => (stage === "all" || v.stage === stage) && (!q || v.ip.includes(q))) });
  });

  const evOut = (rows) => rows.map((e) => ({ id: e.id, ts: iso(e.ts), client: e.client, level: e.level, message: e.message, method: e.method, path: e.path, event: e.event, trapKind: e.trap_kind }));
  const actOut = (rows) => rows.map((a) => ({ id: a.id, ts: iso(a.ts), actor: a.actor, client: a.client, action: a.action, until: iso(a.until), note: a.note }));

  api.get("/clients/:ip", (req, res) => {
    const ip = req.params.ip;
    if (!isValidIp(ip)) return res.status(400).json({ error: "IP 주소 형식이 아닙니다" });
    res.json({ client: guard.view(ip), events: evOut(store.events({ client: ip, level: "all", limit: 200 })), actions: actOut(store.actions({ client: ip, limit: 50 })) });
  });
  api.post("/clients/:ip/level", (req, res) => {
    const { level, ttlSeconds, note } = req.body ?? {};
    if (!level) return res.status(400).json({ error: "등급을 고르세요" });
    const ttl = ttlSeconds == null ? guard.watchTtl : Number(ttlSeconds);
    if (!Number.isFinite(ttl) || ttl < MIN_TTL || ttl > MAX_TTL) return res.status(400).json({ error: "유지 시간은 1분에서 30일 사이여야 합니다" });
    try {
      res.json(guard.setLevel(req.params.ip, String(level), ttl, "admin", note));
    } catch (e) {
      if (e instanceof RangeError) return res.status(400).json({ error: e.message });
      throw e;
    }
  });
  api.get("/events", (req, res) => res.json({ items: evOut(store.events({ level: String(req.query.level ?? "important"), limit: req.query.limit ?? 100 })) }));
  api.get("/actions", (req, res) => res.json({ items: actOut(store.actions({ limit: req.query.limit ?? 100 })) }));

  api.get("/traps", (req, res) => {
    const hits = store.trapHits();
    const items = registry.traps.map((t) => {
      const h = hits.get(t.path);
      return { id: t.id, kind: t.kind, path: t.path, created: t.created ?? null, retired: t.retired ?? null, active: !t.retired,
        ...(t.retired ? { expires: iso(Date.parse(t.retired) + rotator.keepDays * 86400000) } : {}),
        hits: h?.hits ?? 0, lastHit: h ? iso(h.last) : null };
    }).sort((a, b) => Number(b.active) - Number(a.active));
    const next = rotator.nextRotation();
    res.json({ items, canaries: registry.canaries.length, rotateDays: rotator.rotateDays, retiredKeepDays: rotator.keepDays, nextRotation: next == null ? null : iso(next) });
  });
  api.post("/traps/rotate", (req, res) => {
    const pairs = rotator.rotate("admin", req.body?.note);
    res.json({ rotated: pairs.length, pairs });
  });

  api.get("/exports", (req, res) => {
    const out = { count: guard.blocked().length, exportDir: exporter.exportDir, writtenAt: exporter.writtenAt };
    for (const [k, e] of Object.entries(exporter.all())) out[k] = { filename: e.filename, content: e.content, warning: e.warning };
    res.json(out);
  });
  api.get("/exports/:kind", (req, res) => {
    const e = exporter.all()[req.params.kind];
    if (!e) return res.status(404).json({ error: "없는 형식입니다" });
    res.type(e.contentType).set("Content-Disposition", `attachment; filename="${e.filename}"`).send(e.content);
  });

  r.use("/api", api);
  r.use("/api", (req, res) => res.status(404).json({ error: "없는 주소입니다" }));
  return r;
}
