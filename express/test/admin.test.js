// 관리 화면: 로그인, CSRF, 등급 변경, 저장, 차단 목록 내보내기. 주소는 문서용 예시 대역만 쓴다.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { createApp } from "../src/app.js";
import { TrapStore } from "../src/store.js";
import { fixture } from "./fixture.js";

const PW = "test-admin-password-0001";
let server, base, ctx, dir, cookie, csrf;
before(async () => {
  const f = fixture();
  dir = f.dir;
  ctx = createApp({ registryPath: f.reg, alertsPath: f.alerts, blockEnabled: true, dbPath: join(dir, "trapguard.db"),
    adminPassword: PW, clientIpHeader: "x-forwarded-for", exportDir: join(dir, "exports") });
  await new Promise((r) => (server = ctx.app.listen(0, "127.0.0.1", r)));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  server.close();
  server.closeAllConnections?.();
  ctx.close();
});

const call = (method, path, { json, headers = {}, auth = true } = {}) =>
  fetch(base + path, { method, headers: { ...(auth && cookie ? { cookie } : {}), ...(json ? { "content-type": "application/json" } : {}), ...headers }, body: json ? JSON.stringify(json) : undefined, redirect: "manual" });
const as = (ip, path, init = {}) => fetch(base + path, { ...init, headers: { "x-forwarded-for": ip, ...(init.headers ?? {}) } });

test("로그인 전에는 API가 막히고 화면에는 보안 헤더가 붙는다", async () => {
  assert.equal((await call("GET", "/admin/api/summary")).status, 401);
  const page = await call("GET", "/admin/");
  assert.equal(page.status, 200);
  assert.ok((await page.text()).includes("admin.js"));
  assert.ok(page.headers.get("content-security-policy").includes("script-src 'self'"));
  assert.equal(page.headers.get("x-frame-options"), "DENY");
  assert.equal((await call("GET", "/admin")).status, 302);
  assert.equal((await call("GET", "/admin/admin.css")).status, 200);
});

test("틀린 비밀번호와 폼 전송은 거절한다", async () => {
  assert.equal((await call("POST", "/admin/api/login", { json: { password: "wrong" } })).status, 401);
  const form = await fetch(base + "/admin/api/login", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `password=${PW}` });
  assert.equal(form.status, 415);
});

test("로그인 뒤 프록시 헤더의 마지막 주소로 의심 IP를 본다", async () => {
  const login = await call("POST", "/admin/api/login", { json: { password: PW } });
  assert.equal(login.status, 200);
  const set = login.headers.get("set-cookie");
  assert.ok(set.includes("HttpOnly") && set.includes("SameSite=Strict") && set.includes("Path=/admin"));
  cookie = set.split(";")[0];
  csrf = (await login.json()).csrf;
  assert.ok(csrf);

  await as("192.0.2.99, 203.0.113.50", "/backup-aaa111");
  await as("203.0.113.50", "/old-admin/bbb222");
  await as("198.51.100.7", "/.env-ddd444");
  const clients = await (await call("GET", "/admin/api/clients")).json();
  const byIp = Object.fromEntries(clients.items.map((v) => [v.ip, v]));
  assert.equal(byIp["203.0.113.50"].stage, "blocked");
  assert.equal(byIp["198.51.100.7"].stage, "watch");
  assert.equal(byIp["192.0.2.99"], undefined);
  const sm = await (await call("GET", "/admin/api/summary")).json();
  assert.equal(sm.stats.blocked, 1);
  assert.equal(sm.stats.watch, 1);
  assert.ok(sm.topTraps.some((t) => t.path === "/backup-aaa111"));
  const detail = await (await call("GET", "/admin/api/clients/203.0.113.50")).json();
  assert.ok(detail.events.some((e) => e.path === "/old-admin/bbb222"));
});

test("등급 변경은 CSRF 토큰이 있어야 하고 작업 기록에 남는다", async () => {
  const body = { level: "block", ttlSeconds: 3600, note: "수동 확인" };
  assert.equal((await call("POST", "/admin/api/clients/198.51.100.7/level", { json: body })).status, 403);
  const ok = await call("POST", "/admin/api/clients/198.51.100.7/level", { json: body, headers: { "x-csrf-token": csrf } });
  assert.equal(ok.status, 200);
  const v = await ok.json();
  assert.equal(v.stage, "blocked");
  assert.equal(v.manual, true);
  assert.equal((await call("POST", "/admin/api/clients/not-an-ip/level", { json: body, headers: { "x-csrf-token": csrf } })).status, 400);
  assert.equal((await call("POST", "/admin/api/clients/198.51.100.8/level", { json: { level: "block", ttlSeconds: 5 }, headers: { "x-csrf-token": csrf } })).status, 400);
  assert.equal((await as("198.51.100.7", "/")).status, 403);

  await call("POST", "/admin/api/clients/192.0.2.20/level", { json: { level: "ignore", note: "사내 스캐너" }, headers: { "x-csrf-token": csrf } });
  assert.equal((await as("192.0.2.20", "/backup-aaa111")).status, 200);
  assert.equal((await as("192.0.2.20", "/old-admin/bbb222")).status, 200);

  const actions = await (await call("GET", "/admin/api/actions")).json();
  assert.ok(actions.items.some((a) => a.action === "block" && a.note === "수동 확인"));
  assert.ok(actions.items.some((a) => a.action === "ignore"));
});

test("내보내기에는 차단 중인 주소만 들어가고 파일로도 쓴다", async () => {
  const ex = await (await call("GET", "/admin/api/exports")).json();
  assert.ok(ex.nginx.content.includes("deny 198.51.100.7;") && ex.nginx.content.includes("deny 203.0.113.50;"));
  assert.ok(!ex.nginx.content.includes("192.0.2.20"));
  assert.deepEqual(JSON.parse(ex.waf.content).Addresses, ["198.51.100.7/32", "203.0.113.50/32"]);
  assert.equal(JSON.parse(ex.nacl.content).Entries[0].RuleNumber, 100);
  const dl = await call("GET", "/admin/api/exports/nginx");
  assert.ok(dl.headers.get("content-disposition").includes("blocklist.conf"));
  ctx.exporter.refresh();
  assert.ok(readFileSync(join(dir, "exports/blocklist.conf"), "utf8").includes("deny 198.51.100.7;"));
  assert.ok(existsSync(join(dir, "exports/waf-ipset.json")) && existsSync(join(dir, "exports/nacl-entries.json")));
  await call("POST", "/admin/api/clients/198.51.100.7/level", { json: { level: "release" }, headers: { "x-csrf-token": csrf } });
  ctx.exporter.refresh();
  assert.ok(!readFileSync(join(dir, "exports/blocklist.conf"), "utf8").includes("198.51.100.7"));
});

test("상태는 SQLite에 남아 다시 켜도 이어진다", () => {
  const s = new TrapStore(join(dir, "trapguard.db"));
  const loaded = s.loadClients();
  s.close();
  assert.equal(loaded.get("203.0.113.50").stage, "blocked");
  assert.equal(loaded.get("192.0.2.20").stage, "ignored");
  assert.equal(loaded.has("198.51.100.7"), false);
});

test("로그아웃하면 세션이 끝난다", async () => {
  assert.equal((await call("POST", "/admin/api/logout", { headers: { "x-csrf-token": csrf } })).status, 200);
  assert.equal((await call("GET", "/admin/api/summary")).status, 401);
});

test("함정 교체: 새 경로가 robots.txt에 들어가고 옛 경로도 함정으로 남는다", async () => {
  const login = await call("POST", "/admin/api/login", { json: { password: PW } });
  cookie = login.headers.get("set-cookie").split(";")[0];
  csrf = (await login.json()).csrf;
  const before = await (await call("GET", "/admin/api/traps")).json();
  assert.equal(before.items.filter((t) => t.active).length, 5);
  assert.equal((await call("POST", "/admin/api/traps/rotate", { json: {} })).status, 403);
  const r = await (await call("POST", "/admin/api/traps/rotate", { json: { note: "정기 교체" }, headers: { "x-csrf-token": csrf } })).json();
  assert.equal(r.rotated, 5);
  const robots = await (await fetch(base + "/robots.txt")).text();
  assert.ok(!robots.includes("/backup-aaa111") && robots.includes(r.pairs[0].new));
  const after = await (await call("GET", "/admin/api/traps")).json();
  assert.equal(after.items.filter((t) => !t.active).length, 5);
  assert.ok(after.items.find((t) => !t.active).expires);
  await as("203.0.113.200", "/.env-ddd444");
  assert.equal((await (await call("GET", "/admin/api/clients/203.0.113.200")).json()).client.stage, "watch");
  const actions = await (await call("GET", "/admin/api/actions")).json();
  assert.ok(actions.items.some((a) => a.action === "rotate" && a.note.includes("정기 교체")));
});

test("교체는 보관 기간이 지난 옛 함정을 지운다", async () => {
  const { TrapRegistry } = await import("../src/traps.js");
  const { fixture: fx } = await import("./fixture.js");
  const f = fx();
  const reg = new TrapRegistry(f.reg);
  const oldPaths = reg.traps.map((t) => t.path);
  const now = Date.parse("2026-12-31T00:00:00Z");
  reg.rotate(30, now);
  assert.ok(oldPaths.every((p) => reg.match(p)));
  assert.equal(reg.canaries.length, 1);
  reg.rotate(30, now + 31 * 86400000);
  assert.ok(oldPaths.every((p) => !reg.match(p)));
  assert.equal(reg.traps.length, 10);
  reg.close();
});
