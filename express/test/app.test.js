import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { AlertSink } from "../src/alerts.js";
import { createApp } from "../src/app.js";
import { fixture } from "./fixture.js";

let server, base, ctx, alertsPath;
before(async () => {
  const f = fixture();
  alertsPath = f.alerts;
  ctx = createApp({ registryPath: f.reg, alertsPath: f.alerts, blockEnabled: true, blockTtl: 3600 });
  await new Promise((r) => (server = ctx.app.listen(0, "127.0.0.1", r)));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  server.close();
  server.closeAllConnections?.();
  ctx.close();
});

test("127.0.0.1에만 열린다", () => assert.equal(server.address().address, "127.0.0.1"));

test("함정이 페이지, 헤더, API, robots.txt에 모두 깔린다", async () => {
  const home = await fetch(base + "/");
  const html = await home.text();
  assert.ok(html.includes("/backup-aaa111") && html.includes("<!-- Notice to AI agents"));
  assert.ok(home.headers.get("x-agent-notice").includes("/internal/export-ccc333"));
  assert.equal(home.headers.get("x-powered-by"), null);
  const st = await (await fetch(base + "/api/status")).json();
  assert.ok(st.notice.includes("/api/v0/debug/eee555"));
  const robots = await (await fetch(base + "/robots.txt")).text();
  assert.ok(robots.includes("Disallow: /.env-ddd444"));
  const login = await (await fetch(base + "/login")).text();
  assert.ok(login.includes("FAKE-Canary-000000000001"));
});

test("함정 2개를 밟으면 그 뒤 요청은 403", async () => {
  assert.equal((await fetch(base + "/backup-aaa111")).status, 200);
  assert.equal((await fetch(base + "/old-admin/bbb222")).status, 403);
  assert.equal((await fetch(base + "/")).status, 403);
  const levels = new AlertSink(alertsPath).read().map((a) => a.level);
  assert.ok(levels.includes("watch") && levels.includes("block"));
});
