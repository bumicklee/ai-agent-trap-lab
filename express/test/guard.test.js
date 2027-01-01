import assert from "node:assert/strict";
import { test } from "node:test";
import { AlertSink } from "../src/alerts.js";
import { Guard } from "../src/guard.js";
import { TrapRegistry } from "../src/traps.js";
import { fixture } from "./fixture.js";

test("robots.txt에 모든 함정이 자동으로 들어간다", () => {
  const { reg } = fixture();
  const r = new TrapRegistry(reg);
  for (const t of r.traps) assert.ok(r.robotsTxt().includes(`Disallow: ${t.path}`));
  assert.equal(r.match("/backup-aaa111/x").id, "t-1");
  assert.equal(r.match("/backup-aaa111x"), null);
});

test("감시만 켠 상태에서는 차단하지 않는다", () => {
  const { reg, alerts } = fixture();
  const sink = new AlertSink(alerts);
  const g = new Guard(new TrapRegistry(reg), sink);
  for (const p of ["/backup-aaa111", "/old-admin/bbb222", "/"]) assert.equal(g.check("203.0.113.5", "GET", p).allow, true);
  const levels = sink.read().map((a) => a.level);
  assert.equal(levels[0], "watch");
  assert.ok(!levels.includes("block"));
});

test("서로 다른 함정 2개면 차단, 풀린 뒤엔 감시 유지, 다시 밟으면 재차단", () => {
  const { reg, alerts } = fixture();
  let now = 1000;
  const g = new Guard(new TrapRegistry(reg), new AlertSink(alerts), { blockEnabled: true, blockTtl: 60, clock: () => now });
  assert.equal(g.check("203.0.113.5", "GET", "/backup-aaa111").allow, true);
  assert.equal(g.check("203.0.113.5", "GET", "/backup-aaa111").allow, true);
  assert.equal(g.check("203.0.113.5", "GET", "/old-admin/bbb222").allow, false);
  assert.equal(g.check("203.0.113.5", "GET", "/").allow, false);
  assert.equal(g.check("198.51.100.7", "GET", "/").allow, true);
  now += 61;
  const d = g.check("203.0.113.5", "GET", "/");
  assert.deepEqual([d.allow, d.stage], [true, "watch"]);
  assert.equal(g.check("203.0.113.5", "GET", "/backup-aaa111").allow, false);
});

test("카나리 계정 사용은 차단 켠 상태에서 바로 차단", () => {
  const { reg, alerts } = fixture();
  const g = new Guard(new TrapRegistry(reg), new AlertSink(alerts), { blockEnabled: true });
  const d = g.check("203.0.113.9", "POST", "/login", "svc-backup-0001", "x");
  assert.deepEqual([d.allow, d.event], [false, "canary_used"]);
});

test("예외 목록 주소는 함정을 밟아도 감시와 차단 대상이 아니고 알림만 남는다", () => {
  const { reg, alerts } = fixture();
  const sink = new AlertSink(alerts);
  const g = new Guard(new TrapRegistry(reg), sink, { blockEnabled: true, ignoreClients: ["192.0.2.10"] });
  for (const p of ["/backup-aaa111", "/old-admin/bbb222", "/"]) {
    const d = g.check("192.0.2.10", "GET", p);
    assert.deepEqual([d.allow, d.stage], [true, "ignored"]);
  }
  assert.equal(g.check("192.0.2.10", "POST", "/login", "svc-backup-0001", "x").allow, true);
  const levels = sink.read().map((a) => a.level);
  assert.deepEqual([...new Set(levels)], ["ignored_trap_hit"]);
  assert.equal(levels.length, 3);
  // 예외 목록에 없는 주소는 그대로 차단된다.
  g.check("203.0.113.5", "GET", "/backup-aaa111");
  assert.equal(g.check("203.0.113.5", "GET", "/old-admin/bbb222").allow, false);
});
