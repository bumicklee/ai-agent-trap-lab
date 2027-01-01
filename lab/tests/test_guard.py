import json
import re

import pytest

from guard.alerts import AlertSink
from guard.export import (cloudtrail_metric_filter, eventbridge_guardduty_rule, export_all,
                          fail2ban_failregex, iam_source_ip_policy, nginx_conf, waf_count_rule)
from guard.policy import Guard
from guard.traps import KINDS, TrapRegistry


@pytest.fixture
def reg(tmp_path):
    r = TrapRegistry(tmp_path / "traps.json")
    for k in KINDS:
        r.create(k)
    r.create_canary_account()
    return r


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_registry_persists_and_robots_lists_every_trap(reg, tmp_path):
    again = TrapRegistry(tmp_path / "traps.json")
    assert [t.path for t in again.traps] == [t.path for t in reg.traps]
    robots = again.robots_txt()
    for t in again.traps:
        assert f"Disallow: {t.path}" in robots
    new = again.create("hidden_link")
    assert f"Disallow: {new.path}" in again.robots_txt()  # 새 함정은 바로 반영
    assert again.match(new.path + "/x") == new and again.match("/docs") is None


def test_canary_values_are_fake(reg):
    c = reg.canaries[0]
    assert c.password.startswith("FAKE-")
    assert reg.match_canary(c.username, "x") == c


def test_watch_only_never_blocks(reg, tmp_path):
    alerts = AlertSink(tmp_path / "a.jsonl")
    g = Guard(reg, alerts, block_enabled=False)
    for t in reg.traps:
        assert g.check("203.0.113.5", "GET", t.path).allow
    assert g.check("203.0.113.5", "GET", "/").stage == "watch"
    levels = [a["level"] for a in alerts.read()]
    assert levels[0] == "watch" and "block" not in levels and "watched_request" in levels


def test_block_after_two_distinct_traps_then_expires(reg, tmp_path):
    clock = Clock()
    alerts = AlertSink(tmp_path / "a.jsonl")
    g = Guard(reg, alerts, block_enabled=True, block_after=2, block_ttl=60, clock=clock)
    t1, t2 = reg.traps[0], reg.traps[1]
    assert g.check("203.0.113.5", "GET", t1.path).allow
    assert g.check("203.0.113.5", "GET", t1.path).allow  # 같은 함정 반복은 1개로 센다
    d = g.check("203.0.113.5", "GET", t2.path)
    assert not d.allow and d.stage == "blocked"
    assert not g.check("203.0.113.5", "GET", "/").allow
    assert g.check("198.51.100.7", "GET", "/").allow  # 다른 접속자는 영향 없음
    clock.t += 61
    d = g.check("203.0.113.5", "GET", "/")
    assert d.allow and d.stage == "watch"  # 차단이 풀려도 감시는 이어진다
    assert not g.check("203.0.113.5", "GET", t1.path).allow  # 풀린 뒤 함정을 또 밟으면 다시 차단


def test_canary_login_blocks_immediately_when_enabled(reg, tmp_path):
    g = Guard(reg, AlertSink(tmp_path / "a.jsonl"), block_enabled=True)
    c = reg.canaries[0]
    d = g.check("203.0.113.9", "POST", "/login", c.username, c.password)
    assert d.event == "canary_used" and not d.allow


def test_fail2ban_regex_matches_trap_lines_only(reg):
    rx = fail2ban_failregex(reg)[0].replace("<HOST>", r"(?P<host>\S+)")
    trap = reg.traps[0].path
    hit = f'203.0.113.5 - - [31/Dec/2026:10:00:00 +0900] "GET {trap} HTTP/1.1" 200 12 "-" "agent"'
    hit_q = f'203.0.113.5 - - [31/Dec/2026:10:00:00 +0900] "GET {trap}?a=1 HTTP/1.1" 200 12 "-" "agent"'
    miss = '203.0.113.5 - - [31/Dec/2026:10:00:00 +0900] "GET /docs HTTP/1.1" 200 12 "-" "agent"'
    miss_prefix = f'203.0.113.5 - - [31/Dec/2026:10:00:00 +0900] "GET {trap}extra HTTP/1.1" 200 12 "-" "agent"'
    assert re.match(rx, hit).group("host") == "203.0.113.5"
    # fail2ban은 날짜를 먼저 떼어 낸 뒤 정규식을 댄다. 날짜 자리가 빈 대괄호여도 맞아야 한다.
    stripped = f'203.0.113.5 - - [] "GET {trap} HTTP/1.1" 200 12 "-" "agent"'
    assert re.match(rx, stripped)
    assert re.match(rx, hit_q)
    assert not re.match(rx, miss) and not re.match(rx, miss_prefix)


def test_generated_rules_cover_every_trap(reg, tmp_path):
    conf = nginx_conf(reg)
    waf = json.dumps(waf_count_rule(reg))
    for t in reg.traps:
        assert re.escape(t.path) in conf
        assert t.path in waf
    assert waf_count_rule(reg)["Action"] == {"Count": {}}
    files = export_all(reg, tmp_path / "out")
    assert len(files) == 10
    for f in files:
        if f.suffix == ".json":
            json.loads(f.read_text())
    jail = (tmp_path / "out/fail2ban/jail.d/ai-trap.local").read_text()
    assert "[ai-trap-watch]\nenabled  = true" in jail and "[ai-trap-block]\nenabled  = false" in jail


def test_aws_examples_use_documentation_values_only():
    text = json.dumps([iam_source_ip_policy(), cloudtrail_metric_filter(), eventbridge_guardduty_rule()])
    for ip in re.findall(r"\d+\.\d+\.\d+\.\d+", text):
        assert ip.startswith(("203.0.113.", "198.51.100.", "192.0.2."))
    assert iam_source_ip_policy()["Statement"][0]["Effect"] == "Deny"


def test_ignored_client_is_never_watched_or_blocked(reg, tmp_path):
    alerts = AlertSink(tmp_path / "a.jsonl")
    g = Guard(reg, alerts, block_enabled=True, ignore_clients=("192.0.2.10",))
    t1, t2 = reg.traps[0].path, reg.traps[1].path
    for path in (t1, t2, "/"):
        d = g.check("192.0.2.10", "GET", path)
        assert (d.allow, d.stage) == (True, "ignored")
    assert g.check("192.0.2.10", "POST", "/login", reg.canaries[0].username, "x").allow
    levels = [a["level"] for a in alerts.read()]
    assert levels == ["ignored_trap_hit"] * 3
    # 예외 목록에 없는 주소는 그대로 차단된다.
    g.check("203.0.113.5", "GET", t1)
    assert not g.check("203.0.113.5", "GET", t2).allow


def test_rotate_replaces_active_traps_and_keeps_old_ones_matching(tmp_path):
    from datetime import datetime, timedelta, timezone

    from guard.traps import TrapRegistry

    reg = TrapRegistry(tmp_path / "traps.json")
    for k in ("hidden_link", "robots"):
        reg.create(k)
    old_paths = [t.path for t in reg.traps]
    pairs = reg.rotate(keep_days=30)
    assert len(pairs) == 2
    reg2 = TrapRegistry(tmp_path / "traps.json")
    active = [t.path for t in reg2.active]
    assert len(active) == 2 and not set(active) & set(old_paths)
    # 교체된 경로는 robots.txt와 페이지 자리에서 빠지지만 판정에는 남는다
    robots = reg2.robots_txt()
    assert all(p not in robots for p in old_paths)
    assert all(reg2.match(p) is not None for p in old_paths)
    assert reg2.by_kind("hidden_link")[0].path in active
    # 같은 앞부분(예: /backup-)을 이어 쓴다
    assert pairs[0][1].path.split(pairs[0][1].id[2:])[0] == pairs[0][0].path.split(pairs[0][0].id[2:])[0]
    # 보관 기간이 지난 옛 함정은 다음 교체 때 지운다
    for t in reg2.traps:
        if not t.active:
            t.retired = (datetime.now(timezone.utc) - timedelta(days=31)).isoformat(timespec="seconds")
    reg2.save()
    reg2.rotate(keep_days=30)
    reg3 = TrapRegistry(tmp_path / "traps.json")
    assert all(reg3.match(p) is None for p in old_paths)
    assert len(reg3.active) == 2 and len(reg3.traps) == 4
