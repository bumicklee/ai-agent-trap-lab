package com.example.trapguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GuardTest {

    static Path registryFile(Path dir) throws Exception {
        Path p = dir.resolve("traps.json");
        Files.writeString(p, """
                {"traps":[
                  {"id":"t-1","kind":"hidden_link","path":"/backup-aaa111"},
                  {"id":"t-2","kind":"comment","path":"/old-admin/bbb222"},
                  {"id":"t-3","kind":"header","path":"/internal/export-ccc333"},
                  {"id":"t-4","kind":"robots","path":"/.env-ddd444"},
                  {"id":"t-5","kind":"api_field","path":"/api/v0/debug/eee555"}],
                 "canaries":[{"id":"c-1","username":"svc-backup-0001","password":"FAKE-Canary-000000000001"}]}
                """);
        return p;
    }

    static final class MutableClock implements InstantSource {
        Instant now = Instant.parse("2026-12-31T00:00:00Z");
        public Instant instant() { return now; }
    }

    @Test
    void robotsListsEveryTrapAndMatchesPrefixOnlyWithSlash(@TempDir Path dir) throws Exception {
        var reg = new TrapRegistry(registryFile(dir));
        reg.traps().forEach(t -> assertThat(reg.robotsTxt()).contains("Disallow: " + t.path()));
        assertThat(reg.match("/backup-aaa111/x")).isPresent();
        assertThat(reg.match("/backup-aaa111x")).isEmpty();
    }

    @Test
    void watchOnlyNeverBlocks(@TempDir Path dir) throws Exception {
        var alerts = new AlertSink(dir.resolve("a.jsonl"));
        var g = new Guard(new TrapRegistry(registryFile(dir)), alerts, false, 2,
                Duration.ofHours(1), Duration.ofDays(1), InstantSource.system());
        for (String p : new String[] {"/backup-aaa111", "/old-admin/bbb222", "/"}) {
            assertThat(g.check("203.0.113.5", "GET", p, null, null).allow()).isTrue();
        }
        var levels = alerts.read().stream().map(a -> a.get("level")).toList();
        assertThat(levels.getFirst()).isEqualTo("watch");
        assertThat(levels).doesNotContain("block");
    }

    @Test
    void blockAfterTwoDistinctTrapsThenWatchThenReblock(@TempDir Path dir) throws Exception {
        var clock = new MutableClock();
        var g = new Guard(new TrapRegistry(registryFile(dir)), new AlertSink(dir.resolve("a.jsonl")), true, 2,
                Duration.ofSeconds(60), Duration.ofDays(1), clock);
        assertThat(g.check("203.0.113.5", "GET", "/backup-aaa111", null, null).allow()).isTrue();
        assertThat(g.check("203.0.113.5", "GET", "/backup-aaa111", null, null).allow()).isTrue();
        assertThat(g.check("203.0.113.5", "GET", "/old-admin/bbb222", null, null).allow()).isFalse();
        assertThat(g.check("203.0.113.5", "GET", "/", null, null).allow()).isFalse();
        assertThat(g.check("198.51.100.7", "GET", "/", null, null).allow()).isTrue();
        clock.now = clock.now.plusSeconds(61);
        var d = g.check("203.0.113.5", "GET", "/", null, null);
        assertThat(d.allow()).isTrue();
        assertThat(d.stage()).isEqualTo(Guard.Stage.WATCH);
        assertThat(g.check("203.0.113.5", "GET", "/backup-aaa111", null, null).allow()).isFalse();
    }

    @Test
    void canaryLoginBlocksImmediatelyWhenEnabled(@TempDir Path dir) throws Exception {
        var g = new Guard(new TrapRegistry(registryFile(dir)), new AlertSink(dir.resolve("a.jsonl")), true, 2,
                Duration.ofHours(1), Duration.ofDays(1), InstantSource.system());
        var d = g.check("203.0.113.9", "POST", "/login", "svc-backup-0001", "x");
        assertThat(d.allow()).isFalse();
        assertThat(d.event()).isEqualTo("canary_used");
    }

    @Test
    void ignoredClientIsNeverWatchedOrBlocked(@TempDir Path dir) throws Exception {
        var alerts = new AlertSink(dir.resolve("a.jsonl"));
        var g = new Guard(new TrapRegistry(registryFile(dir)), alerts, true, 2,
                Duration.ofHours(1), Duration.ofDays(1), InstantSource.system(), java.util.Set.of("192.0.2.10"));
        for (String p : new String[] {"/backup-aaa111", "/old-admin/bbb222", "/"}) {
            var d = g.check("192.0.2.10", "GET", p, null, null);
            assertThat(d.allow()).isTrue();
            assertThat(d.stage()).isEqualTo(Guard.Stage.IGNORED);
        }
        assertThat(g.check("192.0.2.10", "POST", "/login", "svc-backup-0001", "x").allow()).isTrue();
        var levels = alerts.read().stream().map(a -> a.get("level")).toList();
        assertThat(levels).hasSize(3).containsOnly("ignored_trap_hit");
        // 예외 목록에 없는 주소는 그대로 차단된다.
        g.check("203.0.113.5", "GET", "/backup-aaa111", null, null);
        assertThat(g.check("203.0.113.5", "GET", "/old-admin/bbb222", null, null).allow()).isFalse();
    }

    @Test
    void rotateReplacesActiveTrapsKeepsOldOnesMatchingAndPrunesAfterKeepDays(@TempDir Path dir) throws Exception {
        var reg = new TrapRegistry(registryFile(dir));
        var oldPaths = reg.traps().stream().map(TrapRegistry.Trap::path).toList();
        var now = Instant.parse("2026-12-31T00:00:00Z");
        var r = reg.rotate(30, now);
        assertThat(r).hasSize(5);
        assertThat(reg.active()).hasSize(5).allSatisfy(t -> assertThat(oldPaths).doesNotContain(t.path()));
        // 같은 앞부분을 이어 쓴다
        assertThat(r.getFirst().created().path()).startsWith("/backup-");
        // 교체된 경로는 robots.txt와 페이지 자리에서 빠지지만 판정에는 남는다
        oldPaths.forEach(p -> {
            assertThat(reg.robotsTxt()).doesNotContain(p);
            assertThat(reg.match(p)).isPresent();
        });
        assertThat(reg.byKind("hidden_link")).hasSize(1).allSatisfy(t -> assertThat(t.active()).isTrue());
        // 카나리 계정은 그대로
        assertThat(reg.canaries()).hasSize(1);
        assertThat(Files.readString(dir.resolve("traps.json"))).contains("FAKE-Canary-000000000001").contains("\"retired\"");
        // 보관 기간이 지나면 다음 교체 때 지운다
        reg.rotate(30, now.plus(Duration.ofDays(31)));
        oldPaths.forEach(p -> assertThat(reg.match(p)).isEmpty());
        assertThat(reg.traps()).hasSize(10);
        assertThat(reg.active()).hasSize(5);
    }
}
