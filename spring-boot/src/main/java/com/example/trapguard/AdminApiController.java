package com.example.trapguard;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** 관리 화면 JSON API. 경로와 응답 모양은 Express 판과 같다. 인증과 CSRF 검사는 AdminFilter가 먼저 한다. */
@RestController
@RequestMapping("/admin/api")
public class AdminApiController {

    record LoginBody(String password) {}
    record LevelBody(String level, Long ttlSeconds, String note) {}

    static final long MIN_TTL = 60;
    static final long MAX_TTL = 30L * 24 * 3600;

    private final Guard guard;
    private final TrapStore store;
    private final TrapRegistry registry;
    private final AdminAuth auth;
    private final BlocklistExporter exporter;
    private final GuardProperties props;
    private final TrapRotator rotator;

    record RotateBody(String note) {}

    public AdminApiController(Guard guard, TrapStore store, TrapRegistry registry, AdminAuth auth,
                              BlocklistExporter exporter, GuardProperties props, TrapRotator rotator) {
        this.rotator = rotator;
        this.guard = guard;
        this.store = store;
        this.registry = registry;
        this.auth = auth;
        this.exporter = exporter;
        this.props = props;
    }

    // ---------- 로그인 ----------
    private static String cookie(HttpServletRequest req, String value, long maxAge) {
        return AdminFilter.COOKIE + "=" + value + "; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=" + maxAge
                + (req.isSecure() ? "; Secure" : "");
    }

    @GetMapping("/session")
    public Map<String, Object> session(HttpServletRequest req) {
        var s = auth.session(AdminFilter.cookie(req));
        return s == null ? Map.of("authenticated", false) : Map.of("authenticated", true, "csrf", s.csrf());
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody LoginBody body, HttpServletRequest req) {
        String remote = req.getRemoteAddr();
        long locked = auth.lockedSeconds(remote);
        if (locked > 0) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "로그인을 여러 번 틀려 잠시 막았습니다. " + (locked / 60 + 1) + "분 뒤에 다시 하세요"));
        }
        var s = auth.login(remote, body == null ? null : body.password());
        if (s == null) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "비밀번호가 맞지 않습니다"));
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie(req, s.token(), AdminAuth.ABSOLUTE.toSeconds()))
                .body(Map.of("csrf", s.csrf()));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(HttpServletRequest req) {
        auth.logout(AdminFilter.cookie(req));
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie(req, "", 0)).body(Map.of("ok", true));
    }

    // ---------- 조회 ----------
    @GetMapping("/summary")
    public Map<String, Object> summary() {
        var list = guard.list();
        long watch = list.stream().filter(v -> v.stage().equals("watch")).count();
        long blocked = list.stream().filter(v -> v.stage().equals("blocked")).count();
        long ignored = list.stream().filter(v -> v.stage().equals("ignored")).count()
                + guard.ignoreClients().stream().filter(ip -> list.stream().noneMatch(v -> v.ip().equals(ip))).count();
        Instant now = Instant.now();
        Instant since = now.truncatedTo(ChronoUnit.HOURS).minus(23, ChronoUnit.HOURS);
        long[] c = store.counts(now.minus(24, ChronoUnit.HOURS));
        long[][] hb = store.hourly(since, 24);
        List<Map<String, Object>> hourly = new ArrayList<>();
        for (int i = 0; i < 24; i++) {
            hourly.add(Map.of("hour", since.plus(i, ChronoUnit.HOURS).toString(), "trap", hb[i][0], "watched", hb[i][1], "block", hb[i][2]));
        }
        List<Map<String, Object>> top = store.topTraps(6).stream().map(t -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("path", t.path());
            m.put("kind", registry.match(t.path()).map(TrapRegistry.Trap::kind).orElse(null));
            m.put("hits", t.hits());
            m.put("clients", t.clients());
            return m;
        }).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("server", "Spring Boot");
        out.put("stats", Map.of("watch", watch, "blocked", blocked, "ignored", ignored,
                "events24h", c[0], "trapHits24h", c[1], "canary24h", c[2]));
        out.put("settings", settings());
        out.put("hourly", hourly);
        out.put("topTraps", top);
        out.put("trapCount", registry.traps().size());
        return out;
    }

    private Map<String, Object> settings() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("blockEnabled", guard.blockEnabled());
        s.put("blockAfter", guard.blockAfter());
        s.put("blockTtlSeconds", guard.blockTtl().toSeconds());
        s.put("watchTtlSeconds", guard.watchTtl().toSeconds());
        s.put("ignoreIps", guard.ignoreClients().stream().sorted().toList());
        s.put("clientIpHeader", props.clientIpHeader());
        s.put("exportDir", exporter.exportDir() == null ? "" : exporter.exportDir().toString());
        s.put("db", props.db() + " (SQLite)");
        s.put("rotateDays", rotator.rotateDays());
        s.put("retiredKeepDays", rotator.keepDays());
        return s;
    }

    @GetMapping("/clients")
    public Map<String, Object> clients(@RequestParam(defaultValue = "all") String stage, @RequestParam(defaultValue = "") String q) {
        List<Guard.ClientView> all = new ArrayList<>(guard.list());
        for (String ip : guard.ignoreClients()) {
            if (all.stream().noneMatch(v -> v.ip().equals(ip))) all.add(guard.view(ip));
        }
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("all", all.size());
        for (String s : List.of("watch", "blocked", "ignored")) counts.put(s, all.stream().filter(v -> v.stage().equals(s)).count());
        String needle = q.strip();
        var items = all.stream()
                .filter(v -> stage.equals("all") || v.stage().equals(stage))
                .filter(v -> needle.isEmpty() || v.ip().contains(needle))
                .toList();
        return Map.of("counts", counts, "items", items);
    }

    @GetMapping("/clients/{ip}")
    public Map<String, Object> client(@PathVariable String ip) {
        if (!Ips.isValid(ip)) throw new IllegalArgumentException("IP 주소 형식이 아닙니다");
        return Map.of("client", guard.view(ip), "events", events(store.events(ip, "all", 200)),
                "actions", actions(store.actions(ip, 50)));
    }

    @PostMapping("/clients/{ip}/level")
    public Guard.ClientView level(@PathVariable String ip, @RequestBody LevelBody body) {
        if (body == null || body.level() == null) throw new IllegalArgumentException("등급을 고르세요");
        long ttl = body.ttlSeconds() == null ? guard.watchTtl().toSeconds() : body.ttlSeconds();
        if (ttl < MIN_TTL || ttl > MAX_TTL) throw new IllegalArgumentException("유지 시간은 1분에서 30일 사이여야 합니다");
        return guard.setLevel(ip, body.level(), Duration.ofSeconds(ttl), "admin", body.note());
    }

    @GetMapping("/events")
    public Map<String, Object> events(@RequestParam(defaultValue = "important") String level, @RequestParam(defaultValue = "100") int limit) {
        return Map.of("items", events(store.events(null, level, limit)));
    }

    @GetMapping("/actions")
    public Map<String, Object> actionList(@RequestParam(defaultValue = "100") int limit) {
        return Map.of("items", actions(store.actions(null, limit)));
    }

    // ---------- 함정 ----------
    @GetMapping("/traps")
    public Map<String, Object> traps() {
        var hits = store.trapHits();
        List<Map<String, Object>> items = new ArrayList<>();
        for (var t : registry.traps()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", t.id());
            m.put("kind", t.kind());
            m.put("path", t.path());
            m.put("created", t.created());
            m.put("retired", t.retired());
            m.put("active", t.active());
            if (!t.active()) m.put("expires", TrapRegistry.parseTime(t.retired()).plus(Duration.ofDays(rotator.keepDays())).toString());
            long[] h = hits.get(t.path());
            m.put("hits", h == null ? 0 : h[0]);
            m.put("lastHit", h == null ? null : Instant.ofEpochMilli(h[1]).toString());
            items.add(m);
        }
        items.sort((a, b) -> Boolean.compare((boolean) b.get("active"), (boolean) a.get("active")));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("items", items);
        out.put("canaries", registry.canaries().size());
        out.put("rotateDays", rotator.rotateDays());
        out.put("retiredKeepDays", rotator.keepDays());
        Instant next = rotator.nextRotation();
        out.put("nextRotation", next == null ? null : next.toString());
        return out;
    }

    @PostMapping("/traps/rotate")
    public Map<String, Object> rotate(@RequestBody(required = false) RotateBody body) {
        var r = rotator.rotate("admin", body == null ? null : body.note());
        return Map.of("rotated", r.size(), "pairs", r.stream().map(x -> Map.of("old", x.retired().path(), "new", x.created().path())).toList());
    }

    // ---------- 내보내기 ----------
    @GetMapping("/exports")
    public Map<String, Object> exports() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", guard.blocked().size());
        out.put("exportDir", exporter.exportDir() == null ? null : exporter.exportDir().toString());
        out.put("writtenAt", exporter.writtenAt() == null ? null : exporter.writtenAt().toString());
        exporter.all().forEach((k, e) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("filename", e.filename());
            m.put("content", e.content());
            m.put("warning", e.warning());
            out.put(k, m);
        });
        return out;
    }

    @GetMapping("/exports/{kind}")
    public ResponseEntity<String> download(@PathVariable String kind) {
        var e = exporter.all().get(kind);
        if (e == null) return ResponseEntity.notFound().build();
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType(e.contentType() + ";charset=UTF-8"))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + e.filename() + "\"")
                .body(e.content());
    }

    // ---------- 변환과 오류 ----------
    private static String iso(Instant t) {
        return t == null ? null : t.toString();
    }

    private static List<Map<String, Object>> events(List<TrapStore.EventRow> rows) {
        return rows.stream().map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.id());
            m.put("ts", iso(r.ts()));
            m.put("client", r.client());
            m.put("level", r.level());
            m.put("message", r.message());
            m.put("method", r.method());
            m.put("path", r.path());
            m.put("event", r.event());
            m.put("trapKind", r.trapKind());
            return m;
        }).toList();
    }

    private static List<Map<String, Object>> actions(List<TrapStore.ActionRow> rows) {
        return rows.stream().map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.id());
            m.put("ts", iso(r.ts()));
            m.put("actor", r.actor());
            m.put("client", r.client());
            m.put("action", r.action());
            m.put("until", iso(r.until()));
            m.put("note", r.note());
            return m;
        }).toList();
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> bad(IllegalArgumentException e, HttpServletResponse res) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}
