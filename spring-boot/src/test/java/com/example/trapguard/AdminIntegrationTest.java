package com.example.trapguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** 관리 화면: 로그인, CSRF, 등급 변경, 저장, 차단 목록 내보내기. 주소는 문서용 예시 대역만 쓴다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AdminIntegrationTest {

    static Path dir;
    static final String PW = "test-admin-password-0001";

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        dir = Files.createTempDirectory("trapguard-admin");
        Path reg = GuardTest.registryFile(dir);
        r.add("trapguard.registry", reg::toString);
        r.add("trapguard.alerts", () -> dir.resolve("alerts.jsonl").toString());
        r.add("trapguard.db", () -> dir.resolve("trapguard.db").toString());
        r.add("trapguard.block-enabled", () -> "true");
        r.add("trapguard.admin-password", () -> PW);
        r.add("trapguard.client-ip-header", () -> "X-Forwarded-For");
        r.add("trapguard.export-dir", () -> dir.resolve("exports").toString());
    }

    @LocalServerPort
    int port;

    @Autowired
    BlocklistExporter exporter;

    final HttpClient http = HttpClient.newHttpClient();
    static String cookie;
    static String csrf;

    HttpResponse<String> send(String method, String path, String json, String... headers) throws Exception {
        var b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
        if (headers.length > 0) b.headers(headers);
        if (cookie != null) b.header("Cookie", cookie);
        if (json != null) b.header("Content-Type", "application/json");
        b.method(method, json == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(json));
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\":\"([^\"]+)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    @Test
    @Order(1)
    void apiNeedsLoginAndPageHasSecurityHeaders() throws Exception {
        assertThat(send("GET", "/admin/api/summary", null).statusCode()).isEqualTo(401);
        var page = send("GET", "/admin/", null);
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("admin.js");
        assertThat(page.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(v -> assertThat(v).contains("script-src 'self'"));
        assertThat(page.headers().firstValue("X-Frame-Options")).hasValue("DENY");
        // 관리 화면 경로는 함정 판정을 하지 않는다.
        assertThat(send("GET", "/admin/admin.css", null).statusCode()).isEqualTo(200);
    }

    @Test
    @Order(2)
    void wrongPasswordFailsAndFormPostIsRejected() throws Exception {
        assertThat(send("POST", "/admin/api/login", "{\"password\":\"wrong\"}").statusCode()).isEqualTo(401);
        var form = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/admin/api/login"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("password=" + PW)).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(form.statusCode()).isEqualTo(415);
    }

    @Test
    @Order(3)
    void loginThenSeeTrapClientsThroughForwardedHeader() throws Exception {
        var login = send("POST", "/admin/api/login", "{\"password\":\"" + PW + "\"}");
        assertThat(login.statusCode()).isEqualTo(200);
        String set = login.headers().firstValue("Set-Cookie").orElseThrow();
        assertThat(set).contains("HttpOnly").contains("SameSite=Strict").contains("Path=/admin");
        cookie = set.split(";")[0];
        csrf = field(login.body(), "csrf");
        assertThat(csrf).isNotBlank();

        // 프록시 뒤 상황: 마지막 X-Forwarded-For 값만 접속자로 본다.
        var saved = cookie;
        cookie = null;
        send("GET", "/backup-aaa111", null, "X-Forwarded-For", "192.0.2.99, 203.0.113.50");
        send("GET", "/old-admin/bbb222", null, "X-Forwarded-For", "203.0.113.50");
        send("GET", "/.env-ddd444", null, "X-Forwarded-For", "198.51.100.7");
        cookie = saved;

        var clients = send("GET", "/admin/api/clients", null).body();
        assertThat(clients).contains("\"ip\":\"203.0.113.50\"").contains("\"stage\":\"blocked\"")
                .contains("\"ip\":\"198.51.100.7\"").doesNotContain("192.0.2.99");
        var summary = send("GET", "/admin/api/summary", null).body();
        assertThat(summary).contains("\"blocked\":1").contains("\"watch\":1").contains("/backup-aaa111");
        var detail = send("GET", "/admin/api/clients/203.0.113.50", null).body();
        assertThat(detail).contains("함정 접촉").contains("/old-admin/bbb222");
    }

    @Test
    @Order(4)
    void levelChangeNeedsCsrfAndIsAudited() throws Exception {
        String body = "{\"level\":\"block\",\"ttlSeconds\":3600,\"note\":\"수동 확인\"}";
        assertThat(send("POST", "/admin/api/clients/198.51.100.7/level", body).statusCode()).isEqualTo(403);
        var ok = send("POST", "/admin/api/clients/198.51.100.7/level", body, "X-CSRF-Token", csrf);
        assertThat(ok.statusCode()).isEqualTo(200);
        assertThat(ok.body()).contains("\"stage\":\"blocked\"").contains("\"manual\":true");
        assertThat(send("POST", "/admin/api/clients/not-an-ip/level", body, "X-CSRF-Token", csrf).statusCode()).isEqualTo(400);
        assertThat(send("POST", "/admin/api/clients/198.51.100.8/level", "{\"level\":\"block\",\"ttlSeconds\":5}", "X-CSRF-Token", csrf).statusCode()).isEqualTo(400);

        // 차단된 주소는 실제로 403을 받는다.
        var saved = cookie;
        cookie = null;
        assertThat(send("GET", "/", null, "X-Forwarded-For", "198.51.100.7").statusCode()).isEqualTo(403);
        cookie = saved;

        // 예외로 바꾸면 함정을 밟아도 막지 않는다.
        send("POST", "/admin/api/clients/192.0.2.20/level", "{\"level\":\"ignore\",\"note\":\"사내 스캐너\"}", "X-CSRF-Token", csrf);
        cookie = null;
        assertThat(send("GET", "/backup-aaa111", null, "X-Forwarded-For", "192.0.2.20").statusCode()).isEqualTo(200);
        assertThat(send("GET", "/old-admin/bbb222", null, "X-Forwarded-For", "192.0.2.20").statusCode()).isEqualTo(200);
        cookie = saved;

        var actions = send("GET", "/admin/api/actions", null).body();
        assertThat(actions).contains("\"action\":\"block\"").contains("수동 확인").contains("\"action\":\"ignore\"");
    }

    @Test
    @Order(5)
    void exportsListOnlyBlockedAddressesAndWriteFiles() throws Exception {
        var ex = send("GET", "/admin/api/exports", null).body();
        assertThat(ex).contains("deny 198.51.100.7;").contains("deny 203.0.113.50;").contains("203.0.113.50/32")
                .contains("RuleNumber")
                .doesNotContain("deny 192.0.2.20");
        var dl = send("GET", "/admin/api/exports/nginx", null);
        assertThat(dl.headers().firstValue("Content-Disposition")).hasValueSatisfying(v -> assertThat(v).contains("blocklist.conf"));
        exporter.refresh();
        assertThat(Files.readString(dir.resolve("exports/blocklist.conf"))).contains("deny 198.51.100.7;");
        assertThat(Files.readString(dir.resolve("exports/waf-ipset.json"))).contains("198.51.100.7/32");
        assertThat(Files.readString(dir.resolve("exports/nacl-entries.json"))).contains("\"RuleNumber\" : 100");

        // 해제하면 목록에서 빠지고 파일도 다시 쓴다.
        send("POST", "/admin/api/clients/198.51.100.7/level", "{\"level\":\"release\"}", "X-CSRF-Token", csrf);
        exporter.refresh();
        assertThat(Files.readString(dir.resolve("exports/blocklist.conf"))).doesNotContain("198.51.100.7");
    }

    @Test
    @Order(6)
    void stateSurvivesRestartThroughSqlite() throws Exception {
        try (var store = new TrapStore(dir.resolve("trapguard.db").toString())) {
            var loaded = store.loadClients();
            assertThat(loaded).containsKey("203.0.113.50");
            assertThat(loaded.get("203.0.113.50").stage).isEqualTo(Guard.Stage.BLOCKED);
            assertThat(loaded.get("192.0.2.20").stage).isEqualTo(Guard.Stage.IGNORED);
            assertThat(loaded).doesNotContainKey("198.51.100.7");
        }
    }

    @Test
    @Order(7)
    void rotateTrapsFromAdminKeepsOldPathAsTrap() throws Exception {
        var before = send("GET", "/admin/api/traps", null).body();
        assertThat(before).contains("/backup-aaa111").contains("\"active\":true");
        assertThat(send("POST", "/admin/api/traps/rotate", "{}").statusCode()).isEqualTo(403);
        var r = send("POST", "/admin/api/traps/rotate", "{\"note\":\"정기 교체\"}", "X-CSRF-Token", csrf);
        assertThat(r.statusCode()).isEqualTo(200);
        assertThat(r.body()).contains("\"rotated\":5");
        var robots = send("GET", "/robots.txt", null).body();
        assertThat(robots).doesNotContain("/backup-aaa111").contains("Disallow: /backup-");
        var after = send("GET", "/admin/api/traps", null).body();
        assertThat(after).contains("\"active\":false").contains("expires");
        // 옛 경로는 여전히 함정이다
        var saved = cookie;
        cookie = null;
        send("GET", "/.env-ddd444", null, "X-Forwarded-For", "203.0.113.200");
        cookie = saved;
        assertThat(send("GET", "/admin/api/clients/203.0.113.200", null).body()).contains("\"stage\":\"watch\"");
        assertThat(send("GET", "/admin/api/actions", null).body()).contains("\"action\":\"rotate\"").contains("정기 교체");
    }

    @Test
    @Order(8)
    void logoutEndsSession() throws Exception {
        assertThat(send("POST", "/admin/api/logout", null, "X-CSRF-Token", csrf).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/admin/api/summary", null).statusCode()).isEqualTo(401);
    }
}
