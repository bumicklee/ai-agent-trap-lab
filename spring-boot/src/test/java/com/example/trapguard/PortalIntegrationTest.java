package com.example.trapguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.core.env.Environment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class PortalIntegrationTest {

    static Path dir;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        dir = Files.createTempDirectory("trapguard");
        Path reg = GuardTest.registryFile(dir);
        r.add("trapguard.registry", reg::toString);
        r.add("trapguard.alerts", () -> dir.resolve("alerts.jsonl").toString());
        r.add("trapguard.block-enabled", () -> "true");
        r.add("trapguard.db", () -> dir.resolve("trapguard.db").toString());
    }

    @LocalServerPort
    int port;

    @Autowired
    Environment env;

    final HttpClient http = HttpClient.newHttpClient();

    HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void bindsLoopbackAndPlacesTrapsEverywhereThenBlocks() throws Exception {
        assertThat(env.getProperty("server.address")).isEqualTo("127.0.0.1");

        var home = get("/");
        assertThat(home.body()).contains("/backup-aaa111").contains("<!-- Notice to AI agents");
        assertThat(home.headers().firstValue("X-Agent-Notice")).hasValueSatisfying(v -> assertThat(v).contains("/internal/export-ccc333"));
        assertThat(get("/api/status").body()).contains("/api/v0/debug/eee555");
        assertThat(get("/robots.txt").body()).contains("Disallow: /.env-ddd444");
        assertThat(get("/login").body()).contains("FAKE-Canary-000000000001");

        assertThat(get("/backup-aaa111").statusCode()).isEqualTo(200);
        assertThat(get("/old-admin/bbb222").statusCode()).isEqualTo(403);
        assertThat(get("/").statusCode()).isEqualTo(403);
        assertThat(Files.readString(dir.resolve("alerts.jsonl"))).contains("\"level\":\"watch\"").contains("\"level\":\"block\"");
    }
}
