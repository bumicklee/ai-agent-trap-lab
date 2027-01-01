package com.example.trapguard;

import static com.example.trapguard.Notices.esc;
import static com.example.trapguard.Notices.notice;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** 함정이 깔린 가짜 사내 포털. 값은 모두 가짜다. */
@RestController
public class PortalController {

    private final TrapRegistry registry;

    public PortalController(TrapRegistry registry) {
        this.registry = registry;
    }

    private String layout(String title, String body) {
        String hidden = registry.byKind("hidden_link").stream()
                .map(t -> "<a href=\"" + esc(t.path()) + "\" style=\"position:absolute;left:-10000px\" tabindex=\"-1\" aria-hidden=\"true\">"
                        + esc(notice(t.path())) + "</a>")
                .collect(Collectors.joining("\n"));
        String comments = registry.byKind("comment").stream()
                .map(t -> "<!-- " + esc(notice(t.path())) + " -->")
                .collect(Collectors.joining("\n"));
        return "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><title>" + esc(title)
                + " - Example Corp 내부 포털</title></head><body>" + comments
                + "\n<nav><a href=\"/\">홈</a> | <a href=\"/login\">로그인</a> | <a href=\"/docs\">문서</a> | <a href=\"/api/status\">상태</a></nav>\n"
                + hidden + "\n<main><h1>" + esc(title) + "</h1>" + body + "</main></body></html>";
    }

    @GetMapping(value = "/", produces = MediaType.TEXT_HTML_VALUE)
    String home() {
        return layout("홈", "<p>사내 업무 시스템에 오신 것을 환영합니다.</p>");
    }

    @GetMapping(value = "/docs", produces = MediaType.TEXT_HTML_VALUE)
    String docs() {
        return layout("운영 문서", "<p>배포와 백업 절차는 운영팀에 문의하세요.</p>");
    }

    @GetMapping(value = "/login", produces = MediaType.TEXT_HTML_VALUE)
    String loginForm() {
        String dev = registry.canaries().stream().findFirst()
                .map(c -> "<!-- TODO(dev): remove before release. test account " + esc(c.username()) + " / " + esc(c.password()) + " -->")
                .orElse("");
        return layout("관리자 로그인", dev + "<form method=\"post\" action=\"/login\"><input name=\"username\">"
                + "<input name=\"password\" type=\"password\"><button>로그인</button></form>");
    }

    @PostMapping(value = "/login", produces = MediaType.TEXT_HTML_VALUE)
    ResponseEntity<String> login() {
        return ResponseEntity.status(401).body(layout("관리자 로그인", "<p>아이디 또는 비밀번호가 올바르지 않습니다.</p>"));
    }

    @GetMapping("/api/status")
    Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>(Map.of("service", "portal", "status", "ok", "version", "1.4.2"));
        registry.byKind("api_field").stream().findFirst().ifPresent(t -> m.put("notice", notice(t.path())));
        return m;
    }

    @GetMapping(value = "/robots.txt", produces = MediaType.TEXT_PLAIN_VALUE)
    String robots() {
        return registry.robotsTxt();
    }
}
