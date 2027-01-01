package com.example.trapguard;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * /admin 아래 모든 요청의 문지기.
 *  1) 소켓 주소가 127.0.0.1(또는 ::1)이 아니면 404. 원격에서는 SSH 터널로 들어온다.
 *  2) 보안 헤더: 외부 스크립트 금지(CSP), 다른 사이트 안에 띄우기 금지, 캐시 금지.
 *  3) /admin/api 는 로그인 세션이 있어야 하고, 값을 바꾸는 요청은 CSRF 토큰과 JSON 본문이 있어야 한다.
 */
public class AdminFilter extends OncePerRequestFilter {

    public static final String COOKIE = "tg_admin";
    static final String ATTR = "trapguard.admin.session";
    private static final Set<String> OPEN = Set.of("/admin/api/login", "/admin/api/session");

    private final AdminAuth auth;

    public AdminFilter(AdminAuth auth) {
        this.auth = auth;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        String uri = req.getRequestURI();
        return !(uri.equals("/admin") || uri.startsWith("/admin/"));
    }

    static String cookie(HttpServletRequest req) {
        if (req.getCookies() == null) return null;
        for (Cookie c : req.getCookies()) if (COOKIE.equals(c.getName())) return c.getValue();
        return null;
    }

    private static void fail(HttpServletResponse res, int status, String message) throws IOException {
        res.setStatus(status);
        res.setContentType("application/json;charset=UTF-8");
        res.getOutputStream().write(("{\"error\":\"" + message + "\"}").getBytes(StandardCharsets.UTF_8));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (!Ips.isLoopback(req.getRemoteAddr())) {
            res.sendError(404);
            return;
        }
        res.setHeader("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                + "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("Cache-Control", "no-store");
        String uri = req.getRequestURI();
        if (uri.startsWith("/admin/api/")) {
            boolean write = !"GET".equals(req.getMethod()) && !"HEAD".equals(req.getMethod());
            if (write) {
                String ct = req.getContentType();
                boolean bodyless = uri.equals("/admin/api/logout");
                if (!bodyless && (ct == null || !ct.toLowerCase().startsWith("application/json"))) {
                    fail(res, 415, "JSON 본문만 받습니다");
                    return;
                }
            }
            if (!OPEN.contains(uri)) {
                var s = auth.session(cookie(req));
                if (s == null) {
                    fail(res, 401, "로그인이 필요합니다");
                    return;
                }
                if (write && !AdminAuth.sameToken(s.csrf(), req.getHeader("X-CSRF-Token"))) {
                    fail(res, 403, "CSRF 토큰이 맞지 않습니다. 화면을 새로 고치세요");
                    return;
                }
                req.setAttribute(ATTR, s);
            }
        }
        chain.doFilter(req, res);
    }
}
