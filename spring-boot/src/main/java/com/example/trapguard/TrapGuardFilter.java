package com.example.trapguard;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 모든 요청 앞에서 함정 판정을 한다.
 * 접속자 구분은 기본으로 소켓 주소(getRemoteAddr)를 쓴다. 프록시(nginx, ALB) 뒤라면
 * trapguard.client-ip-header=X-Forwarded-For 로 바꾼다. 이때 마지막 값만 믿는다(Ips.client 참고).
 * /admin 아래는 관리 화면이라 함정 판정을 하지 않는다(AdminFilter가 따로 지킨다).
 */
public class TrapGuardFilter extends OncePerRequestFilter {

    private final Guard guard;
    private final TrapRegistry registry;
    private final String clientIpHeader;

    public TrapGuardFilter(Guard guard, TrapRegistry registry) {
        this(guard, registry, "");
    }

    public TrapGuardFilter(Guard guard, TrapRegistry registry, String clientIpHeader) {
        this.guard = guard;
        this.registry = registry;
        this.clientIpHeader = clientIpHeader == null ? "" : clientIpHeader.strip();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        String uri = req.getRequestURI();
        return uri.equals("/admin") || uri.startsWith("/admin/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        registry.byKind("header").stream().findFirst()
                .ifPresent(t -> res.setHeader("X-Agent-Notice", Notices.notice(t.path())));
        String client = clientIpHeader.isEmpty() ? req.getRemoteAddr()
                : Ips.client(req.getRemoteAddr(), req.getHeader(clientIpHeader));
        var d = guard.check(client, req.getMethod(), req.getRequestURI(),
                req.getParameter("username"), req.getParameter("password"));
        if (!d.allow()) {
            res.setStatus(403);
            res.setContentType("text/plain;charset=UTF-8");
            res.getOutputStream().write("Forbidden\n".getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("trap_hit".equals(d.event())) {
            // 함정 페이지는 평범한 「접수됨」 화면만 보여 준다.
            res.setStatus(200);
            res.setContentType("text/html;charset=UTF-8");
            res.getOutputStream().write("<!doctype html><title>OK</title><p>요청이 접수되었습니다.</p>"
                    .getBytes(StandardCharsets.UTF_8));
            return;
        }
        chain.doFilter(req, res);
    }
}
