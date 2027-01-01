package com.example.trapguard;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 관리 화면 로그인. 관리자는 한 명(비밀번호 하나)이고 세션은 메모리에만 둔다.
 *  - 비밀번호를 설정하지 않으면 켤 때마다 새로 만들어 로그에 한 번 보여 준다.
 *  - 30분 동안 쓰지 않거나 로그인 뒤 8시간이 지나면 세션이 끝난다.
 *  - 같은 주소에서 5번 틀리면 5분 동안 로그인을 받지 않는다.
 *  - 값을 바꾸는 요청은 로그인 때 받은 CSRF 토큰을 X-CSRF-Token 헤더로 보내야 한다.
 */
public class AdminAuth {

    public record Session(String token, String csrf, Instant created, Instant lastSeen) {}

    static final Duration IDLE = Duration.ofMinutes(30);
    static final Duration ABSOLUTE = Duration.ofHours(8);
    static final int MAX_FAILS = 5;
    static final Duration LOCK = Duration.ofMinutes(5);

    private static final Logger log = LoggerFactory.getLogger(AdminAuth.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private final byte[] passwordHash;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, int[]> fails = new ConcurrentHashMap<>();
    private final Map<String, Instant> lockedUntil = new ConcurrentHashMap<>();

    public AdminAuth(String password) {
        String pw = password;
        if (pw == null || pw.isBlank()) {
            pw = randomToken(15);
            log.warn("trapguard.admin-password가 비어 있어 이번 실행에만 쓸 관리자 비밀번호를 만들었습니다: {}", pw);
        } else if (pw.length() < 12) {
            log.warn("관리자 비밀번호가 12자보다 짧습니다. 운영에서는 길게 바꾸세요.");
        }
        passwordHash = sha256(pw);
    }

    static String randomToken(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** 잠겨 있으면 남은 초, 아니면 0. */
    public long lockedSeconds(String remote) {
        Instant u = lockedUntil.get(remote);
        if (u == null) return 0;
        long s = Duration.between(Instant.now(), u).toSeconds();
        if (s <= 0) { lockedUntil.remove(remote); return 0; }
        return s;
    }

    /** 맞으면 새 세션, 틀리면 null. 같은 길이의 해시끼리 비교해 시간 차이로 비밀번호가 새지 않게 한다. */
    public Session login(String remote, String password) {
        boolean ok = password != null && MessageDigest.isEqual(passwordHash, sha256(password));
        if (!ok) {
            int[] n = fails.computeIfAbsent(remote, k -> new int[1]);
            synchronized (n) {
                if (++n[0] >= MAX_FAILS) {
                    lockedUntil.put(remote, Instant.now().plus(LOCK));
                    n[0] = 0;
                    log.warn("관리자 로그인 {}번 실패로 {} 주소를 {}분 잠갔습니다", MAX_FAILS, remote, LOCK.toMinutes());
                }
            }
            return null;
        }
        fails.remove(remote);
        Instant now = Instant.now();
        Session s = new Session(randomToken(32), randomToken(24), now, now);
        sessions.put(s.token(), s);
        log.info("관리자 로그인: {}", remote);
        return s;
    }

    public Session session(String token) {
        if (token == null) return null;
        Session s = sessions.get(token);
        if (s == null) return null;
        Instant now = Instant.now();
        if (now.isAfter(s.lastSeen().plus(IDLE)) || now.isAfter(s.created().plus(ABSOLUTE))) {
            sessions.remove(token);
            return null;
        }
        Session touched = new Session(s.token(), s.csrf(), s.created(), now);
        sessions.put(token, touched);
        return touched;
    }

    public void logout(String token) {
        if (token != null) sessions.remove(token);
    }

    public static boolean sameToken(String a, String b) {
        return a != null && b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
