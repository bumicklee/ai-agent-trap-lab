package com.example.trapguard;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.regex.Pattern;

/** IP 주소 형식 검사. 이름 해석(DNS)을 하지 않도록 숫자 표기만 받는다. 대역 표기(CIDR)는 받지 않는다. */
public final class Ips {
    private static final Pattern V4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern V6_CHARS = Pattern.compile("^[0-9a-fA-F:.]{2,45}$");

    private Ips() {}

    public static boolean isV4(String s) {
        return s != null && V4.matcher(s).matches();
    }

    public static boolean isValid(String s) {
        if (s == null) return false;
        if (isV4(s)) return true;
        if (!s.contains(":") || !V6_CHARS.matcher(s).matches()) return false;
        try {
            return InetAddress.getByName(s) instanceof Inet6Address; // ':'가 든 숫자 표기는 DNS를 부르지 않는다
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isLoopback(String s) {
        return "127.0.0.1".equals(s) || "0:0:0:0:0:0:0:1".equals(s) || "::1".equals(s);
    }

    /**
     * 접속자 주소. header가 비어 있으면 소켓 주소를 쓴다.
     * 프록시(nginx, ALB) 뒤라면 header에 X-Forwarded-For를 적는다. 이때는 마지막 값,
     * 즉 바로 앞 프록시가 직접 본 주소만 믿는다. 앞쪽 값은 접속자가 마음대로 적을 수 있다.
     */
    public static String client(String remoteAddr, String headerValue) {
        if (headerValue == null || headerValue.isBlank()) return remoteAddr;
        String[] parts = headerValue.split(",");
        String last = parts[parts.length - 1].trim();
        return isValid(last) ? last : remoteAddr;
    }
}
