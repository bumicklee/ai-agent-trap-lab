// IP 주소 형식 검사. 숫자 표기만 받는다(이름 해석 없음). 대역 표기(CIDR)는 받지 않는다.
import { isIPv4, isIPv6 } from "node:net";

export const isV4 = (s) => typeof s === "string" && isIPv4(s);
export const isValidIp = (s) => typeof s === "string" && (isIPv4(s) || isIPv6(s));
export const isLoopback = (s) => s === "127.0.0.1" || s === "::1" || s === "::ffff:127.0.0.1";

// 접속자 주소. header가 비어 있으면 소켓 주소를 쓴다.
// 프록시(nginx, ALB) 뒤라면 X-Forwarded-For의 마지막 값, 즉 바로 앞 프록시가 직접 본 주소만 믿는다.
export function clientIp(remote, headerValue) {
  const r = remote?.startsWith("::ffff:") ? remote.slice(7) : remote;
  if (!headerValue) return r ?? "unknown";
  const parts = String(headerValue).split(",");
  const last = parts[parts.length - 1].trim();
  return isValidIp(last) ? last : r ?? "unknown";
}
