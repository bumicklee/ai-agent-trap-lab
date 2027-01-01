"""함정 목록 하나로 여러 방어 장비의 규칙을 만든다.

만드는 것 (모두 예시 파일이며, 이 코드는 AWS나 서버에 아무것도 적용하지 않는다):
- nginx: 함정 경로 요청만 따로 남기는 로그 설정
- fail2ban: 필터, 감시용 jail(알림만, 기본 켜짐), 차단용 jail(기본 꺼짐), 알림 동작
- AWS WAF: 1단계 Count와 라벨 규칙, 2단계 IP 집합 차단 규칙
- AWS IAM: 허용한 IP 밖에서는 액세스 키를 못 쓰게 하는 정책 예시
- CloudWatch Logs: 허용 목록 밖에서 액세스 키가 쓰이면 잡는 지표 필터
- EventBridge: GuardDuty 탐지 결과를 알림 채널로 보내는 규칙

계정 번호, IP, 리전은 문서용 예시 값만 쓴다(111122223333, 203.0.113.0/24, 198.51.100.0/24).
AWS 설정 문법은 강의 제작 때 AWS 문서와 다시 대조한다.
"""

import json
import re
from pathlib import Path

from .traps import TrapRegistry

EXAMPLE_ACCOUNT = "111122223333"
EXAMPLE_REGION = "ap-northeast-2"
# 허용 목록 예시: 사무실 대역과 CI 러너. 강의에서 「허용 목록 밖」 예시는 203.0.113.x를 쓴다.
EXAMPLE_ALLOWED_IPS = ["198.51.100.0/24", "192.0.2.10/32"]


def _paths(reg: TrapRegistry) -> list[str]:
    return [t.path for t in reg.traps]


def nginx_conf(reg: TrapRegistry) -> str:
    lines = [
        "# http 블록 안에 include 한다. 함정 목록이 바뀌면 다시 생성한다.",
        "map $uri $ai_trap_hit {",
        "    default 0;",
    ]
    for p in _paths(reg):
        lines.append(f'    "~^{re.escape(p)}(/|$)" 1;')
    lines += [
        "}",
        "",
        "# server 블록 안에 아래 한 줄을 넣는다. 함정 요청만 따로 남는다.",
        "# access_log /var/log/nginx/ai-trap.log combined if=$ai_trap_hit;",
        "",
    ]
    return "\n".join(lines)


def fail2ban_failregex(reg: TrapRegistry) -> list[str]:
    # nginx combined 형식: 203.0.113.5 - - [31/Dec/2026:10:00:00 +0900] "GET /path HTTP/1.1" ...
    alts = "|".join(re.escape(p) for p in _paths(reg)) or "(?!)"
    return [rf'^<HOST> \S+ \S+ \[[^\]]*\] "[A-Z]+ (?:{alts})(?:/\S*)?(?:\?\S*)? HTTP/[\d.]+"']


def fail2ban_filter(reg: TrapRegistry) -> str:
    rx = fail2ban_failregex(reg)
    return "\n".join([
        "# 함정 경로 요청을 찾는 필터. 함정 목록이 바뀌면 다시 생성한다.",
        "[Definition]",
        "failregex = " + rx[0].replace("%", "%%"),
        "ignoreregex =",
        "",
    ])


def fail2ban_jail() -> str:
    return """# 1단계: 감시와 알림만 한다. 차단하지 않는다.
# 함정 요청만 따로 남긴 nginx 로그(ai-trap.log, nginx 예시 설정 참고)를 읽는다.
# fail2ban의 「ban」 목록을 감시 목록으로 쓴다(ai-trap-notify 동작은 기록만 남긴다).
[ai-trap-watch]
enabled  = true
filter   = ai-trap
logpath  = /var/log/nginx/ai-trap.log
maxretry = 1
findtime = 1d
bantime  = 1d
action   = ai-trap-notify

# 2단계: 차단. 기본은 꺼 둔다. 오탐을 확인한 뒤에 켠다.
# 주의: maxretry는 「서로 다른 함정 수」가 아니라 「함정 요청 수」를 센다.
[ai-trap-block]
enabled  = false
filter   = ai-trap
logpath  = /var/log/nginx/ai-trap.log
maxretry = 2
findtime = 1d
bantime  = 1h
action   = %(action_)s
"""


def fail2ban_notify_action() -> str:
    return """# 감시 대상이 생기면 기록만 남긴다. 실제 운영에서는 이 자리에 메일이나 메신저 알림을 붙인다.
[Definition]
actionstart =
actionstop =
actioncheck =
actionban = printf '%%s ai-trap watch ip=<ip> failures=<failures>\\n' "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" >> /var/log/ai-trap-alerts.log
actionunban =
"""


def _byte_match(path: str) -> dict:
    return {
        "ByteMatchStatement": {
            "SearchString": path,
            "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "STARTS_WITH",
        }
    }


def waf_count_rule(reg: TrapRegistry) -> dict:
    stmts = [_byte_match(p) for p in _paths(reg)]
    statement = stmts[0] if len(stmts) == 1 else {"OrStatement": {"Statements": stmts}}
    return {
        "Name": "ai-trap-count",
        "Priority": 10,
        "Statement": statement,
        "Action": {"Count": {}},
        "RuleLabels": [{"Name": "ai-trap:hit"}],
        "VisibilityConfig": {
            "SampledRequestsEnabled": True,
            "CloudWatchMetricsEnabled": True,
            "MetricName": "ai-trap-count",
        },
    }


def waf_block_rule() -> dict:
    arn = f"arn:aws:wafv2:{EXAMPLE_REGION}:{EXAMPLE_ACCOUNT}:regional/ipset/ai-trap-blocked/EXAMPLE-ID"
    return {
        "Name": "ai-trap-block",
        "Priority": 5,
        "Statement": {"IPSetReferenceStatement": {"ARN": arn}},
        "Action": {"Block": {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": True,
            "CloudWatchMetricsEnabled": True,
            "MetricName": "ai-trap-block",
        },
    }


def iam_source_ip_policy(allowed=EXAMPLE_ALLOWED_IPS) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyOutsideAllowedIps",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "NotIpAddress": {"aws:SourceIp": list(allowed)},
                    "Bool": {"aws:ViaAWSService": "false"},
                },
            }
        ],
    }


def cloudtrail_metric_filter(exact_ips=("198.51.100.10", "192.0.2.10")) -> dict:
    # 지표 필터에는 CIDR 비교가 없다. 여기서는 정확한 IP만 적는다. /24 같은 단순 대역은 "198.51.100.*"처럼
    # 끝을 와일드카드로 흉내 낼 수 있고, 임의의 대역이 필요하면 Athena나 Lambda로 거른다.
    # 한계: AWS 서비스가 대신 부른 호출은 sourceIPAddress에 IP 대신 서비스 이름이 찍혀 이 필터에도 걸릴 수 있다.
    # 알림을 받으면 sourceIPAddress 값부터 확인한다.
    cond = " && ".join(f'($.sourceIPAddress != "{ip}")' for ip in exact_ips)
    pattern = '{ ($.userIdentity.type = "IAMUser") && ($.userIdentity.accessKeyId = "AKIA*") && ' + cond + " }"
    return {
        "filterName": "access-key-used-outside-allowlist",
        "filterPattern": pattern,
        "metricTransformations": [
            {"metricName": "AccessKeyOutsideAllowlist", "metricNamespace": "Security/AiTrap", "metricValue": "1"}
        ],
    }


def eventbridge_guardduty_rule(min_severity: float = 7) -> dict:
    return {
        "source": ["aws.guardduty"],
        "detail-type": ["GuardDuty Finding"],
        "detail": {"severity": [{"numeric": [">=", min_severity]}]},
    }


def export_all(reg: TrapRegistry, out: Path) -> list[Path]:
    out = Path(out)
    files = {
        "robots.txt": reg.robots_txt(),
        "nginx/ai-trap.conf": nginx_conf(reg),
        "fail2ban/filter.d/ai-trap.conf": fail2ban_filter(reg),
        "fail2ban/jail.d/ai-trap.local": fail2ban_jail(),
        "fail2ban/action.d/ai-trap-notify.conf": fail2ban_notify_action(),
        "aws/waf-rule-1-count.json": json.dumps(waf_count_rule(reg), indent=2),
        "aws/waf-rule-2-block.json": json.dumps(waf_block_rule(), indent=2),
        "aws/iam-deny-outside-ips.json": json.dumps(iam_source_ip_policy(), indent=2),
        "aws/cloudtrail-metric-filter.json": json.dumps(cloudtrail_metric_filter(), indent=2),
        "aws/eventbridge-guardduty.json": json.dumps(eventbridge_guardduty_rule(), indent=2),
    }
    written = []
    for rel, text in files.items():
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if text.endswith("\n") else text + "\n")
        written.append(p)
    return written
