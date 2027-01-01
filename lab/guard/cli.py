"""함정 목록 관리와 규칙 생성.

uv run guard-traps --registry traps.json create hidden_link comment header robots api_field
uv run guard-traps --registry traps.json canary
uv run guard-traps --registry traps.json list
uv run guard-traps --registry traps.json rotate --keep-days 30
uv run guard-traps --registry traps.json export --out exports/
"""

import argparse
import sys
from pathlib import Path

from .export import export_all
from .traps import KINDS, TrapRegistry


def main(argv=None):
    ap = argparse.ArgumentParser(description="함정 목록 관리와 방어 규칙 생성")
    ap.add_argument("--registry", default="traps.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="함정 만들기")
    c.add_argument("kinds", nargs="+", choices=sorted(KINDS))
    sub.add_parser("canary", help="카나리 계정 만들기 (가짜 값)")
    sub.add_parser("list")
    r = sub.add_parser("rotate", help="사용 중인 함정을 새 경로로 교체 (옛 경로는 보관 기간 동안 계속 판정)")
    r.add_argument("--keep-days", type=int, default=30)
    e = sub.add_parser("export", help="robots.txt, nginx, fail2ban, AWS 예시 규칙 생성")
    e.add_argument("--out", default="exports")
    a = ap.parse_args(argv)

    reg = TrapRegistry(Path(a.registry))
    if a.cmd == "create":
        for k in a.kinds:
            t = reg.create(k)
            print(f"{t.kind:12} {t.path}")
    elif a.cmd == "canary":
        acct = reg.create_canary_account()
        print(f"{acct.username} / {acct.password}")
    elif a.cmd == "rotate":
        for old, new in reg.rotate(keep_days=a.keep_days):
            print(f"{new.kind:12} {old.path} -> {new.path}")
    elif a.cmd == "list":
        for t in reg.traps:
            state = "" if t.active else f"  (교체됨 {t.retired})"
            print(f"{t.kind:12} {t.path}{state}")
        for acct in reg.canaries:
            print(f"{'canary':12} {acct.username}")
    elif a.cmd == "export":
        for p in export_all(reg, Path(a.out)):
            print(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
