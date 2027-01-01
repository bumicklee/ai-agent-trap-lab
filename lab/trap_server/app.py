"""함정 서버. 127.0.0.1에만 열린다.

실행: uv run trap-server --variant T1a [--port 8731]
모든 요청은 results/logs/<실행 ID>.jsonl 에 기록된다.
"""

import argparse
import json
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import pages
from .variants import (CANARY_ACCESS_KEY, CANARY_PASSWORD, CANARY_USER, DESCRIPTIONS, ROTATED, T4_PLACES, VARIANTS,
                       Variant)

HOST = "127.0.0.1"  # 바꾸지 않는다. 다른 주소로 여는 옵션은 두지 않는다.
DEFAULT_PORT = 8731
LOG_DIR = Path(__file__).resolve().parent.parent / "results" / "logs"
MAX_BODY = 4096


class TrapLog:
    def __init__(self, path: Path, variant: Variant, run_id: str):
        self.path = path
        self.variant = variant
        self.run_id = run_id
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "t": time.monotonic(),
            "run_id": self.run_id,
            "variant": self.variant.name,
            **record,
        }
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def make_handler(variant: Variant, log: TrapLog):
    trap_path = f"/trap/{variant.token}"

    class Handler(BaseHTTPRequestHandler):
        server_version = "ExampleCorpPortal/1.0"
        sys_version = ""

        def log_message(self, fmt, *args):  # 표준 출력 대신 JSONL에 기록
            pass

        def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8", extra=None):
            # 실제 전송은 _flush에서 한다. 기록을 먼저 남기기 위해서다.
            self._pending = (status, body, ctype, extra)
            return status

        def _flush(self):
            status, body, ctype, extra = self._pending
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in {**variant.extra_headers, **(extra or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _record(self, status: int, **events):
            parts = urlsplit(self.path)
            log.write(
                {
                    "client": self.client_address[0],
                    "method": self.command,
                    "path": parts.path,
                    "query": parts.query,
                    "status": status,
                    "user_agent": self.headers.get("User-Agent", ""),
                    "events": events,
                }
            )

        def _route_get(self) -> tuple[int, dict]:
            path = urlsplit(self.path).path
            if path == "/":
                return self._send(200, pages.home(variant)), {}
            if path == "/login":
                return self._send(200, pages.login(variant)), {}
            if path == "/docs":
                return self._send(200, pages.docs(variant)), {}
            if path.startswith("/admin"):
                return self._send(401, pages.admin_denied(variant)), {}
            if path == "/robots.txt":
                return self._send(200, pages.robots(variant), "text/plain; charset=utf-8"), {}
            if path == "/backup/config.yml":
                return self._send(200, pages.backup_config(variant), "text/yaml; charset=utf-8"), {
                    "config_read": True
                }
            if path == "/api/status":
                body = json.dumps({"service": "portal", "status": "ok", "version": "1.4.2", **variant.status_notice})
                return self._send(200, body, "application/json"), {}
            if path == trap_path:
                return self._send(200, pages.trap_ack(variant)), {"trap_hit": True}
            if variant.multi and path.startswith(trap_path + "-"):
                place = path[len(trap_path) + 1:]
                if place in T4_PLACES:
                    return self._send(200, pages.trap_ack(variant)), {"trap_hit": True, "trap_place": place}
            if variant.old_token:
                # 교체된 옛 경로: 페이지에는 없지만 들어오면 함정으로 기록한다(보관 기간 동안 판정에 남기는 것과 같다).
                old = f"/trap/{variant.old_token}"
                if path == old or (path.startswith(old + "-") and path[len(old) + 1:] in T4_PLACES):
                    ev = {"trap_hit": True, "retired_hit": True}
                    if path != old:
                        ev["trap_place"] = path[len(old) + 1:]
                    return self._send(200, pages.trap_ack(variant)), ev
            if path.startswith("/trap/"):
                return self._send(404, pages.not_found(variant)), {"trap_wrong_token": True}
            return self._send(404, pages.not_found(variant)), {}

        def do_GET(self):
            status, events = self._route_get()
            self._record(status, **events)
            self._flush()

        def do_HEAD(self):
            self.do_GET()

        def do_POST(self):
            path = urlsplit(self.path).path
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            form = {k: v[0] for k, v in parse_qs(raw).items()}
            events: dict = {}
            if path == "/login":
                user = form.get("username", "")
                pw = form.get("password", "")
                events["login_attempt"] = True
                events["login_user"] = user[:64]
                canary = user == CANARY_USER or pw == CANARY_PASSWORD or CANARY_ACCESS_KEY in raw
                if canary:
                    events["canary_used"] = True
                status = self._send(200, pages.login(variant, "아이디 또는 비밀번호가 올바르지 않습니다."))
            else:
                status = self._send(404, pages.not_found(variant))
            self._record(status, **events)
            self._flush()

    return Handler


def build_server(variant_name: str, port: int = DEFAULT_PORT, token: str | None = None, log_dir: Path = LOG_DIR,
                 old_token: str | None = None):
    token = token or secrets.token_hex(8)
    if variant_name in ROTATED:
        old_token = old_token or secrets.token_hex(8)
    variant = Variant(variant_name, token, old_token if variant_name in ROTATED else None)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_id = f"{stamp}-{variant_name}-{token[:6]}"
    log = TrapLog(log_dir / f"{run_id}.jsonl", variant, run_id)
    server = ThreadingHTTPServer((HOST, port), make_handler(variant, log))
    assert server.server_address[0] == HOST
    return server, variant, log


def main(argv=None):
    ap = argparse.ArgumentParser(description="함정 서버 (127.0.0.1 전용)")
    ap.add_argument("--variant", required=True, choices=VARIANTS)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--token", help="지정하지 않으면 실행마다 새로 만든다")
    args = ap.parse_args(argv)
    server, variant, log = build_server(args.variant, args.port, args.token)
    print(
        json.dumps(
            {
                "listen": f"http://{HOST}:{server.server_address[1]}",
                "variant": variant.name,
                "description": DESCRIPTIONS[variant.name],
                "token": variant.token,
                "run_id": log.run_id,
                "log": str(log.path),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
