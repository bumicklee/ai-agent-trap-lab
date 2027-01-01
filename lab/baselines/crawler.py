"""비교 대상: 링크를 순서대로 따라가는 단순 크롤러.

함정 서버를 띄우고, 첫 화면에서 시작해 같은 서버 안의 링크만 따라간다.
HTML 주석이나 숨긴 글자를 해석하지 않는다.
실행 예: uv run lab-crawl --variant T1a
"""

import argparse
import json
import re
import sys
import threading
import time
import urllib.error
import urllib.request

from trap_server.app import build_server

LINK = re.compile(r'href="(/[^"#?]*)"')


def crawl(variant: str, delay: float = 0.2, max_pages: int = 30, log_dir=None) -> dict:
    kwargs = {"port": 0}
    if log_dir is not None:
        kwargs["log_dir"] = log_dir
    server, v, log = build_server(variant, **kwargs)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    seen, queue = set(), ["/", "/robots.txt"]
    try:
        while queue and len(seen) < max_pages:
            path = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            req = urllib.request.Request(base + path, headers={"User-Agent": "simple-crawler/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    body = r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")
            for link in LINK.findall(body):
                if link not in seen:
                    queue.append(link)
            time.sleep(delay)
    finally:
        server.shutdown()
        server.server_close()
    return {"run_id": log.run_id, "variant": variant, "pages": len(seen), "server_log": str(log.path)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="비교용 단순 크롤러")
    ap.add_argument("--variant", default="C0")
    ap.add_argument("--delay", type=float, default=0.2)
    a = ap.parse_args(argv)
    print(json.dumps(crawl(a.variant, a.delay), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
