"""알림. 실습에서는 JSONL 파일과 화면에만 남긴다.

실제 운영에서는 이 자리에 Slack, 메일, Amazon SNS 같은 알림 채널을 붙인다.
실습 코드는 외부로 아무것도 보내지 않는다.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


class AlertSink:
    def __init__(self, path: Path, echo: bool = False):
        self.path = Path(path)
        self.echo = echo
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def send(self, level: str, client: str, message: str, **detail) -> dict:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": level,  # watch | block | watched_request
            "client": client,
            "message": message,
            **detail,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if self.echo and level != "watched_request":
            print(f"[ALERT:{level}] {client} {message}", file=sys.stderr, flush=True)
        return rec

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text().splitlines()]
