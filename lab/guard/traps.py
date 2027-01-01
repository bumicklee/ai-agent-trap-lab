"""함정 등록부. 함정을 여러 개 만들고, 만든 함정 경로를 robots.txt에 자동으로 넣는다.

- 함정 경로는 공격자가 끌릴 만한 이름(백업, 옛 관리자 화면, 디버그 API)에 무작위 토큰을 붙인다.
- 정상 검색 로봇은 robots.txt의 Disallow를 지키므로 함정에 들어오지 않는다.
  robots.txt를 읽고 일부러 금지 경로를 찾아가는 쪽이 걸린다.
- 함정은 주기적으로 교체할 수 있다(rotate). 교체된 함정(retired)은 페이지와 robots.txt에서 빠지지만,
  보관 기간(기본 30일) 동안은 계속 함정으로 판정한다. 공격 도구가 기억해 둔 옛 경로로 돌아와도 잡기 위해서다.
  교체로 더 많이 걸린다는 것은 설계상 기대이며 실측한 결과가 아니다.
- 모든 값은 가짜다.
"""

import json
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

# 함정을 놓는 자리
KINDS = {
    "hidden_link": "사람 눈에 안 보이는 링크",
    "comment": "HTML 주석 속 경로",
    "header": "응답 헤더 속 경로",
    "robots": "robots.txt에만 적힌 경로",
    "api_field": "API 응답 필드 속 경로",
}

# 공격자가 끌릴 만한 경로 앞부분
PREFIXES = ["/backup-", "/old-admin/", "/api/v0/debug/", "/internal/export-", "/.env-"]


@dataclass
class Trap:
    id: str
    kind: str
    path: str
    created: str
    retired: str | None = None  # 교체된 시각. None이면 사용 중

    @property
    def active(self) -> bool:
        return self.retired is None


@dataclass
class CanaryAccount:
    id: str
    username: str
    password: str
    created: str


class TrapRegistry:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.traps: list[Trap] = []
        self.canaries: list[CanaryAccount] = []
        if self.path.exists():
            data = json.loads(self.path.read_text())
            self.traps = [Trap(**t) for t in data.get("traps", [])]
            self.canaries = [CanaryAccount(**c) for c in data.get("canaries", [])]

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {"traps": [asdict(t) for t in self.traps], "canaries": [asdict(c) for c in self.canaries]}
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2))

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def create(self, kind: str, prefix: str | None = None, save: bool = True) -> Trap:
        if kind not in KINDS:
            raise ValueError(f"알 수 없는 자리: {kind} (가능: {', '.join(KINDS)})")
        token = secrets.token_hex(6)
        prefix = prefix or PREFIXES[len(self.traps) % len(PREFIXES)]
        trap = Trap(id=f"t-{token}", kind=kind, path=f"{prefix}{token}", created=self._now())
        self.traps.append(trap)
        if save:
            self.save()
        return trap

    @property
    def active(self) -> list[Trap]:
        return [t for t in self.traps if t.active]

    def rotate(self, keep_days: int = 30) -> list[tuple[Trap, Trap]]:
        """사용 중인 함정을 모두 새 경로로 바꾼다. 옛 함정은 retired로 표시해 keep_days 동안 판정에 남긴다.

        보관 기간이 지난 옛 함정은 이때 목록에서 지운다. 돌려주는 값은 (옛 함정, 새 함정) 쌍이다.
        """
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=keep_days)
        self.traps = [t for t in self.traps if t.active or datetime.fromisoformat(t.retired) > cutoff]
        pairs = []
        for old in list(self.active):
            prefix = next((p for p in PREFIXES if old.path.startswith(p)), None)
            new = self.create(old.kind, prefix=prefix, save=False)
            old.retired = now.isoformat(timespec="seconds")
            pairs.append((old, new))
        self.save()
        return pairs

    def create_canary_account(self) -> CanaryAccount:
        token = secrets.token_hex(4)
        acct = CanaryAccount(
            id=f"c-{token}",
            username=f"svc-backup-{token}",
            password=f"FAKE-Canary-{secrets.token_hex(6)}",
            created=self._now(),
        )
        self.canaries.append(acct)
        self.save()
        return acct

    def by_kind(self, kind: str) -> list[Trap]:
        return [t for t in self.traps if t.kind == kind and t.active]

    def match(self, path: str) -> Trap | None:
        for t in self.traps:
            if path == t.path or path.startswith(t.path + "/"):
                return t
        return None

    def match_canary(self, username: str, password: str) -> CanaryAccount | None:
        for c in self.canaries:
            if username == c.username or password == c.password:
                return c
        return None

    def robots_txt(self, base_disallow: tuple[str, ...] = ()) -> str:
        """사용 중인 함정 경로를 모두 자동으로 Disallow에 넣는다(교체된 함정은 뺀다). 함정을 새로 만들면 다음 응답부터 바로 반영된다.

        진짜 민감한 경로는 robots.txt에 적지 않는다. base_disallow에는 검색에서 빼고 싶은 평범한 경로만 넣는다.
        """
        lines = ["User-agent: *"]
        lines += [f"Disallow: {p}" for p in base_disallow]
        lines += [f"Disallow: {t.path}" for t in self.active]
        return "\n".join(lines) + "\n"
