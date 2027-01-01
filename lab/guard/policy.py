"""2단계 대응 정책.

1단계 (기본): 함정을 처음 밟으면 「감시 대상」으로 올리고 알림을 보낸다.
              감시 대상의 이후 요청은 모두 따로 기록한다(감시 강화). 차단하지 않는다.
2단계 (선택): block_enabled=True일 때만, 서로 다른 함정을 block_after개 이상 밟거나
              카나리 계정을 쓰면 일정 시간(block_ttl) 차단한다.

처음부터 차단하지 않는 이유: 사람이나 사내 스캐너가 잘못 밟을 수 있고,
여러 사람이 IP 하나를 같이 쓰는 환경(회사, 클라우드)이 있기 때문이다.

예외 목록(ignore_clients): 사내 스캐너나 점검 서버처럼 미리 정해 둔 주소는 감시도 차단도 하지 않는다.
함정을 밟으면 ignored_trap_hit 알림만 남긴다. 주소는 정확히 일치할 때만 예외로 본다(대역 표기는 받지 않는다).
"""

import time
from dataclasses import dataclass, field

from .alerts import AlertSink
from .traps import TrapRegistry


@dataclass
class ClientState:
    stage: str = "normal"  # normal | watch | blocked
    trap_ids: set = field(default_factory=set)
    canary_used: bool = False
    watch_until: float = 0.0
    blocked_until: float = 0.0


@dataclass
class Decision:
    allow: bool
    stage: str  # normal | watch | blocked | ignored
    event: str | None = None  # trap_hit | canary_used | None


class Guard:
    def __init__(self, registry: TrapRegistry, alerts: AlertSink, block_enabled: bool = False,
                 block_after: int = 2, block_ttl: float = 3600, watch_ttl: float = 86400, clock=time.time,
                 ignore_clients: tuple[str, ...] = ()):
        self.registry = registry
        self.alerts = alerts
        self.block_enabled = block_enabled
        self.block_after = block_after
        self.block_ttl = block_ttl
        self.watch_ttl = watch_ttl
        self.clock = clock
        self.ignore_clients = frozenset(ignore_clients)
        self.clients: dict[str, ClientState] = {}

    def state(self, client: str) -> ClientState:
        st = self.clients.setdefault(client, ClientState())
        now = self.clock()
        if st.stage == "blocked" and now >= st.blocked_until:
            st.stage = "watch"  # 차단이 풀려도 감시는 이어 간다
            st.watch_until = now + self.watch_ttl
        if st.stage == "watch" and now >= st.watch_until:
            self.clients[client] = st = ClientState()
        return st

    def check(self, client: str, method: str, path: str, username: str = "", password: str = "") -> Decision:
        if client in self.ignore_clients:
            used = self.registry.match_canary(username, password) if (username or password) else None
            ev = "canary_used" if used else ("trap_hit" if self.registry.match(path) else None)
            if ev:
                self.alerts.send("ignored_trap_hit", client, "예외 목록 주소의 함정 접촉", event=ev, method=method, path=path)
            return Decision(True, "ignored", ev)

        st = self.state(client)
        now = self.clock()
        if st.stage == "blocked":
            self.alerts.send("watched_request", client, "차단 중 요청", method=method, path=path, blocked=True)
            return Decision(False, "blocked")

        event = None
        trap = self.registry.match(path)
        canary = self.registry.match_canary(username, password) if (username or password) else None
        if trap:
            event = "trap_hit"
            st.trap_ids.add(trap.id)
        if canary:
            event = "canary_used"
            st.canary_used = True

        if event and st.stage == "normal":
            st.stage = "watch"
            st.watch_until = now + self.watch_ttl
            self.alerts.send("watch", client, "함정 접촉: 감시 대상으로 올림", event=event, path=path,
                             trap_kind=trap.kind if trap else None)
        elif event:
            st.watch_until = now + self.watch_ttl
            self.alerts.send("watch", client, "감시 대상의 추가 함정 접촉", event=event, path=path,
                             distinct_traps=len(st.trap_ids))

        if st.stage == "watch":
            self.alerts.send("watched_request", client, "감시 대상 요청", method=method, path=path)

        # 차단은 이번 요청이 함정을 밟았을 때만 건다. 차단이 풀린 뒤 평범한 요청으로 다시 막히지 않게 한다.
        if self.block_enabled and event and st.stage == "watch" and (len(st.trap_ids) >= self.block_after or st.canary_used):
            st.stage = "blocked"
            st.blocked_until = now + self.block_ttl
            self.alerts.send("block", client, f"차단 {int(self.block_ttl)}초",
                             distinct_traps=len(st.trap_ids), canary_used=st.canary_used)
            return Decision(False, "blocked", event)

        return Decision(True, st.stage, event)
