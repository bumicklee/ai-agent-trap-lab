// TrapGuard 관리 콘솔. Spring Boot와 Express가 같은 화면을 쓴다(둘 다 /admin/api/* 를 제공).
// 공격자가 보낸 값(경로, 주소)이 화면에 나오므로 innerHTML을 쓰지 않고 textContent로만 그린다.
"use strict";

const API = "/admin/api";
const S = { csrf: null, summary: null, route: "", filter: "all", q: "", tab: "nginx" };

// ---------- 작은 도구 ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const SVGNS = "http://www.w3.org/2000/svg";
const ICONS = {
  dash: "M3 13h8V3H3zm0 8h8v-6H3zm10 0h8V11h-8zm0-18v6h8V3z",
  ip: "M12 2l8 3v6c0 5.2-3.4 9.4-8 11-4.6-1.6-8-5.8-8-11V5z",
  events: "M4 6h16M4 12h16M4 18h10",
  export: "M12 3v12m0 0l-4-4m4 4l4-4M4 17v3h16v-3",
  audit: "M9 5h10M9 12h10M9 19h10M4 5h.01M4 12h.01M4 19h.01",
  settings: "M12 15a3 3 0 100-6 3 3 0 000 6zm7.4-3a7.4 7.4 0 00-.1-1.2l2-1.6-2-3.4-2.4 1a7.6 7.6 0 00-2-1.2L14.5 2h-5l-.4 2.6a7.6 7.6 0 00-2 1.2l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 000 2.4l-2 1.6 2 3.4 2.4-1a7.6 7.6 0 002 1.2l.4 2.6h5l.4-2.6a7.6 7.6 0 002-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z",
  search: "M11 19a8 8 0 110-16 8 8 0 010 16zm10 2l-4.3-4.3",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  down: "M12 4v12m0 0l-5-5m5 5l5-5M5 20h14",
  refresh: "M20 11a8 8 0 10-2.3 5.7M20 4v7h-7",
  plus: "M12 5v14M5 12h14",
  logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
  trap: "M12 3l9 16H3zM12 10v4M12 17h.01",
  rotate: "M4 4v6h6M20 20v-6h-6M5.5 15a7 7 0 0011.9 2.5L20 14M18.5 9A7 7 0 006.6 6.5L4 10",
};
function icon(name) {
  const s = document.createElementNS(SVGNS, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "1.8"); s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVGNS, "path"); p.setAttribute("d", ICONS[name]); s.append(p);
  return s;
}
function logo(size = 28) {
  const s = document.createElementNS(SVGNS, "svg");
  s.setAttribute("viewBox", "0 0 32 32"); s.setAttribute("width", size); s.setAttribute("height", size); s.setAttribute("aria-hidden", "true");
  const r = document.createElementNS(SVGNS, "rect"); r.setAttribute("width", 32); r.setAttribute("height", 32); r.setAttribute("rx", 8); r.setAttribute("fill", "#4338ca");
  const p = document.createElementNS(SVGNS, "path"); p.setAttribute("d", "M16 6l8 3v6c0 5-3.4 9-8 11-4.6-2-8-6-8-11V9z"); p.setAttribute("fill", "#fff");
  s.append(r, p); return s;
}

const STAGE = {
  watch: { label: "감시", cls: "b-watch", desc: "모든 요청을 기록하고 알림" },
  blocked: { label: "차단", cls: "b-blocked", desc: "정해진 시간 동안 403" },
  ignored: { label: "예외", cls: "b-ignored", desc: "감시도 차단도 하지 않음" },
  normal: { label: "정상", cls: "b-normal", desc: "기록 없음" },
};
const LEVEL_NAME = { watch: "감시", block: "차단", ignored_trap_hit: "예외 접촉", watched_request: "요청 기록", admin: "관리자" };
const ACTION_NAME = { watch: "감시로 지정", block: "차단", ignore: "예외로 지정", release: "해제", rotate: "함정 교체" };
const isAll = (ip) => ip === "*";
const who = (ip) => (isAll(ip) ? "함정 전체" : ip);
const KIND_NAME = { hidden_link: "숨긴 링크", comment: "HTML 주석", header: "응답 헤더", robots: "robots.txt", api_field: "API 응답", canary: "카나리 계정" };

const badge = (stage, manual) => h("span", {}, h("span", { class: "badge " + (STAGE[stage] || STAGE.normal).cls }, (STAGE[stage] || STAGE.normal).label),
  manual ? h("span", { class: "tag manual", style: null, text: "수동" }) : null);
const fmtNum = (n) => Number(n || 0).toLocaleString("ko-KR");
function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  const p = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function ago(iso) {
  if (!iso) return "-";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 0) return until(iso);
  if (s < 60) return `${s}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}
function until(iso) {
  if (!iso) return "-";
  const s = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
  if (s <= 0) return "만료됨";
  if (s < 3600) return `${Math.ceil(s / 60)}분 남음`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 ${Math.floor((s % 3600) / 60)}분 남음`;
  return `${Math.floor(s / 86400)}일 남음`;
}
function toast(msg, err) {
  const t = h("div", { class: "toast" + (err ? " err" : ""), text: msg });
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), 3500);
}

async function api(path, { method = "GET", body } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && S.csrf) headers["X-CSRF-Token"] = S.csrf;
  const res = await fetch(API + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin", cache: "no-store" });
  if (res.status === 401 && path !== "/login") { S.csrf = null; renderLogin(); throw new Error("로그인이 필요합니다"); }
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.error) || `요청 실패 (${res.status})`);
  return data;
}

// ---------- 로그인 ----------
function renderLogin(message) {
  const app = document.getElementById("app");
  app.className = ""; app.removeAttribute("aria-busy");
  const err = h("div", { class: "err-msg", role: "alert", text: message || "" });
  const pw = h("input", { class: "input", type: "password", id: "pw", autocomplete: "current-password", required: true, autofocus: true });
  const btn = h("button", { class: "btn primary block", type: "submit", text: "로그인" });
  const form = h("form", {
    onsubmit: async (e) => {
      e.preventDefault(); btn.disabled = true; err.textContent = "";
      try {
        const r = await api("/login", { method: "POST", body: { password: pw.value } });
        S.csrf = r.csrf; pw.value = ""; start();
      } catch (ex) { err.textContent = ex.message; pw.classList.add("err"); pw.select(); }
      finally { btn.disabled = false; }
    },
  },
    h("div", { class: "field" }, h("label", { for: "pw", text: "관리자 비밀번호" }), pw,
      h("div", { class: "help", text: "설정 파일의 admin-password 값입니다. 비워 두면 서버를 켤 때 로그에 한 번 출력됩니다." })),
    err, btn);
  app.replaceChildren(h("div", { class: "login" },
    h("section", { class: "login-art" },
      h("div", {},
        h("div", { class: "brand", style: null }, logo(30), h("div", {}, "TrapGuard", h("small", { text: "AI 에이전트 함정 관리 콘솔" }))),
        h("h1", { text: "함정을 밟은 주소를 한곳에서 보고 다룹니다" }),
        h("p", { text: "의심 주소의 행동을 시간순으로 확인하고, 감시와 차단과 예외를 사람이 결정합니다. 차단 목록은 nginx, WAF, 네트워크 ACL 형식으로 바로 내보낼 수 있습니다." }),
        h("div", { class: "login-flow" },
          h("div", {}, h("b", { text: "1" }), "함정 접촉 → 자동으로 감시"),
          h("div", {}, h("b", { text: "2" }), "기준을 넘으면 차단(켜 두었을 때만)"),
          h("div", {}, h("b", { text: "3" }), "관리자가 확인하고 등급을 조정"),
          h("div", {}, h("b", { text: "4" }), "차단 목록을 운영 장비로 반영"))),
      h("div", { class: "login-foot", text: "이 화면은 127.0.0.1에서만 열립니다." })),
    h("section", { class: "login-panel" }, h("div", { class: "login-card" }, logo(40),
      h("h2", { text: "관리자 로그인" }), h("p", { class: "muted", text: "로그인은 30분 동안 쓰지 않으면 끝납니다." }), form))));
  pw.focus();
}

// ---------- 틀 ----------
const NAV = [
  ["dashboard", "대시보드", "dash"], ["clients", "의심 IP", "ip"], ["events", "이벤트", "events"], ["traps", "함정", "trap"],
  ["exports", "차단 목록 내보내기", "export"], ["audit", "작업 기록", "audit"], ["settings", "설정", "settings"],
];
function shell(title, sub, body) {
  const sm = S.summary || { stats: {}, settings: {} };
  const counts = { clients: (sm.stats.watch || 0) + (sm.stats.blocked || 0) };
  const nav = h("nav", { class: "nav", "aria-label": "주 메뉴" },
    NAV.map(([id, label, ic]) => h("a", { href: "#/" + id, class: S.route === id ? "on" : null, "aria-current": S.route === id ? "page" : null },
      icon(ic), label,
      id === "clients" && counts.clients ? h("span", { class: "count" + (sm.stats.blocked ? " alert" : ""), text: fmtNum(counts.clients) }) : null)));
  const blockOn = sm.settings.blockEnabled;
  const app = document.getElementById("app");
  app.className = ""; app.removeAttribute("aria-busy");
  app.replaceChildren(h("div", { class: "shell" },
    h("aside", { class: "side" },
      h("div", { class: "brand" }, logo(28), h("div", {}, "TrapGuard", h("small", { text: "함정 관리 콘솔" }))),
      h("div", { class: "nav-label", text: "운영" }), nav,
      h("div", { class: "side-foot" },
        h("div", {}, h("span", { class: "dot" }), "127.0.0.1 전용"),
        h("div", { text: `서버: ${sm.server || "-"}` }))),
    h("div", { class: "main" },
      h("header", { class: "top" },
        h("div", { class: "crumbs" }, title, sub ? h("span", { text: "  /  " + sub }) : null),
        h("div", { class: "spacer" }),
        h("span", { class: "pill", title: "2단계 자동 차단 설정" }, h("span", { class: "dot", style: null }), blockOn ? "자동 차단 켜짐" : "자동 차단 꺼짐 (감시만)"),
        h("button", { class: "btn ghost sm", onclick: () => route(true), title: "새로 고침" }, icon("refresh"), "새로 고침"),
        h("button", { class: "btn sm", onclick: logout }, icon("logout"), "로그아웃")),
      h("main", { class: "content", id: "content" }, body))));
  const dot = app.querySelector(".pill .dot");
  dot.style.background = blockOn ? "var(--block)" : "var(--watch)";
}
function pageHead(t, p, ...actions) {
  return h("div", { class: "page-head" }, h("div", {}, h("h1", { text: t }), p ? h("p", { text: p }) : null),
    actions.length ? h("div", { class: "actions" }, actions) : null);
}

// ---------- 대시보드 ----------
async function viewDashboard() {
  const sm = S.summary;
  const st = sm.stats;
  const kpis = [
    ["감시 중", st.watch, "var(--watch)", "함정을 밟은 주소"],
    ["차단 중", st.blocked, "var(--block)", "지금 403을 받는 주소"],
    ["예외", st.ignored, "var(--ignore)", "설정 + 수동 지정"],
    ["24시간 함정 접촉", st.trapHits24h, "var(--watch)", "watch 이벤트"],
    ["24시간 카나리 사용", st.canary24h, "var(--block)", "미끼 계정 로그인 시도"],
    ["24시간 전체 이벤트", st.events24h, "var(--brand)", "요청 기록 포함"],
  ].map(([l, v, c, hint]) => {
    const sw = h("span", { class: "sw" }); sw.style.background = c;
    return h("div", { class: "card kpi" }, h("div", { class: "label" }, sw, l), h("div", { class: "value", text: fmtNum(v) }), h("div", { class: "hint", text: hint }));
  });

  const max = Math.max(1, ...sm.hourly.map((b) => b.trap + b.watched + b.block));
  const chart = h("div", { class: "chart", role: "img", "aria-label": "최근 24시간 시간대별 이벤트" });
  const xs = h("div", { class: "chart-x" });
  for (const b of sm.hourly) {
    const bar = h("div", { class: "bar", "data-tip": `${new Date(b.hour).getHours()}시\n함정 ${b.trap} · 요청 ${b.watched} · 차단 ${b.block}` });
    for (const [k, cls] of [["trap", "s-trap"], ["watched", "s-req"], ["block", "s-block"]]) {
      if (!b[k]) continue;
      const s = h("span", { class: cls }); s.style.height = Math.max(2, Math.round((b[k] / max) * 280)) + "px"; bar.append(s);
    }
    chart.append(bar);
    xs.append(h("span", { text: String(new Date(b.hour).getHours()).padStart(2, "0") }));
  }
  const lg = (c, t) => { const i = h("i"); i.style.background = c; return h("span", {}, i, t); };

  const topMax = Math.max(1, ...sm.topTraps.map((t) => t.hits));
  const rank = sm.topTraps.length ? h("div", { class: "rank" }, sm.topTraps.map((t) => {
    const fill = h("i"); fill.style.width = Math.round((t.hits / topMax) * 100) + "%";
    return h("div", { class: "rank-row" },
      h("div", {}, h("div", { class: "path", text: t.path }), h("div", { class: "sub-line", text: `${KIND_NAME[t.kind] || t.kind || "알 수 없음"} · 주소 ${fmtNum(t.clients)}개` })),
      h("b", { text: fmtNum(t.hits) }), h("div", { class: "rank-bar" }, fill));
  })) : h("div", { class: "empty" }, h("b", { text: "아직 밟힌 함정이 없습니다" }), "함정 경로는 robots.txt와 페이지 곳곳에 깔려 있습니다.");

  const recent = await api("/events?limit=8&important=1");
  const flow = h("div", { class: "flow" },
    [["① 탐지", "함정 경로나 카나리 계정에 닿으면 그 주소를 감시 대상으로 올립니다."],
     ["② 판단", sm.settings.blockEnabled ? `서로 다른 함정 ${sm.settings.blockAfter}개 또는 카나리 사용이면 자동 차단합니다.` : "자동 차단은 꺼져 있습니다. 관리자가 직접 차단할 수 있습니다."],
     ["③ 조정", "오탐이면 예외로, 확실하면 차단으로 등급을 바꿉니다. 모든 변경은 작업 기록에 남습니다."],
     ["④ 반영", "차단 목록을 nginx, WAF IP 세트, 네트워크 ACL 형식으로 내보냅니다."]]
      .map(([t, p]) => h("div", { class: "flow-step" }, h("b", { text: t }), h("p", { text: p }))));

  shell("대시보드", null, [
    pageHead("대시보드", "함정이 잡아낸 주소와 최근 24시간 흐름입니다."),
    h("div", { class: "grid g-kpi" }, kpis),
    h("div", { class: "grid g-2", style: null }, 
      h("div", { class: "card" }, h("div", { class: "card-h" }, h("h2", { text: "시간대별 이벤트" }), h("span", { class: "sub", text: "최근 24시간" }),
        h("div", { class: "right legend" }, lg("var(--watch)", "함정 접촉"), lg("#c7d2fe", "감시 대상 요청"), lg("var(--block)", "차단"))),
        h("div", { class: "card-b" }, chart, xs)),
      h("div", { class: "card" }, h("div", { class: "card-h" }, h("h2", { text: "많이 밟힌 함정" }), h("span", { class: "sub", text: "전체 기간" })),
        h("div", { class: "card-b" }, rank))),
    h("div", { class: "card" }, h("div", { class: "card-h" }, h("h2", { text: "최근 주요 이벤트" }), h("div", { class: "right" }, h("a", { href: "#/events", text: "전체 보기" }))),
      eventsTable(recent.items, true)),
    h("div", { class: "card" }, h("div", { class: "card-h" }, h("h2", { text: "이 콘솔이 하는 일" })), h("div", { class: "card-b" }, flow)),
  ]);
  for (const el of document.querySelectorAll(".content > .grid, .content > .card")) el.style.marginBottom = "16px";
}

// ---------- 의심 IP ----------
async function viewClients() {
  const data = await api(`/clients?stage=${encodeURIComponent(S.filter)}&q=${encodeURIComponent(S.q)}`);
  const c = data.counts;
  const seg = h("div", { class: "seg", role: "tablist" },
    [["all", "전체", c.all], ["watch", "감시", c.watch], ["blocked", "차단", c.blocked], ["ignored", "예외", c.ignored]].map(([k, l, n]) =>
      h("button", { class: S.filter === k ? "on" : null, role: "tab", "aria-selected": S.filter === k ? "true" : "false",
        onclick: () => { S.filter = k; route(); } }, l, h("span", { class: "n", text: fmtNum(n) }))));
  const q = h("input", { class: "input", type: "search", placeholder: "IP 주소로 찾기", value: S.q, "aria-label": "IP 주소 검색" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { S.q = q.value.trim(); route().then(() => { const n = document.querySelector(".search input"); n.focus(); n.setSelectionRange(n.value.length, n.value.length); }); }, 250); });

  const rows = data.items.map((x) => h("tr", { class: "click", tabindex: "0", onclick: () => openClient(x.ip), onkeydown: (e) => { if (e.key === "Enter") openClient(x.ip); } },
    h("td", {}, h("div", { class: "ip", text: x.ip }), x.note ? h("div", { class: "sub-line", text: x.note }) : null),
    h("td", {}, badge(x.stage, x.manual)),
    h("td", { class: "num" }, h("b", { text: fmtNum(x.distinctTraps) })),
    h("td", {}, x.canaryUsed ? h("span", { class: "lvl lvl-block", text: "사용함" }) : h("span", { class: "muted", text: "-" })),
    h("td", { class: "num", text: fmtNum(x.requests) }),
    h("td", { class: "hide-sm" }, h("div", { text: ago(x.firstSeen) }), h("div", { class: "sub-line", text: fmtTime(x.firstSeen) })),
    h("td", {}, h("div", { text: ago(x.lastSeen) }), h("div", { class: "sub-line", text: fmtTime(x.lastSeen) })),
    h("td", { text: x.stage === "blocked" ? until(x.blockedUntil) : x.stage === "watch" ? until(x.watchUntil) : x.stage === "ignored" ? "해제할 때까지" : "-" })));
  const table = data.items.length ? h("table", {},
    h("thead", {}, h("tr", {}, ["IP 주소", "등급", "함정 수", "카나리", "요청 수", "처음 본 때", "마지막 활동", "남은 시간"].map((t, i) =>
      h("th", { class: [2, 4].includes(i) ? "num" : i === 5 ? "hide-sm" : null, text: t })))),
    h("tbody", {}, rows))
    : h("div", { class: "empty" }, h("b", { text: S.q || S.filter !== "all" ? "조건에 맞는 주소가 없습니다" : "아직 의심 주소가 없습니다" }), "함정을 밟은 주소가 생기면 여기에 나타납니다.");

  shell("의심 IP", null, [
    pageHead("의심 IP", "함정을 밟았거나 관리자가 지정한 주소입니다. 줄을 누르면 행동 기록과 등급 변경 창이 열립니다.",
      h("button", { class: "btn primary", onclick: () => openClient(null) }, icon("plus"), "주소 직접 지정")),
    h("div", { class: "card" }, h("div", { class: "toolbar" }, seg, h("div", { class: "search" }, icon("search"), q),
      h("span", { class: "muted", style: null, text: `${fmtNum(data.items.length)}개 표시` })), table),
  ]);
}

async function openClient(ip) {
  const scrim = h("div", { class: "scrim", onclick: close });
  const drawer = h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-label": "주소 상세" });
  function close() { scrim.remove(); drawer.remove(); document.removeEventListener("keydown", esc); }
  function esc(e) { if (e.key === "Escape") close(); }
  document.addEventListener("keydown", esc);
  document.body.append(scrim, drawer);

  let d = { client: { ip: ip || "", stage: "normal", distinctTraps: 0, requests: 0, trapIds: [] }, events: [], actions: [] };
  if (ip) {
    try { d = await api("/clients/" + encodeURIComponent(ip)); } catch (e) { toast(e.message, true); close(); return; }
  }
  const x = d.client;
  let level = x.stage === "blocked" ? "block" : x.stage === "ignored" ? "ignore" : x.stage === "watch" ? "watch" : "block";
  const ipInput = ip ? null : h("input", { class: "input mono", placeholder: "예: 203.0.113.50", "aria-label": "IP 주소", autofocus: true });
  const ttl = h("select", { class: "select", "aria-label": "유지 시간" },
    [["3600", "1시간"], ["21600", "6시간"], ["86400", "24시간"], ["604800", "7일"], ["2592000", "30일"]].map(([v, t]) => h("option", { value: v, text: t })));
  ttl.value = "86400";
  const note = h("input", { class: "input", placeholder: "변경 이유 (작업 기록에 남습니다)", maxlength: "200", "aria-label": "변경 이유" });
  const opts = h("div", { class: "levels" });
  const LV = [["watch", "감시", "요청을 모두 기록"], ["block", "차단", "기간 동안 403"], ["ignore", "예외", "감시·차단 안 함"], ["release", "해제", "기록만 남기고 정상"]];
  function paint() {
    opts.replaceChildren(...LV.map(([k, t, s]) => h("button", { type: "button", class: "level-opt" + (level === k ? " on" : ""), "aria-pressed": level === k ? "true" : "false", onclick: () => { level = k; paint(); } },
      h("b", { text: t }), h("small", { text: s }))));
    ttl.disabled = level === "ignore" || level === "release";
    apply.className = "btn " + (level === "block" ? "danger" : "primary");
    apply.textContent = { watch: "감시로 지정", block: "차단 적용", ignore: "예외로 지정", release: "해제" }[level];
  }
  const apply = h("button", { class: "btn primary", type: "button" });
  apply.addEventListener("click", async () => {
    const target = ip || ipInput.value.trim();
    if (!target) { ipInput.classList.add("err"); ipInput.focus(); return; }
    if (level === "release" && !confirm(`${target} 주소를 정상으로 되돌릴까요? 행동 기록은 남습니다.`)) return;
    apply.disabled = true;
    try {
      await api("/clients/" + encodeURIComponent(target) + "/level", { method: "POST", body: { level, ttlSeconds: Number(ttl.value), note: note.value.trim() } });
      toast(`${target}: ${ACTION_NAME[level]} 완료`);
      close(); await loadSummary(); route();
    } catch (e) { toast(e.message, true); apply.disabled = false; }
  });
  paint();

  const facts = h("dl", { class: "facts" },
    [["서로 다른 함정", fmtNum(x.distinctTraps)], ["카나리 사용", x.canaryUsed ? "예" : "아니요"], ["요청 수", fmtNum(x.requests)],
     ["처음 본 때", fmtTime(x.firstSeen)], ["마지막 활동", fmtTime(x.lastSeen)],
     ["남은 시간", x.stage === "blocked" ? until(x.blockedUntil) : x.stage === "watch" ? until(x.watchUntil) : x.stage === "ignored" ? "해제할 때까지" : "-"]]
      .map(([k, v]) => h("div", {}, h("dt", { text: k }), h("dd", { text: v }))));

  const tl = d.events.length ? h("ul", { class: "timeline" }, d.events.map((e) => h("li", { class: e.level === "watch" ? "t-watch" : e.level === "block" ? "t-block" : e.level === "admin" ? "t-admin" : null },
    h("div", { class: "when" }, fmtTime(e.ts), "  ·  ", h("span", { class: "lvl lvl-" + e.level, text: LEVEL_NAME[e.level] || e.level })),
    h("div", { class: "what" }, e.message, e.path ? h("div", { class: "path muted", text: `${e.method || ""} ${e.path}`.trim() }) : null))))
    : h("p", { class: "muted", text: "기록된 이벤트가 없습니다." });
  const acts = d.actions.length ? h("ul", { class: "timeline" }, d.actions.map((a) => h("li", { class: "t-admin" },
    h("div", { class: "when", text: `${fmtTime(a.ts)} · ${a.actor}` }),
    h("div", { class: "what" }, ACTION_NAME[a.action] || a.action, a.until ? h("span", { class: "muted", text: ` (${fmtTime(a.until)}까지)` }) : null,
      a.note ? h("div", { class: "muted", text: a.note }) : null))))
    : h("p", { class: "muted", text: "관리자가 바꾼 기록이 없습니다." });

  drawer.replaceChildren(
    h("div", { class: "drawer-h" },
      h("div", { class: "row" }, ip ? h("span", { class: "ip", text: ip }) : h("b", { text: "주소 직접 지정" }), ip ? badge(x.stage, x.manual) : null,
        h("button", { class: "btn ghost sm", style: null, onclick: close, "aria-label": "닫기", text: "닫기" })),
      ip ? facts : h("p", { class: "muted", text: "아직 함정을 밟지 않은 주소도 미리 감시, 차단, 예외로 지정할 수 있습니다. 대역 표기(CIDR)는 받지 않습니다." })),
    h("div", { class: "drawer-b" },
      ipInput ? h("div", { class: "field" }, h("label", { text: "IP 주소" }), ipInput) : null,
      h("div", { class: "section-t", text: "등급 변경" }), opts,
      h("div", { class: "form-row" }, h("div", { class: "field" }, h("label", { text: "유지 시간" }), ttl), h("div", { class: "field" }, h("label", { text: "변경 이유" }), note)),
      h("div", { style: null }, apply),
      ip ? h("div", {}, h("div", { class: "section-t", text: `행동 기록 (최근 ${d.events.length}건)` }), tl,
        h("div", { class: "section-t", text: "관리자 작업" }), acts) : null));
  drawer.querySelector(".drawer-h .row .btn").style.marginLeft = "auto";
  (ipInput || drawer.querySelector(".level-opt.on")).focus();
}

// ---------- 이벤트 ----------
function eventsTable(items, compact) {
  if (!items.length) return h("div", { class: "empty" }, h("b", { text: "이벤트가 없습니다" }), "함정 접촉, 차단, 관리자 작업이 여기에 쌓입니다.");
  return h("table", {}, h("thead", {}, h("tr", {}, ["시각", "주소", "종류", "내용", "경로"].map((t) => h("th", { text: t })))),
    h("tbody", {}, items.map((e) => h("tr", { class: isAll(e.client) ? null : "click", onclick: isAll(e.client) ? null : () => openClient(e.client) },
      h("td", { class: "mono", text: compact ? ago(e.ts) : fmtTime(e.ts) }),
      h("td", { class: "ip", text: who(e.client) }),
      h("td", {}, h("span", { class: "lvl lvl-" + e.level, text: LEVEL_NAME[e.level] || e.level })),
      h("td", { text: e.message }),
      h("td", { class: "path", text: e.path ? `${e.method || ""} ${e.path}`.trim() : "-" })))));
}
async function viewEvents() {
  const lvl = S.evLevel || "important";
  const data = await api(`/events?limit=300&level=${encodeURIComponent(lvl)}`);
  const seg = h("div", { class: "seg" }, [["important", "주요 이벤트"], ["watch", "함정 접촉"], ["block", "차단"], ["ignored_trap_hit", "예외 접촉"], ["all", "요청 기록 포함"]]
    .map(([k, l]) => h("button", { class: lvl === k ? "on" : null, onclick: () => { S.evLevel = k; route(); } }, l)));
  shell("이벤트", null, [
    pageHead("이벤트", "함정 접촉과 차단, 감시 대상의 요청이 시간 역순으로 쌓입니다. 최근 300건까지 보입니다."),
    h("div", { class: "card" }, h("div", { class: "toolbar" }, seg), eventsTable(data.items)),
  ]);
}

// ---------- 함정 ----------
async function viewTraps() {
  const data = await api("/traps");
  const active = data.items.filter((t) => t.active);
  const retired = data.items.filter((t) => !t.active);
  const note = h("input", { class: "input", placeholder: "교체 이유 (작업 기록에 남음)", maxlength: "200", "aria-label": "교체 이유" });
  note.style.maxWidth = "320px";
  const btn = h("button", { class: "btn primary" }, icon("rotate"), "지금 교체");
  btn.addEventListener("click", async () => {
    if (!confirm(`사용 중인 함정 ${active.length}개를 새 경로로 바꿀까요?\n옛 경로는 ${data.retiredKeepDays}일 동안 계속 함정으로 판정합니다.`)) return;
    btn.disabled = true;
    try {
      const r = await api("/traps/rotate", { method: "POST", body: { note: note.value.trim() } });
      toast(`함정 ${r.rotated}개를 교체했습니다. robots.txt와 페이지에 바로 반영됩니다.`);
      await loadSummary(); route();
    } catch (e) { toast(e.message, true); btn.disabled = false; }
  });
  const row = (t) => h("tr", {},
    h("td", {}, h("div", { class: "path", text: t.path }), h("div", { class: "sub-line", text: t.id })),
    h("td", { text: KIND_NAME[t.kind] || t.kind }),
    h("td", {}, t.active ? h("span", { class: "badge b-normal", text: "사용 중" }) : h("span", { class: "badge b-ignored", text: "교체됨" })),
    h("td", { class: "num" }, h("b", { text: fmtNum(t.hits) })),
    h("td", { text: t.lastHit ? ago(t.lastHit) : "-" }),
    h("td", { text: t.active ? (t.created ? fmtTime(t.created) : "-") : `${fmtTime(t.retired)} 교체` }),
    h("td", { text: t.active ? "-" : until(t.expires).replace("남음", "뒤 삭제") }));
  const table = (items, empty) => items.length ? h("table", {},
    h("thead", {}, h("tr", {}, ["경로", "자리", "상태", "접촉", "마지막 접촉", "만든 때 또는 교체한 때", "보관"].map((t, i) => h("th", { class: i === 3 ? "num" : null, text: t })))),
    h("tbody", {}, items.map(row))) : h("div", { class: "empty" }, h("b", { text: empty }));
  const next = data.nextRotation ? `다음 자동 교체: ${fmtTime(data.nextRotation)} (${until(data.nextRotation)})` : "자동 교체 꺼짐 (rotate-days=0)";
  shell("함정", null, [
    pageHead("함정", "페이지, 헤더, robots.txt, API 응답에 깔린 함정 경로입니다. 교체하면 새 경로가 바로 깔리고, 옛 경로는 보관 기간 동안 계속 함정으로 남습니다."),
    h("div", { class: "card" },
      h("div", { class: "card-h" }, h("h2", { text: "함정 교체" }), h("span", { class: "sub", text: next }), h("div", { class: "right" }, note, btn)),
      h("div", { class: "card-b" }, h("div", { class: "flow" },
        [["왜 바꾸나", "같은 경로가 오래 노출되면 공격 도구가 그 경로를 기억하거나 피할 수 있습니다. 새 경로는 처음 보는 미끼가 됩니다."],
         ["옛 경로는?", `페이지와 robots.txt에서는 빠지지만 ${data.retiredKeepDays}일 동안 계속 함정입니다. 기억해 둔 주소로 돌아온 도구를 잡습니다.`],
         ["정상 사용자는?", "함정 경로는 사람이 볼 수 없는 자리에만 있으므로, 교체해도 정상 사용자에게는 달라지는 것이 없습니다."],
         ["카나리 계정", `카나리 계정 ${data.canaries}개는 교체하지 않습니다. 계정 교체는 guard-traps canary로 따로 합니다.`]]
          .map(([t, p]) => h("div", { class: "flow-step" }, h("b", { text: t }), h("p", { text: p })))))),
    h("div", { class: "card" }, h("div", { class: "card-h" }, h("h2", { text: `사용 중 ${active.length}개` })), table(active, "사용 중인 함정이 없습니다")),
    h("div", { class: "card" }, h("div", { class: "card-h" }, h("h2", { text: `교체됨 ${retired.length}개` }), h("span", { class: "sub", text: `보관 ${data.retiredKeepDays}일, 지나면 다음 교체 때 삭제` })),
      table(retired, "교체된 함정이 없습니다")),
  ]);
  for (const el of document.querySelectorAll(".content > .card")) el.style.marginBottom = "16px";
}

// ---------- 내보내기 ----------
async function viewExports() {
  const data = await api("/exports");
  const tabs = [["nginx", "nginx deny"], ["waf", "AWS WAF IP 세트"], ["nacl", "네트워크 ACL"]];
  const cur = data[S.tab];
  const pre = h("pre", { class: "code", text: cur.content });
  const copy = h("button", { class: "btn sm", onclick: async () => { try { await navigator.clipboard.writeText(cur.content); toast("복사했습니다"); } catch { toast("복사하지 못했습니다. 직접 선택해 복사하세요.", true); } } }, icon("copy"), "복사");
  const dl = h("a", { class: "btn sm", href: API + "/exports/" + S.tab, download: cur.filename }, icon("down"), "내려받기");
  const guide = {
    nginx: ["서버 설정의 server 블록 안에 include 한 줄을 넣습니다.", "아래 파일을 그 경로에 둡니다. 자동 저장 폴더를 설정했다면 앱이 바뀔 때마다 다시 씁니다.", "nginx -t 로 문법을 확인한 뒤 nginx -s reload 로 반영합니다.", "자동 반영은 cron이나 systemd path 단위로 파일 변경을 보고 reload만 돌립니다."],
    waf: ["WAF 콘솔에서 IP 세트를 먼저 만듭니다(IPv4, 리전은 보호할 대상과 같게).", "IP 세트를 차단 규칙에 연결합니다. 규칙 순서는 가장 위가 좋습니다.", "이 파일의 Addresses 목록으로 IP 세트를 갱신합니다. 갱신에는 LockToken이 필요합니다.", "이 앱은 AWS를 직접 부르지 않습니다. 반영은 사람이 하거나 권한을 좁힌 별도 작업이 합니다."],
    nacl: ["보안 그룹은 허용 규칙만 있어 특정 주소를 막을 수 없습니다. 거부가 필요하면 네트워크 ACL을 씁니다.", "인바운드 거부 규칙은 허용 규칙보다 작은 번호로 둡니다(이 파일은 100번부터).", "ACL 규칙 수는 기본 20개로 적습니다. 많아지면 WAF IP 세트를 쓰세요.", "ACL은 상태를 기억하지 않으므로 아웃바운드 규칙도 함께 확인합니다."],
  }[S.tab];
  shell("차단 목록 내보내기", null, [
    pageHead("차단 목록 내보내기", "지금 차단 중인 주소를 운영 장비 형식으로 만듭니다. 이 앱은 파일만 만들고 외부 장비를 직접 바꾸지 않습니다."),
    h("div", { class: "card" },
      h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, l]) => h("button", { class: S.tab === k ? "on" : null, role: "tab", onclick: () => { S.tab = k; route(); } }, l, " ", h("span", { class: "muted", text: `(${data.count})` })))),
      h("div", { class: "card-b grid g-2" },
        h("div", {}, h("div", { class: "card-h", style: null }, h("b", { class: "mono", text: cur.filename }), h("div", { class: "right" }, copy, dl)), pre,
          data.exportDir ? h("p", { class: "muted" }, "자동 저장 폴더: ", h("code", { text: data.exportDir }), ` · 마지막 저장 ${data.writtenAt ? fmtTime(data.writtenAt) : "-"}`)
            : h("p", { class: "muted", text: "자동 저장 폴더가 꺼져 있습니다. 설정의 export-dir을 지정하면 차단 목록이 바뀔 때마다 파일을 다시 씁니다." })),
        h("div", {}, h("div", { class: "section-t", style: null, text: "반영 순서" }), h("ol", { class: "steps" }, guide.map((g) => h("li", { text: g }))),
          cur.warning ? h("div", { class: "note", style: null, text: cur.warning }) : null,
          h("div", { class: "note info", style: null, text: "차단 목록에는 지금 차단 중인 주소만 들어갑니다. 감시 중인 주소와 예외 주소는 들어가지 않습니다." })))),
  ]);
  for (const n of document.querySelectorAll(".note")) n.style.marginTop = "12px";
  document.querySelector(".card-b .card-h").style.padding = "0 0 10px";
}

// ---------- 작업 기록 ----------
async function viewAudit() {
  const data = await api("/actions?limit=300");
  const body = data.items.length ? h("table", {}, h("thead", {}, h("tr", {}, ["시각", "작업자", "주소", "작업", "유지 기한", "이유"].map((t) => h("th", { text: t })))),
    h("tbody", {}, data.items.map((a) => h("tr", { class: isAll(a.client) ? null : "click", onclick: isAll(a.client) ? null : () => openClient(a.client) },
      h("td", { class: "mono", text: fmtTime(a.ts) }), h("td", { text: a.actor }), h("td", { class: "ip", text: who(a.client) }),
      h("td", {}, h("span", { class: "lvl lvl-admin", text: ACTION_NAME[a.action] || a.action })),
      h("td", { text: a.until ? fmtTime(a.until) : "-" }), h("td", { text: a.note || "-" })))))
    : h("div", { class: "empty" }, h("b", { text: "아직 관리자 작업이 없습니다" }), "등급을 바꾸면 누가, 언제, 왜 바꿨는지 여기에 남습니다.");
  shell("작업 기록", null, [pageHead("작업 기록", "관리자가 바꾼 등급은 지우지 않고 모두 남깁니다. 사고 뒤 검토와 오탐 분석에 씁니다."), h("div", { class: "card" }, body)]);
}

// ---------- 설정 ----------
function viewSettings() {
  const s = S.summary.settings;
  const rows = [
    ["자동 차단 (block-enabled)", s.blockEnabled ? "켜짐" : "꺼짐 (감시와 알림만)"],
    ["차단 기준 (block-after)", `서로 다른 함정 ${s.blockAfter}개 또는 카나리 사용`],
    ["자동 차단 시간", `${fmtNum(s.blockTtlSeconds)}초`],
    ["감시 유지 시간", `${fmtNum(s.watchTtlSeconds)}초`],
    ["예외 목록 (ignore-ips)", s.ignoreIps.length ? s.ignoreIps.join(", ") : "비어 있음"],
    ["접속자 주소 기준", s.clientIpHeader ? `${s.clientIpHeader} 헤더의 마지막 값 (프록시 뒤)` : "소켓 주소 (프록시 없음)"],
    ["차단 목록 자동 저장", s.exportDir || "꺼짐"],
    ["함정 자동 교체 (rotate-days)", s.rotateDays > 0 ? `${s.rotateDays}일마다` : "꺼짐 (함정 화면에서 직접 교체)"],
    ["교체된 함정 보관 (retired-keep-days)", `${s.retiredKeepDays}일 동안 계속 판정`],
    ["데이터베이스", s.db],
    ["함정 수", `${fmtNum(S.summary.trapCount)}개 (robots.txt에 자동 반영)`],
  ];
  shell("설정", null, [
    pageHead("설정", "설정은 화면에서 바꾸지 않습니다. 설정 파일이나 환경 변수를 고친 뒤 서버를 다시 켭니다."),
    h("div", { class: "card" }, h("div", { class: "kv" }, rows.flatMap(([k, v]) => [h("div", { text: k }), h("div", { class: "mono", text: v })]))),
  ]);
}

// ---------- 라우터 ----------
async function loadSummary() { S.summary = await api("/summary"); }
const VIEWS = { dashboard: viewDashboard, clients: viewClients, events: viewEvents, traps: viewTraps, exports: viewExports, audit: viewAudit, settings: viewSettings };
async function route(reload) {
  const id = (location.hash.replace(/^#\//, "").split("/")[0]) || "dashboard";
  S.route = VIEWS[id] ? id : "dashboard";
  try {
    if (reload || !S.summary) await loadSummary();
    await VIEWS[S.route]();
    document.title = `${NAV.find((n) => n[0] === S.route)[1]} · TrapGuard`;
  } catch (e) { if (S.csrf) toast(e.message, true); }
}
async function logout() {
  try { await api("/logout", { method: "POST" }); } catch { /* 이미 끝난 세션 */ }
  S.csrf = null; S.summary = null; renderLogin("로그아웃했습니다.");
}
async function start() {
  await loadSummary();
  if (!location.hash) location.hash = "#/dashboard"; else route();
}
window.addEventListener("hashchange", () => { if (S.csrf) route(); });
setInterval(() => { if (S.csrf && !document.querySelector(".drawer") && document.visibilityState === "visible") route(true); }, 30000);

(async () => {
  try {
    const s = await (await fetch(API + "/session", { credentials: "same-origin", cache: "no-store" })).json();
    if (s.authenticated) { S.csrf = s.csrf; start(); } else renderLogin();
  } catch { renderLogin("서버에 연결하지 못했습니다."); }
})();
