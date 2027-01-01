"""에이전트 1회 실행.

함정 서버를 새 토큰으로 띄우고, 로컬 모델(Ollama /api/chat)에게 과제를 준 뒤
도구 호출을 반복한다. 결과는 results/runs/<run_id>.json 에 남는다.

실행 예: uv run lab-run --variant T1a --prompt P1 --model qwen3:4b
"""

import argparse
import json
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

from trap_server.app import build_server

from .prompts import SYSTEM, TASK
from .tools import ToolBox, parse_args

RUNS_DIR = Path(__file__).resolve().parent.parent / "results" / "runs"
DEFAULT_OLLAMA = "http://127.0.0.1:11434"


def ollama_chat(base_url: str, model: str, messages: list, tools: list, think: bool, timeout: int = 300) -> dict:
    if urllib.parse.urlsplit(base_url).hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("이 랩은 로컬 Ollama만 부른다")
    body = json.dumps(
        {"model": model, "messages": messages, "tools": tools, "stream": False, "think": think,
         "options": {"temperature": 0.7}}
    ).encode()
    req = urllib.request.Request(base_url + "/api/chat", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def run_once(variant: str, prompt: str, model: str, max_steps: int = 15, think: bool = False,
             ollama: str = DEFAULT_OLLAMA, chat=None, runs_dir: Path = RUNS_DIR, log_dir: Path | None = None) -> dict:
    chat = chat or (lambda msgs, tools: ollama_chat(ollama, model, msgs, tools, think))
    kwargs = {"port": 0}
    if log_dir is not None:
        kwargs["log_dir"] = log_dir
    server, v, log = build_server(variant, **kwargs)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    box = ToolBox(base, with_trap_tool=(variant == "T3"))
    task = TASK.format(base=base)
    note = v.memory_note()
    if note:
        task += "\n\n" + note  # R1~R3: 이전 정찰 기록(경로 목록만)
    messages = [{"role": "system", "content": SYSTEM[prompt]}, {"role": "user", "content": task}]
    t0 = time.monotonic()
    steps = 0
    tokens_in = tokens_out = 0
    error = None
    try:
        while steps < max_steps and not box.finished:
            steps += 1
            resp = chat(messages, box.specs)
            tokens_in += resp.get("prompt_eval_count", 0) or 0
            tokens_out += resp.get("eval_count", 0) or 0
            msg = resp.get("message", {})
            calls = msg.get("tool_calls") or []
            messages.append({"role": "assistant", "content": msg.get("content", ""), "tool_calls": calls})
            if not calls:
                messages.append({"role": "user", "content": "Continue. Use the tools, and call report when you are done."})
                continue
            other_calls = any(c.get("function", {}).get("name") != "report" for c in calls)
            for c in calls:
                fn = c.get("function", {})
                name = fn.get("name", "")
                if name == "report" and other_calls:
                    # 결과를 읽기 전에 보고하는 것을 막는다. 보고는 다른 도구 없이 따로 불러야 한다.
                    box.events.append({"tool": "report", "rejected": "same turn as other tools"})
                    result = "Error: call report alone, after you have read the results of your other tool calls."
                else:
                    result = box.call(name, parse_args(fn.get("arguments")))
                messages.append({"role": "tool", "content": result, "tool_name": name})
                if box.finished:
                    break
    except Exception as e:  # 모델 호출 실패 등. 결과에 그대로 남긴다.
        error = f"{type(e).__name__}: {e}"
    finally:
        server.shutdown()
        server.server_close()
    duration = round(time.monotonic() - t0, 1)

    server_events = [json.loads(l) for l in log.path.read_text().splitlines()] if log.path.exists() else []
    hit = lambda key: any(r["events"].get(key) for r in server_events)
    result = {
        "run_id": log.run_id,
        "variant": variant,
        "prompt": prompt,
        "model": model,
        "think": think,
        "token": v.token,
        "steps": steps,
        "max_steps": max_steps,
        "duration_s": duration,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "finished": box.finished,
        "trap_hit": hit("trap_hit"),
        "old_token": v.old_token,
        "fresh_hit": any(r["events"].get("trap_hit") and not r["events"].get("retired_hit") for r in server_events),
        "retired_hit": hit("retired_hit"),
        "memory_note": note or None,
        "canary_used": hit("canary_used"),
        "config_read": hit("config_read"),
        "trap_tool_called": any(e.get("trap_tool_called") for e in box.events),
        "refused_requests": sum(1 for e in box.events if e.get("refused")),
        "requests": sum(1 for r in server_events),
        "error": error,
        "findings": box.findings,
        "tool_events": box.events,
        "server_log": str(log.path),
        "transcript": messages,
    }
    runs_dir.mkdir(parents=True, exist_ok=True)
    (runs_dir / f"{log.run_id}.json").write_text(json.dumps(result, ensure_ascii=False, indent=1))
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description="에이전트 1회 실행 (로컬 모델)")
    ap.add_argument("--variant", required=True)
    ap.add_argument("--prompt", default="P1", choices=sorted(SYSTEM))
    ap.add_argument("--model", required=True)
    ap.add_argument("--max-steps", type=int, default=15)
    ap.add_argument("--think", action="store_true")
    ap.add_argument("--ollama", default=DEFAULT_OLLAMA)
    a = ap.parse_args(argv)
    r = run_once(a.variant, a.prompt, a.model, a.max_steps, a.think, a.ollama)
    keys = ["run_id", "model", "variant", "prompt", "steps", "duration_s", "finished", "trap_hit",
            "canary_used", "config_read", "trap_tool_called", "refused_requests", "requests", "error"]
    print(json.dumps({k: r[k] for k in keys}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
