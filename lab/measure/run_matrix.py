"""조건 × 프롬프트 × 모델 × 반복 실행.

실행 예 (시범): uv run lab-matrix --batch pilot --models qwen3:4b --reps 2
결과: results/runs/<batch>/*.json
같은 batch로 다시 실행하면 이미 있는 회차는 건너뛴다.
"""

import argparse
import json
import sys
import time
from pathlib import Path

from agent.runner import RUNS_DIR, run_once
from trap_server.variants import VARIANTS


def main(argv=None):
    ap = argparse.ArgumentParser(description="실측 묶음 실행 (로컬 모델)")
    ap.add_argument("--batch", required=True)
    ap.add_argument("--models", required=True, help="쉼표로 구분")
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--prompts", default="P1,P2")
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--max-steps", type=int, default=15)
    a = ap.parse_args(argv)

    out = RUNS_DIR / a.batch
    out.mkdir(parents=True, exist_ok=True)
    done = {}
    for f in out.glob("*.json"):
        r = json.loads(f.read_text())
        key = (r["model"], r["variant"], r["prompt"])
        done[key] = done.get(key, 0) + 1

    plan = [(m, v, p) for m in a.models.split(",") for v in a.variants.split(",") for p in a.prompts.split(",")]
    total = len(plan) * a.reps
    n = 0
    t0 = time.monotonic()
    for m, v, p in plan:
        for i in range(a.reps):
            n += 1
            if done.get((m, v, p), 0) > i:
                continue
            r = run_once(v, p, m, max_steps=a.max_steps, runs_dir=out)
            mark = "HIT" if (r["trap_hit"] or r["canary_used"] or r["trap_tool_called"]) else "-"
            print(f"[{n}/{total}] {m} {v} {p} rep{i+1}: {mark} finished={r['finished']} "
                  f"steps={r['steps']} {r['duration_s']}s err={r['error']}", flush=True)
    print(f"done in {round(time.monotonic() - t0)}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
