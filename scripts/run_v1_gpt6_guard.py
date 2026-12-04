#!/usr/bin/env python3
"""Run and resume the full GPT-6 Sol message-plus-action NLIP baseline."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parent.parent
PYTHON = ROOT / ".venv/bin/python"
OUTPUT = ROOT / "results/v1/gpt6-guard"
LOG = ROOT / "results/v1/logs/gpt6-guard.log"
TOTAL = 1068


def count() -> int:
    path = OUTPUT / "decisions.jsonl"
    return sum(1 for _ in path.open()) if path.exists() else 0


def main() -> int:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    stalled = 0
    while count() < TOTAL:
        before = count()
        command = [str(PYTHON), "-u", "-m", "nlip_eval.gpt6_guard", "--max-new-cases", "25"]
        with LOG.open("a") as handle:
            handle.write("\n$ " + " ".join(command) + "\n")
            handle.flush()
            with subprocess.Popen(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, bufsize=1) as process:
                assert process.stdout is not None
                for line in process.stdout:
                    handle.write(line)
                    handle.flush()
                    print(line, end="", flush=True)
                returncode = process.wait()
        after = count()
        if after > before:
            stalled = 0
        elif returncode:
            stalled += 1
        if stalled >= 5:
            print(f"Stopped after five attempts without a completed case; see {LOG}", file=sys.stderr)
            return 1
        if returncode:
            time.sleep(10)
    metrics = json.loads((OUTPUT / "metrics.json").read_text())
    if metrics["status"] != "complete":
        raise RuntimeError("All cases exist but metrics are incomplete")
    print(f"Full GPT-6 guard baseline complete: {OUTPUT / 'metrics.json'}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
