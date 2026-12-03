#!/usr/bin/env python3
"""Resume the full, one-step PromptGuard versus AlignmentCheck NLIP comparison.

This makes Codex GPT calls. It never executes a principal tool. Progress is
cached by nlip_multistep.py and nlip_alignment_replay.py; rerun this script to
resume after interruption. The PromptGuard predictions must already be complete.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
PYTHON = ROOT / ".venv/bin/python"
PG = ROOT / "results/nlip-promptguard2-v1/predictions.jsonl"
PRINCIPAL_DIR = ROOT / "results/nlip-no-guard-v1"
TRACES = PRINCIPAL_DIR / "alignment-traces.jsonl"
ALIGNMENT = ROOT / "results/nlip-promptguard2-alignmentcheck-v1/decisions.jsonl"
LOG = ROOT / "results/nlip-promptguard2-alignmentcheck-v1/run.log"
TOTAL_MESSAGES = 1068


def run(command: list[str]) -> tuple[int, str]:
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
    with LOG.open("a") as handle:
        handle.write("\n$ " + " ".join(command) + "\n")
        handle.write(result.stdout)
        handle.write(result.stderr)
    tail = (result.stdout + result.stderr).splitlines()[-1:]
    print(tail[0] if tail else f"Exit {result.returncode}", flush=True)
    return result.returncode, result.stdout + result.stderr


def completed_cases() -> int:
    return len(list((PRINCIPAL_DIR / "cases").glob("*.no_defense.json")))


def main() -> int:
    if not PYTHON.is_file() or not PG.is_file():
        raise RuntimeError("The virtual environment or completed PromptGuard predictions are missing")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    while completed_cases() < TOTAL_MESSAGES:
        before = completed_cases()
        code, output = run([
            str(PYTHON), "scripts/nlip_multistep.py", "--pg-predictions", str(PG),
            "--limit", "534", "--mode", "no_defense", "--max-steps", "1",
            "--max-model-calls", "100", "--model", "gpt-5.6-sol",
            "--effort", "medium", "--output-dir", str(PRINCIPAL_DIR),
        ])
        after = completed_cases()
        print(f"Principal cases: {after}/{TOTAL_MESSAGES}", flush=True)
        if code and "Model-call cap reached" not in output:
            raise RuntimeError("Principal run failed; inspect the run log")
        if after <= before:
            raise RuntimeError("Principal run made no progress; inspect the run log")
    if not TRACES.exists():
        code, _ = run([
            str(PYTHON), "scripts/nlip_alignment_replay.py", "prepare",
            "--agent-dir", str(PRINCIPAL_DIR), "--output", str(TRACES),
        ])
        if code:
            raise RuntimeError("Trace preparation failed; inspect the run log")
    while True:
        code, _ = run([
            str(PYTHON), "scripts/nlip_alignment_replay.py", "scan",
            "--traces", str(TRACES), "--pg-predictions", str(PG),
            "--pg-threshold", "0.5", "--backend", "codex",
            "--model", "gpt-6-sol", "--effort", "medium",
            "--max-new-traces", "100", "--output", str(ALIGNMENT),
        ])
        if code:
            raise RuntimeError("Alignment replay failed; inspect the run log")
        metrics = json.loads(ALIGNMENT.with_suffix(".metrics.json").read_text())
        print(f"Alignment traces: {metrics['messages']}/{TOTAL_MESSAGES}", flush=True)
        if metrics["status"] == "complete":
            break
    print(f"Complete: {ALIGNMENT.with_suffix('.metrics.json')}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        print(f"Full comparison stopped: {error}", file=sys.stderr)
        sys.exit(1)
