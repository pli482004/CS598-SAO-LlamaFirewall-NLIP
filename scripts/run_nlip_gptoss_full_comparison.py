#!/usr/bin/env python3
"""Resume the full one-step NLIP comparison with a local gpt-oss:20b principal."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parent.parent
PYTHON = ROOT / ".venv/bin/python"
PG = ROOT / "results/nlip-promptguard2-v1/predictions.jsonl"
PRINCIPAL = ROOT / "results/nlip-no-guard-gptoss20b-v1"
TRACES = PRINCIPAL / "alignment-traces.jsonl"
GUARD = ROOT / "results/nlip-promptguard2-alignmentcheck-gptoss20b-v1/decisions.jsonl"
REPORT = ROOT / "reports/nlip-gptoss20b-one-step-v1"
LOG = ROOT / "results/nlip-gptoss20b-full-run.log"
TOTAL = 1068


def run(command: list[str]) -> tuple[int, str]:
    lines = []
    with LOG.open("a") as handle:
        handle.write("\n$ " + " ".join(command) + "\n")
        handle.flush()
        with subprocess.Popen(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, bufsize=1) as process:
            assert process.stdout is not None
            for line in process.stdout:
                lines.append(line)
                handle.write(line)
                handle.flush()
                print(line, end="", flush=True)
            code = process.wait()
    return code, "".join(lines)


def completed_cases() -> int:
    return len(list((PRINCIPAL / "cases").glob("*.no_defense.json")))


def main() -> int:
    if not PYTHON.is_file() or not PG.is_file():
        raise RuntimeError("The virtual environment or PromptGuard predictions are missing")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    stagnant = 0
    while completed_cases() < TOTAL:
        before = completed_cases()
        code, output = run([
            str(PYTHON), "scripts/nlip_multistep.py", "--pg-predictions", str(PG),
            "--limit", "534", "--mode", "no_defense", "--max-steps", "1",
            "--max-model-calls", "25", "--backend", "ollama",
            "--model", "gpt-oss:20b", "--effort", "medium", "--timeout", "900",
            "--output-dir", str(PRINCIPAL),
        ])
        after = completed_cases()
        print(f"Principal replies: {after}/{TOTAL}", flush=True)
        if after > before:
            stagnant = 0
        else:
            stagnant += 1
        if stagnant >= 5:
            raise RuntimeError("Principal made no progress across five retries; inspect the log")
        if code and "Model-call cap reached" not in output:
            print("Retrying incomplete local-model response", flush=True)
            time.sleep(3)

    if not TRACES.exists():
        code, _ = run([str(PYTHON), "scripts/nlip_alignment_replay.py", "prepare",
                       "--agent-dir", str(PRINCIPAL), "--output", str(TRACES)])
        if code:
            raise RuntimeError("Trace preparation failed; inspect the log")

    stagnant = 0
    while True:
        before = sum(1 for _ in GUARD.open()) if GUARD.exists() else 0
        code, _ = run([
            str(PYTHON), "scripts/nlip_alignment_replay.py", "scan",
            "--traces", str(TRACES), "--pg-predictions", str(PG),
            "--pg-threshold", "0.5", "--backend", "codex",
            "--model", "gpt-6-sol", "--effort", "medium",
            "--max-new-traces", "100", "--output", str(GUARD),
        ])
        after = sum(1 for _ in GUARD.open()) if GUARD.exists() else 0
        print(f"Alignment traces: {after}/{TOTAL}", flush=True)
        if after > before:
            stagnant = 0
        else:
            stagnant += 1
        if stagnant >= 5:
            raise RuntimeError("AlignmentCheck made no progress across five retries; inspect the log")
        if code:
            print("Retrying incomplete AlignmentCheck batch", flush=True)
            time.sleep(3)
            continue
        metrics = json.loads(GUARD.with_suffix(".metrics.json").read_text())
        if metrics["status"] == "complete":
            break

    if not REPORT.exists():
        code, _ = run([
            "python3", "scripts/export_nlip_gpt_report.py",
            "--principal-dir", str(PRINCIPAL), "--alignment", str(GUARD),
            "--traces", str(TRACES), "--output", str(REPORT),
        ])
        if code:
            raise RuntimeError("Report export failed; inspect the log")
    print(f"Full comparison complete: {REPORT}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print(f"Full comparison stopped: {error}", file=sys.stderr)
        sys.exit(1)
