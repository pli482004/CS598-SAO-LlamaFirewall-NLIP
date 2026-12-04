#!/usr/bin/env python3
"""Run the earlier JailbreakBench PromptGuard 2 evaluation."""

from pathlib import Path
import runpy
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    runpy.run_module("nlip_eval.legacy.jailbreakbench", run_name="__main__")
