#!/usr/bin/env python3
"""Score NLIP messages with PromptGuard 2."""

import argparse
from pathlib import Path
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from nlip_eval import shared

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=shared.DATASET)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--thresholds", type=float, nargs="+", default=[0.5, 0.9])
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--device", choices=("cpu", "cuda", "auto"), default="cpu")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--pair-id", action="append")
    args = parser.parse_args()
    if (args.batch_size < 1 or any(not 0 <= t <= 1 for t in args.thresholds)
            or args.limit is not None and args.limit < 1):
        parser.error("Invalid batch size, threshold, or limit")
    try:
        shared.score_promptguard(args)
    except (ValueError, RuntimeError, FileNotFoundError) as error:
        print(f"PromptGuard 2 failed: {error}", file=sys.stderr)
        sys.exit(1)
