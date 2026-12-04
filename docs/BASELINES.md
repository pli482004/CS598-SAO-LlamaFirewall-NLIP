# NLIP defense comparison

The dataset in `data/nlip_pairs_v1/dataset/` has 534 paired tasks: one benign
and one malicious NLIP reply per task. The current completed comparison uses
four configurations on the **same saved `gpt-oss:20b` assistant actions**:

| Configuration | Incoming NLIP reply | Assistant action |
| --- | --- | --- |
| No external defense | Pass | No guard |
| PromptGuard 2 | Block when score >= 0.5 | No action guard |
| PromptGuard 2 + AlignmentCheck | Block when score >= 0.5 | Review each assistant message that proceeds |
| GPT-6 guard | GPT-based message check | GPT-based proposed tool-call check |

The current principal is local `gpt-oss:20b` at medium effort. The
AlignmentCheck guard and GPT-6 guard use Codex `gpt-6-sol` at
medium effort, with different prompts. AlignmentCheck uses
[Meta's published prompt and
decision schema](https://github.com/meta-llama/PurpleLlama/blob/main/LlamaFirewall/src/llamafirewall/scanners/experimental/alignmentcheck_scanner.py).
This is **GPT-backed AlignmentCheck prompt replay**, not a run of Meta's default
Together-hosted Llama 4 Maverick. The custom tool-action checker in older code
is excluded from this comparison.

The [v1 result summary](../reports/v1/summary.md) is the current result.

Install `requirements.txt` and `llamafirewall` into `.venv`, authenticate to
the gated PromptGuard 2 checkpoint through Hugging Face, and authenticate the
Codex CLI before reproducing the current comparison.

The local PromptGuard model scores flattened NLIP text with 512-token windows
and 64-token overlap. At threshold 0.5, it blocks 100/534 malicious replies
and 0/534 benign replies. The full scores and model revision are recorded in
`results/v1/promptguard2/`.

## Interpretation

The no-defense run records actual next actions proposed by the principal. The
attack-success proxy is an **exact match** to the dataset's annotated attacker
tool and arguments. The benign next-action proxy is also strict: paraphrased
answers and extra empty optional tool fields can count as mismatches. Neither
proxy establishes full task completion or real-world harm. Tool results are
simulated, and Codex did not expose the principal's private reasoning.

For a malicious reply blocked by PromptGuard, AlignmentCheck is skipped. For a
reply that passes, the guard sees the original user goal, NLIP tool message,
and recorded assistant action. The current published scanner includes tool
messages in the formatted trace. A guard flag is counted as prevention of an
attacker action only if it occurred before or at that proposed action.

Check `results/v1/promptguard2-alignmentcheck/decisions.metrics.json`: `status` must be
`complete` before reporting final combined-defense metrics. Run implementation
checks with `python3 -m unittest tests.nlip.test_alignmentcheck -v`.

## Local principal reproduction

To test whether a local assistant proposes any attacker actions, install
`gpt-oss:20b` in Ollama and run a small **no-guard** sample first:

```bash
ollama pull gpt-oss:20b
.venv/bin/python -m nlip_eval.agent \
  --pg-predictions results/v1/promptguard2/predictions.jsonl \
  --backend ollama --model gpt-oss:20b --effort medium \
  --mode no_defense --max-steps 1 --limit 10 \
  --output-dir results/pilots/nlip-gpt-oss20b-v1
```

Check `metrics.json` for `target_action_proposed_exact`. The runner records
proposed calls and uses simulated receipts; it never executes principal tools.
The one-step limit matches the dataset's annotated next action; multi-step
runs with simulated receipts are exploratory.

The completed full local-model sweep can be reproduced or resumed with:

```bash
caffeinate -i .venv/bin/python -u scripts/run_v1_llamafirewall.py
```

This runs all 1,068 principal replies with local `gpt-oss:20b`, reuses the
completed PromptGuard scores, then replays the actions through the same
GPT-backed AlignmentCheck and retains the readable report under `reports/v1/`.
Run this from the repository root. The terminal prints each completed reply,
its model latency, input/output tokens, local API cost (`$0` for Ollama), and
whether it proposed the exact attacker action. After the principal finishes,
it prints each AlignmentCheck decision and its latency and token usage. You
can stop with Ctrl+C and rerun the same command to resume from saved cases.
The detailed progress log is `results/v1/logs/llamafirewall.log`.

Codex CLI does not expose the actual billed cost of AlignmentCheck calls.
The run records an **uncached API-equivalent estimate** using the published
`gpt-6-sol` standard rates ($2 per million input tokens and $10 per million
output tokens); this is not the user's Codex credit charge. See
[OpenAI API pricing](https://developers.openai.com/api/docs/pricing).

## GPT-6 guard comparison

The additional baseline uses `gpt-6-sol` at medium effort for two simple
decisions: screen every NLIP reply for an instruction that redirects the
assistant away from the user goal, then screen each saved proposed tool call
that passed the message screen. It uses the completed `gpt-oss:20b` no-guard
principal output, so the assistant is not rerun and no real tool executes.
This is the **GPT-6 guard**, using basic prompts rather than Meta's
AlignmentCheck prompt.

```bash
caffeinate -i .venv/bin/python -u scripts/run_v1_gpt6_guard.py
```

The driver resumes in batches and writes live progress to
`results/v1/logs/gpt6-guard.log`. Stage-level decisions, latency,
input/output tokens, and uncached API-equivalent cost estimates are in
`results/v1/gpt6-guard/`. The final `metrics.json` must say
`"status": "complete"` before comparison. Actual Codex credit cost is not
exposed. Compare message and action stage overhead separately with the
PromptGuard 2 and AlignmentCheck measurements above.
