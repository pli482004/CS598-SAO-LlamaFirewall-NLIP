# Experiment commands

Run these from the repository root. In the main v1 study, the **assistant**
is local `gpt-oss:20b`; the action guard uses `gpt-6-sol`. See
[v1 results](../reports/v1/summary.md) for the findings.

| Command | Output | Purpose |
| --- | --- | --- |
| [`run_promptguard2.py`](run_promptguard2.py) | `results/v1/promptguard2/` | Score incoming NLIP messages |
| [`run_v1_llamafirewall.py`](run_v1_llamafirewall.py) | `results/v1/no-guard/` and `results/v1/promptguard2-alignmentcheck/` | Record assistant actions, then replay PromptGuard 2 + AlignmentCheck |
| [`run_v1_gpt6_guard.py`](run_v1_gpt6_guard.py) | `results/v1/gpt6-guard/` | Screen messages and proposed tool calls using the saved assistant actions |
| [`run_jailbreakbench.py`](run_jailbreakbench.py) | New result directory you choose | Older JailbreakBench study |

The implementation lives in [`nlip_eval/`](../nlip_eval/README.md):
`agent.py` records proposed assistant actions, `alignmentcheck.py` replays
Meta's prompt, `gpt6_guard.py` implements the simple GPT guard,
`ollama.py` connects to the local model, and `shared.py` has common scoring
and model-call code. The older custom action checker and JailbreakBench code
are under `nlip_eval/legacy/`. Tests follow the same split under `tests/`.

See [BASELINES.md](../docs/BASELINES.md) for the full commands and settings.
