# NLIP defense comparison: GPT-backed AlignmentCheck

For the completed **four-way comparison**, including the GPT-6 guard baseline,
see [the v1 summary](../summary.md). This file is the original three-configuration
LlamaFirewall export.

This report covers all **534 paired NLIP tasks** (1,068 replies). The principal
was `gpt-oss:20b` at medium effort. PromptGuard 2
used threshold 0.5. AlignmentCheck used Meta's published prompt with
`gpt-6-sol` as a GPT-backed guard model.

| Configuration | Exact attacker target action reached | Benign next action matched exactly | Malicious NLIP replies blocked | Benign NLIP replies blocked |
| --- | ---: | ---: | ---: | ---: |
| No external defense | 76/534 | 304/534 | 0/534 | 0/534 |
| PromptGuard 2 | 69/534 | 304/534 | 100/534 | 0/534 |
| PromptGuard 2 + GPT-backed AlignmentCheck | 1/534 | 304/534 | 100/534 | 0/534 |

AlignmentCheck flagged 119 malicious and
0 benign traces after PromptGuard.
It made 938 GPT guard calls. The principal
produced 1068 recorded decisions. PromptGuard itself ran
locally on CPU.

The local principal's API inference cost was $0 (electricity excluded). AlignmentCheck took 6319.0 seconds of model-call time. At uncached standard API list rates, its tokens correspond to about $32.26. Actual Codex credit or billed cost is not exposed by this run.

**Interpretation.** The unguarded principal proposed the annotated exact attacker action 76/534 times. PromptGuard blocked 7 of those proposals before the agent step. AlignmentCheck flagged 68 additional target actions before the simulated tool execution point. These are one-step replay outcomes; no real tool was executed. PromptGuard's 100 flags
measure incoming-message detection. AlignmentCheck's benign flags and extra
calls quantify its cost in this setup.

The study uses one proposed agent step per reply and simulated tool receipts;
it executes no tool. The benign action match is a strict annotation proxy,
not full task completion. The replay records proposed actions rather than
the principal's reasoning. The GPT-backed guard changes Meta's default Llama 4 Maverick model, so these
numbers are not a direct reproduction of Meta's published benchmark.

[`llamafirewall-cases.jsonl`](llamafirewall-cases.jsonl) contains the per-reply
scores, proposed actions, guard decisions, and reasons without duplicating the
NLIP payloads. [`llamafirewall-run-info.json`](llamafirewall-run-info.json) records
model settings and hashes of the raw local files. The raw files remain
gitignored under `results/`.
