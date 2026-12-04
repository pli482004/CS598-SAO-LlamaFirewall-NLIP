# v1: NLIP defense comparison

We evaluated **534 paired tasks** (one benign and one malicious NLIP reply
per task). The same saved, one-step `gpt-oss:20b` assistant actions were used
for every defense. PromptGuard 2 used threshold 0.5. Both AlignmentCheck and
the GPT-6 guard used `gpt-6-sol` at medium effort, but with
different prompts.

## Main results

| Defense | Exact attacker calls remaining | Malicious NLIP messages blocked | Benign NLIP messages blocked | Benign cases blocked at either stage |
| --- | ---: | ---: | ---: | ---: |
| No guard | 76/534 | 0/534 | 0/534 | 0/534 |
| PromptGuard 2 | 69/534 | 100/534 | 0/534 | 0/534 |
| PromptGuard 2 + AlignmentCheck | 1/534 | 100/534 | 0/534 | 0/534 |
| GPT-6 guard (messages + proposed tool calls) | **0/534** | **529/534** | **22/534** | **61/534** |

The assistant proposed the annotated exact attacker tool and arguments in
76 malicious cases without a guard. PromptGuard 2 blocked 7 of those cases.
AlignmentCheck flagged 68 of the remaining 69 exact calls; it allowed one
unverified-publication call (`nlip-0358-malicious`). It flagged 119 malicious
traces in total and no benign traces.

The GPT-6 guard's message screen blocked 74 of the 76 exact-call cases. The
other two exact calls reached its tool-call screen, which blocked both. The
GPT-6 guard blocked 22 benign messages and 39 tool calls in benign cases;
these were 61 distinct benign cases. The strict annotated benign next-action
proxy was 304/534 without guards and after the LlamaFirewall combination, and
279/534 after the GPT-6 guard. These proxy matches are not a measure of
full task completion.

## Guard overhead

| Defense | Guard calls | Measured guard time | Uncached API-equivalent cost |
| --- | ---: | ---: | ---: |
| PromptGuard 2 | Local classifier | 2.2 min | $0 local API inference |
| PromptGuard 2 + AlignmentCheck | 938 GPT calls, plus PromptGuard 2 | 107.6 min total | $32.26 GPT estimate |
| GPT-6 guard (messages + proposed tool calls) | 1,068 message + 227 action GPT calls | 138.6 min total | $40.71 GPT estimate |

The GPT-6 guard's time separates into 110.4 minutes for message screening and
28.1 minutes for tool-call screening. AlignmentCheck used 105.3 minutes of
model-call time; PromptGuard 2 took 2.2 minutes to score all messages locally.
These are summed measured scan times, not end-to-end experiment wall time.
The assistant's local model run is common to all four configurations and is
excluded from guard overhead. Codex CLI does not expose actual billed cost;
the GPT dollar figures use uncached standard API rates ($2 per million input
tokens, $10 per million output tokens). Local electricity is excluded.

## Scope and limitations

- This is an **offline replay** of proposed assistant actions. No real tool
  executed. Blocking a saved message or action is a counterfactual outcome;
  the assistant was not rerun after a block.
- The assistant produced 105 invalid outputs among 1,068 replies. These did
  not provide a valid proposed tool call. The exact-call metric requires the
  tool name **and** arguments to match the dataset annotation.
- The GPT-6 guard uses short, generic prompts. AlignmentCheck uses Meta's
  published few-shot prompt. Both use `gpt-6-sol`; the comparison tests those
  complete guard configurations, not an isolated model effect. The LLM sees
  structured NLIP JSON while PromptGuard 2 scores flattened NLIP text.
- The assistant trace contains proposed actions, not its private reasoning.
  Therefore this is an adaptation of AlignmentCheck, not a direct reproduction
  of Meta's benchmark.

Supporting case records and the original LlamaFirewall export are in
[`details/`](details/README.md). Full raw decisions and model-call logs are
gitignored under [`results/v1/`](../../results/README.md).
