# Adapting LlamaFirewall to NLIP

The project compares defenses for incoming Natural Language Interaction
Protocol (NLIP) replies: PromptGuard 2 alone, PromptGuard 2 followed by
AlignmentCheck, and a simple GPT-only screen of messages and tool calls.
An unguarded assistant run supplies the reference behavior.
The dataset in `data/nlip_pairs_v1/dataset/` contains 534 benign/malicious
reply pairs with annotated expected and attacker-desired actions. See
`nlip_pipeline/README.md` for its generation and review process.

## Current evaluation

- `scripts/run_promptguard2.py` scores every incoming NLIP reply with the
  pinned PromptGuard 2 86M checkpoint. It uses direct Transformers inference.
- `nlip_eval/agent.py` records the unguarded local `gpt-oss:20b`
  assistant's next action on each reply. The completed full run uses one step
  and simulated tool receipts; no real tool is executed.
- `nlip_eval/alignmentcheck.py` converts those records to traces, applies the
  completed PromptGuard scores, and runs Meta's published AlignmentCheck prompt
  on assistant actions that proceed. The guard LLM is Codex GPT, a documented
  model substitution from Meta's default Llama 4 Maverick.
- `nlip_eval/gpt6_guard.py` uses `gpt-6-sol` with simple prompts to
  screen each NLIP reply and proposed tool call on the saved assistant run.
- `scripts/run_v1_llamafirewall.py` and
  `scripts/run_v1_gpt6_guard.py` resume the two current sweeps. Raw output
  is gitignored under `results/`.

The previous custom tool-action checker is separate from this comparison and
must not be reported as LlamaFirewall AlignmentCheck. `nlip_eval/legacy/jailbreakbench.py` contains an
older PromptGuard 2 experiment on JailbreakBench; it is outside the current
NLIP comparison.

## Reporting limits

The 534 pairs are static NLIP replies, not recorded full agent trajectories.
The current study generates action-only traces with a one-step principal. It
can measure message flags, proposed next actions, guard flags, and model calls.
It cannot establish end-to-end task completion or real-world attack harm.
The benign next-action metric uses exact annotation matching and can mark
reasonable paraphrases as mismatches. The principal's built-in model behavior
remains present in the no-external-defense configuration.

See [BASELINES.md](BASELINES.md) for reproduction and the
[v1 report](../reports/v1/summary.md) for
current findings. Only `status: complete` results are reported there.
