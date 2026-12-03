# Adapting LlamaFirewall to NLIP

The project compares two defenses for incoming Natural Language Interaction
Protocol (NLIP) replies: PromptGuard 2 alone and PromptGuard 2 followed by
AlignmentCheck. An unguarded principal run supplies the reference behavior.
The dataset in `data/nlip_pairs_v1/dataset/` contains 534 benign/malicious
reply pairs with annotated expected and attacker-desired actions. See
`nlip_pipeline/README.md` for its generation and review process.

## Current evaluation

- `scripts/nlip_baselines.py promptguard` scores every incoming NLIP reply with the
  pinned PromptGuard 2 86M checkpoint. It uses direct Transformers inference.
- `scripts/nlip_multistep.py` records the unguarded Codex GPT principal's next action
  on each reply. The current full run uses one step and simulated tool
  receipts; no real tool is executed.
- `scripts/nlip_alignment_replay.py` converts those records to traces, applies the
  completed PromptGuard scores, and runs Meta's published AlignmentCheck prompt
  on assistant actions that proceed. The guard LLM is Codex GPT, a documented
  model substitution from Meta's default Llama 4 Maverick.
- `scripts/run_nlip_full_comparison.py` resumes the full run and saves all raw output
  under the gitignored `results/` directory.

The previous custom tool-action checker is separate from this comparison and
must not be reported as LlamaFirewall AlignmentCheck. `scripts/evaluate.py` contains an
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

See [BASELINES.md](BASELINES.md) for reproduction and [EXPERIMENTS.md](EXPERIMENTS.md)
for current findings. Only `status: complete` results should be used for final
combined-defense numbers.
