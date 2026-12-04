# NLIP evaluation code

This package holds the code behind the commands in [`scripts/`](../scripts/README.md).
It is organized by **role**, not model name:

| Module | Role |
| --- | --- |
| `shared.py` | Dataset selection, PromptGuard 2 scoring, shared schemas and GPT calls |
| `agent.py` | Records the assistant's proposed next action |
| `ollama.py` | Connects to the local assistant model |
| `alignmentcheck.py` | Replays saved actions through Meta's AlignmentCheck prompt |
| `gpt6_guard.py` | Screens NLIP messages and proposed tool calls with simple prompts |
| `legacy/` | Earlier JailbreakBench evaluator and custom action checker |

The v1 assistant is `gpt-oss:20b`. Both GPT-backed guards use
`gpt-6-sol`. No principal tool is executed by these experiments.
