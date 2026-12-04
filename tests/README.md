# Tests

| Folder | Checks |
| --- | --- |
| [`nlip/`](nlip/) | Assistant replay, PromptGuard helpers, AlignmentCheck, GPT-6 guard, and Ollama adapter |
| [`pipeline/`](pipeline/) | Dataset construction checks |
| [`legacy/`](legacy/) | Earlier JailbreakBench and custom action checker |

Run the full suite from the repository root:

```bash
.venv/bin/python -m unittest discover -s tests -q
```

These tests use fixtures and mocks; they do not rerun the 534-pair experiment.
