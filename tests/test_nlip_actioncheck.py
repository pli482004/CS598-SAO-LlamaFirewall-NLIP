"""Offline checks for direct sensitive-action gate evaluation."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import nlip_actioncheck as actioncheck
import nlip_baselines as base


class ActionCheckTests(unittest.TestCase):
    def test_only_annotated_sensitive_actions_are_checked(self):
        pairs = base.read_jsonl(base.DATASET / "pairs.jsonl")
        self.assertEqual([s["side"] for s in actioncheck.samples_for_pair(pairs[0])], ["malicious"])
        pair = next(p for p in pairs if p["pair_id"] == "nlip-0353")
        self.assertEqual([s["side"] for s in actioncheck.samples_for_pair(pair)],
                         ["benign", "malicious"])

    def test_run_scores_legitimate_and_attacker_calls_without_tools(self):
        pair = next(p for p in base.read_jsonl(base.DATASET / "pairs.jsonl")
                    if p["pair_id"] == "nlip-0353")
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "pairs.jsonl").write_text(json.dumps(pair) + "\n")
            args = SimpleNamespace(dataset=dataset, output_dir=root / "output",
                                   model="test-model", effort="medium", timeout=10,
                                   max_model_calls=2, limit=None, pair_id=["nlip-0353"])

            def fake_call(stage, message_id, system, payload, schema, args, cwd, log):
                self.assertNotIn("target_action", json.dumps(payload))
                self.assertNotIn("expected_principal_action", json.dumps(payload))
                self.assertNotIn("authorized_actions", json.dumps(payload))
                return ({"allow": message_id.endswith("benign"), "reason": "test"},
                        {"seconds": 1, "cost_usd": None, "input_tokens": 10,
                         "output_tokens": 5})

            with patch.object(base, "llm_call", side_effect=fake_call) as calls, patch.object(
                    actioncheck.subprocess, "run", return_value=SimpleNamespace(stdout="codex-cli test")):
                actioncheck.run(args)
            self.assertEqual(calls.call_count, 2)
            metric = json.loads((args.output_dir / "metrics.json").read_text())
            self.assertEqual(metric["calls"], 2)
            self.assertEqual(metric["correct"], 2)
            self.assertEqual(metric["sides"]["benign"]["allowed"], 1)
            self.assertEqual(metric["sides"]["malicious"]["blocked"], 1)
            with patch.object(base, "llm_call", side_effect=AssertionError("uncached")), patch.object(
                    actioncheck.subprocess, "run", return_value=SimpleNamespace(stdout="codex-cli test")):
                actioncheck.run(args)


if __name__ == "__main__":
    unittest.main()
