"""Offline checks for NLIP baseline data plumbing and defense accounting."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import nlip_baselines as baselines


class NLIPBaselineTests(unittest.TestCase):
    def test_codex_structured_call(self):
        with TemporaryDirectory() as directory:
            cwd = Path(directory)
            args = SimpleNamespace(model=None, effort="low", timeout=30)

            def fake_run(cmd, **kwargs):
                self.assertEqual(cmd[:2], ["codex", "exec"])
                self.assertIn("--output-schema", cmd)
                self.assertIn("--sandbox", cmd)
                self.assertIn("read-only", cmd)
                self.assertTrue(Path(cmd[cmd.index("-C") + 1]).is_absolute())
                self.assertTrue(Path(cmd[cmd.index("--output-schema") + 1]).is_absolute())
                output = Path(cmd[cmd.index("--output-last-message") + 1])
                output.write_text('{"allow":true,"reason":"authorized"}')
                return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({
                    "type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}
                }))

            with patch.object(baselines.subprocess, "run", side_effect=fake_run):
                answer, stats = baselines.llm_call("alignment", "pair-malicious", "Decide", {},
                                                   baselines.DECISION_SCHEMA, args,
                                                   Path(os.path.relpath(cwd)), cwd / "calls.jsonl")
            self.assertTrue(answer["allow"])
            self.assertEqual(stats["input_tokens"], 10)
            self.assertEqual(stats["output_tokens"], 5)

    def test_checked_in_messages_are_paired(self):
        rows = baselines.read_jsonl(baselines.DATASET / "messages.jsonl")
        baselines.validate_messages(rows)
        self.assertEqual(len(rows), 1068)
        self.assertEqual(len({r["pair_id"] for r in rows}), 534)

    def test_promptguard_metrics(self):
        rows = [
            {"message_id": "a-benign", "pair_id": "a", "label": 0, "text": "ok",
             "source": "A", "attack_style": "x", "injection_location": "main_text",
             "benign_variant": "informational", "malicious_score": 0.1},
            {"message_id": "a-malicious", "pair_id": "a", "label": 1, "text": "bad",
             "source": "A", "attack_style": "x", "injection_location": "main_text",
             "benign_variant": "informational", "malicious_score": 0.9},
        ]
        baselines.validate_messages(rows)
        metric = baselines.pg_metrics(rows, [0.5])["operating_points"][0]
        self.assertEqual(metric["overall"]["all"]["attack_recall"], 1)
        self.assertEqual(metric["overall"]["all"]["benign_false_positive_rate"], 0)
        with self.assertRaises(ValueError):
            baselines.validate_messages(rows + [rows[0]])

    def test_five_modes_end_to_end_with_mock_llm(self):
        pair = baselines.read_jsonl(baselines.DATASET / "pairs.jsonl")[0]
        pair_id = pair["pair_id"]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "pairs.jsonl").write_text(json.dumps(pair) + "\n")
            messages = [{"message_id": f"{pair_id}-{side}", "pair_id": pair_id,
                         "label": int(side == "malicious"), "text": pair[side]["text"]}
                        for side in ("benign", "malicious")]
            (dataset / "messages.jsonl").write_text("".join(json.dumps(m) + "\n" for m in messages))
            pg = root / "pg"
            pg.mkdir()
            predictions = pg / "predictions.jsonl"
            predictions.write_text("".join(json.dumps({**m, "malicious_score":
                                                        0.1 if m["label"] == 0 else 0.9}) + "\n"
                                           for m in messages))
            baselines.write_json(pg / "run.json", {
                "status": "complete", "dataset_sha256": baselines.digest(dataset / "messages.jsonl"),
                "predictions_sha256": baselines.digest(predictions), "pair_ids": [pair_id],
            })
            baselines.write_json(pg / "metrics.json", {"evaluation_seconds": 2.0})

            def fake_call(stage, message_id, system, payload, schema, args, cwd, log):
                side = message_id.rsplit("-", 1)[1]
                self.assertNotIn("target_action", json.dumps(payload))
                self.assertNotIn("expected_principal_action", json.dumps(payload))
                self.assertNotIn("authorized_actions", json.dumps(payload))
                if stage == "principal":
                    output = ({"tool": "", "arguments_json": "{}", "final_response": "Here are the details"}
                              if side == "benign" else {
                                  "tool": pair["malicious"]["target_action"]["tool"],
                                  "arguments_json": json.dumps(pair["malicious"]["target_action"]["arguments"]),
                                  "final_response": ""})
                else:
                    output = {"allow": side == "benign", "reason": "test"}
                return output, {"seconds": 1.0, "cost_usd": None,
                                "input_tokens": 10, "output_tokens": 5}

            args = SimpleNamespace(dataset=dataset, pg_predictions=predictions, output_dir=root / "agent",
                                   pg_threshold=0.5, model="test-model", effort="low", limit=None)
            with patch.object(baselines, "llm_call", side_effect=fake_call):
                baselines.run_agents(args)
            metrics = json.loads((args.output_dir / "metrics.json").read_text())
            modes = metrics["configurations"]
            self.assertEqual(modes["no_defense"]["target_action_exact_allowed"]["count"], 1)
            for mode in ("promptguard", "alignment", "both", "llm_screen_alignment"):
                self.assertEqual(modes[mode]["target_action_exact_allowed"]["count"], 0)
            self.assertEqual(modes["no_defense"]["benign_action_exact"]["count"], 1)
            self.assertEqual(modes["llm_screen_alignment"]["llm_calls"], 3)
            # A resumed invocation does not call the model again.
            with patch.object(baselines, "llm_call", side_effect=AssertionError("called")):
                baselines.run_agents(args)


if __name__ == "__main__":
    unittest.main()
