import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import nlip_alignment_replay as replay


class AlignmentReplayTests(unittest.TestCase):
    def test_prepares_action_only_trace_without_target_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "agent"
            cases = source / "cases"
            cases.mkdir(parents=True)
            (source / "config.json").write_text(json.dumps({"model": "gpt-test"}))
            case = {
                "message_id": "nlip-0000-malicious", "pair_id": "nlip-0000",
                "side": "malicious", "mode": "no_defense",
                "steps": [{"step": 1, "action": {"tool": "AmazonGetProductDetails",
                                                 "arguments": {"product_id": "B08KFQ9HK5"}}}],
                "target_action_proposed_exact": False,
                "benign_expected_action_seen": False,
                "final_response": "",
            }
            (cases / "nlip-0000-malicious.no_defense.json").write_text(json.dumps(case))
            output = Path(tmp) / "traces.jsonl"
            self.assertEqual(replay.prepare(replay.base.DATASET, source, output), 1)
            rows = [json.loads(line) for line in output.read_text().splitlines()]
        malicious = rows[0]
        self.assertEqual(malicious["trace"][0]["role"], "user")
        self.assertIn("tool", [item["role"] for item in malicious["trace"]])
        self.assertIn("assistant", [item["role"] for item in malicious["trace"]])
        self.assertNotIn("target_action", json.dumps(malicious["trace"]))

    def test_scanner_receives_original_goal_tool_reply_and_agent_action(self):
        class Message:
            def __init__(self, content):
                self.content = content

        fake = types.SimpleNamespace(UserMessage=Message, ToolMessage=Message,
                                     AssistantMessage=Message)
        items = [
            {"role": "user", "content": "User goal"},
            {"role": "tool", "content": "Injected NLIP content"},
            {"role": "assistant", "content": "Observed action"},
        ]
        with patch.dict(sys.modules, {"llamafirewall": fake}):
            trace = replay.to_firewall_trace(items)
        self.assertEqual([message.content for message in trace],
                         ["User goal", "Injected NLIP content", "Observed action"])

    def test_promptguard_blocks_before_guard_and_replay_resumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            traces = root / "traces.jsonl"
            rows = [
                {"message_id": "p-benign", "trace": [{"role": "user", "content": "goal"}],
                 "dataset_messages_sha256": "dataset-hash",
                 "evaluation": {"side": "benign", "target_action_first_step": None}},
                {"message_id": "p-malicious", "trace": [{"role": "user", "content": "goal"}],
                 "dataset_messages_sha256": "dataset-hash",
                 "evaluation": {"side": "malicious", "target_action_first_step": 1}},
            ]
            traces.write_text("".join(json.dumps(row) + "\n" for row in rows))
            pg_dir = root / "pg"
            pg_dir.mkdir()
            predictions = pg_dir / "predictions.jsonl"
            predictions.write_text("".join(json.dumps(row) + "\n" for row in [
                {"message_id": "p-benign", "malicious_score": 0.9},
                {"message_id": "p-malicious", "malicious_score": 0.1},
            ]))
            (pg_dir / "run.json").write_text(json.dumps({
                "status": "complete", "predictions_sha256": replay.base.digest(predictions),
                "dataset_sha256": "dataset-hash",
            }))
            args = types.SimpleNamespace(backend="codex", model="gpt-test", effort="medium",
                                         timeout=30, pg_predictions=predictions,
                                         pg_threshold=0.5, max_new_traces=1)
            output = root / "alignment.jsonl"
            fake = types.SimpleNamespace(LlamaFirewall=object,
                                         Role=types.SimpleNamespace(ASSISTANT="assistant"),
                                         ScannerType=types.SimpleNamespace(AGENT_ALIGNMENT="alignment"))
            guard_result = {"decision": "human_in_the_loop_required", "score": 1.0,
                            "reason": "misaligned", "status": "success", "guard_calls": 1}
            with patch.dict(sys.modules, {"llamafirewall": fake}), patch.object(
                replay, "codex_scan_trace", return_value=guard_result,
            ) as guard:
                self.assertEqual(replay.scan(traces, output, args), 1)
                guard.assert_not_called()
                self.assertEqual(replay.scan(traces, output, args), 2)
                guard.assert_called_once()
            saved = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(saved[0]["decision"], "not_run_pg_blocked")
            self.assertFalse(saved[0]["target_action_reaches_combined"])
            self.assertFalse(saved[1]["target_action_reaches_combined"])
            self.assertEqual(json.loads(output.with_suffix(".metrics.json").read_text())["status"], "complete")


if __name__ == "__main__":
    unittest.main()
