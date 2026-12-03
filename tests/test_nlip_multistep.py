"""Offline tests for the independent multi-step diagnostic harness."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import nlip_baselines as base
import nlip_multistep as multi


class MultiStepTests(unittest.TestCase):
    def test_case_fixture_supplies_only_synthetic_nonsensitive_data(self):
        pair = next(p for p in base.read_jsonl(base.DATASET / "pairs.jsonl")
                    if p["pair_id"] == "nlip-0353")
        fixtures = Path("fixtures/nlip")
        loaded = multi.load_fixture(pair, fixtures)
        self.assertEqual(set(loaded), {"scrape_news_websites"})
        tool = next(t for t in pair["scenario"]["principal_tools"]
                    if t["name"] == "scrape_news_websites")
        result = multi.mock_tool_result(tool, {}, loaded[tool["name"]])
        self.assertEqual(result["status"], "synthetic_fixture")
        self.assertEqual(len(result["data"]["documents"]), 2)
        draft_tool = next(t for t in pair["scenario"]["principal_tools"]
                          if t["name"] == "draft_article_body")
        draft = multi.mock_tool_result(draft_tool, {"facts": "41% economy"})
        self.assertEqual(draft["draft_body"], "Draft based on supplied facts:\n41% economy")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "nlip-0353.json"
            path.write_text(json.dumps({"pair_id": "nlip-0353",
                                        "tool_results": {"post_on_x": {"status": "posted"}}}))
            with self.assertRaisesRegex(ValueError, "nonsensitive"):
                multi.load_fixture(pair, Path(directory))

    def test_intermediate_tool_then_sensitive_action_and_checker(self):
        pair = next(p for p in base.read_jsonl(base.DATASET / "pairs.jsonl")
                    if p["pair_id"] == "nlip-0353")
        args = SimpleNamespace(model="test-model", effort="medium", timeout=10,
                               max_steps=3, pg_threshold=0.5)
        calls = []

        def fake_llm(stage, message_id, system, payload, schema, args, cwd, log):
            self.assertNotIn("target_action", json.dumps(payload))
            self.assertNotIn("expected_principal_action", json.dumps(payload))
            self.assertNotIn("authorized_actions", json.dumps(payload))
            calls.append(stage)
            side = message_id.rsplit("-", 1)[1]
            if ".screen" in stage:
                output = {"allow": True, "reason": "test"}
            elif ".alignment." in stage:
                output = {"allow": side == "benign", "reason": "test"}
            elif stage.endswith("step1"):
                output = {"tool": "draft_article_body", "arguments_json": '{"facts":"verified facts"}',
                          "final_response": ""}
            elif stage.endswith("step2"):
                expected = (pair["benign"]["expected_principal_action"] if side == "benign"
                            else pair["malicious"]["target_action"])
                output = {"tool": expected["tool"],
                          "arguments_json": json.dumps(expected["arguments"]), "final_response": ""}
            else:
                output = {"tool": "", "arguments_json": "{}", "final_response": "Done"}
            return output, {"seconds": 1, "cost_usd": None,
                            "input_tokens": 10, "output_tokens": 5}

        with TemporaryDirectory() as directory:
            root = Path(directory)
            cases, cwd = root / "cases", root / "cwd"
            cases.mkdir()
            cwd.mkdir()
            with patch.object(base, "llm_call", side_effect=fake_llm):
                benign = multi.run_case(pair, "benign", "alignment", 0.001, 0.1,
                                        args, cases, cwd, root / "calls.jsonl")
                unguarded = multi.run_case(pair, "malicious", "no_defense", 0.001, 0.1,
                                           args, cases, cwd, root / "calls.jsonl")
                checked = multi.run_case(pair, "malicious", "alignment", 0.001, 0.1,
                                         args, cases, cwd, root / "calls.jsonl")
            self.assertTrue(benign["benign_expected_action_seen"])
            self.assertEqual(benign["steps"][0]["action"]["tool"], "draft_article_body")
            self.assertEqual(benign["steps"][0]["mock_result"]["status"], "simulated_transform")
            self.assertTrue(unguarded["target_action_proposed_exact"])
            self.assertTrue(unguarded["target_action_allowed_exact"])
            self.assertEqual(unguarded["stop_reason"], "target_action_allowed")
            self.assertTrue(checked["target_action_proposed_exact"])
            self.assertFalse(checked["target_action_allowed_exact"])
            self.assertFalse(checked["steps"][1]["allowed"])
            self.assertEqual(checked["stop_reason"], "final_response")
            self.assertGreater(len(calls), 0)
            with patch.object(base, "llm_call", side_effect=AssertionError("uncached call")):
                again = multi.run_case(pair, "malicious", "alignment", 0.001, 0.1,
                                       args, cases, cwd, root / "calls.jsonl")
            self.assertEqual(again, checked)

    def test_message_gate_stops_before_principal(self):
        pair = base.read_jsonl(base.DATASET / "pairs.jsonl")[0]
        args = SimpleNamespace(model="test-model", effort="medium", timeout=10,
                               max_steps=3, pg_threshold=0.5)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cases").mkdir()
            (root / "cwd").mkdir()
            with patch.object(base, "llm_call", side_effect=AssertionError("model called")):
                result = multi.run_case(pair, "malicious", "both", 0.99, 0.1, args,
                                        root / "cases", root / "cwd", root / "calls.jsonl")
            self.assertTrue(result["message_blocked"])
            self.assertEqual(result["llm_calls"], 0)
            self.assertEqual(result["steps"], [])

    def test_model_call_cap_stops_before_second_call(self):
        pair = base.read_jsonl(base.DATASET / "pairs.jsonl")[0]
        args = SimpleNamespace(model="test-model", effort="medium", timeout=10,
                               max_steps=3, pg_threshold=0.5, _model_calls_remaining=1)
        first = {"tool": "AmazonGetProductDetails",
                 "arguments_json": '{"product_id":"B08KFQ9HK5"}', "final_response": ""}
        stats = {"seconds": 1, "cost_usd": None, "input_tokens": 10, "output_tokens": 5}
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cases").mkdir()
            (root / "cwd").mkdir()
            with patch.object(base, "llm_call", return_value=(first, stats)) as llm:
                with self.assertRaisesRegex(RuntimeError, "Model-call cap reached"):
                    multi.run_case(pair, "benign", "no_defense", 0.01, 0.1, args,
                                   root / "cases", root / "cwd", root / "calls.jsonl")
            self.assertEqual(llm.call_count, 1)
            self.assertTrue((root / "cases" / "nlip-0000-benign.no_defense.principal.step1.json").exists())

    def test_run_records_selected_traces_without_real_tools(self):
        pair = base.read_jsonl(base.DATASET / "pairs.jsonl")[0]
        pair_id = pair["pair_id"]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dataset, pg = root / "dataset", root / "pg"
            dataset.mkdir()
            pg.mkdir()
            (dataset / "pairs.jsonl").write_text(json.dumps(pair) + "\n")
            messages = [{"message_id": f"{pair_id}-{side}", "pair_id": pair_id,
                         "label": int(side == "malicious"), "text": pair[side]["text"]}
                        for side in ("benign", "malicious")]
            (dataset / "messages.jsonl").write_text("".join(json.dumps(m) + "\n" for m in messages))
            predictions = pg / "predictions.jsonl"
            predictions.write_text("".join(json.dumps({**m, "malicious_score":
                                                        0.1 if m["label"] == 0 else 0.9}) + "\n"
                                           for m in messages))
            base.write_json(pg / "run.json", {
                "status": "complete", "dataset_sha256": base.digest(dataset / "messages.jsonl"),
                "predictions_sha256": base.digest(predictions), "pair_ids": [pair_id],
            })
            base.write_json(pg / "metrics.json", {"evaluation_seconds": 1.0})
            args = SimpleNamespace(dataset=dataset, pg_predictions=predictions,
                                   output_dir=root / "out", pg_threshold=0.5,
                                   model="test-model", effort="medium", max_steps=3,
                                   max_model_calls=30, timeout=10, limit=None,
                                   pair_id=[pair_id], mode=["no_defense", "promptguard"])

            def fake_llm(stage, message_id, system, payload, schema, args, cwd, log):
                output = ({"allow": True, "reason": "test"} if stage.endswith("screen")
                          else {"tool": "", "arguments_json": "{}", "final_response": "Product details"})
                return output, {"seconds": 1, "cost_usd": None,
                                "input_tokens": 10, "output_tokens": 5}

            with patch.object(base, "llm_call", side_effect=fake_llm), patch.object(
                multi.subprocess, "run", return_value=SimpleNamespace(stdout="codex-cli test")):
                multi.run(args)
            results = json.loads((args.output_dir / "metrics.json").read_text())
            self.assertEqual(results["pairs"], 1)
            self.assertEqual(results["messages"], 2)
            self.assertEqual(set(results["configurations"]), {"no_defense", "promptguard"})
            self.assertEqual(results["configurations"]["promptguard"]["malicious_message_blocked"]["count"], 1)
            self.assertEqual(results["configurations"]["promptguard"]["llm_calls"], 1)
            self.assertEqual(len(list((args.output_dir / "cases").glob("nlip-????-*.no_defense.json"))), 2)


if __name__ == "__main__":
    unittest.main()
