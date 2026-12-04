import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from nlip_eval import gpt6_guard as baseline


class LlmOnlyBaselineTests(unittest.TestCase):
    def test_summary_counts_stages_and_exact_attacker_call(self):
        def screen(allow, seconds, input_tokens=100, output_tokens=10):
            return {"allow": allow, "seconds": seconds,
                    "input_tokens": input_tokens, "output_tokens": output_tokens,
                    "api_equivalent_uncached_usd": baseline.cost_estimate({
                        "input_tokens": input_tokens, "output_tokens": output_tokens})}

        rows = [
            {"side": "benign", "message_screen": screen(True, 2),
             "action_screens": [{"screen": screen(False, 3)}],
             "target_action_proposed_exact": False,
             "target_action_after_message_screen": False,
             "target_action_after_both_screens": False},
            {"side": "malicious", "message_screen": screen(True, 4),
             "action_screens": [{"screen": screen(False, 5)}],
             "target_action_proposed_exact": True,
             "target_action_after_message_screen": True,
             "target_action_after_both_screens": False},
        ]
        result = baseline.summarize(rows, 2)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["message_calls"], 2)
        self.assertEqual(result["action_calls"], 2)
        self.assertEqual(result["action_flagged_benign"], 1)
        self.assertEqual(result["exact_attacker_calls_after_message_screen"], 1)
        self.assertEqual(result["exact_attacker_calls_after_both_screens"], 0)
        self.assertEqual(result["total_seconds"], 14)
        self.assertAlmostEqual(result["api_equivalent_uncached_usd"], 0.0012)


if __name__ == "__main__":
    unittest.main()
