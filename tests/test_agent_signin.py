import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import agent_signin
import signin


class UnifiedCommandTests(unittest.TestCase):
    def test_all_continues_after_one_adapter_fails(self):
        def invoke(platform, action):
            self.assertEqual(action, "status")
            if platform == "doubao":
                raise RuntimeError("private context")
            print(json.dumps({"result": "ALREADY", "report": "already claimed"}))
            return 0

        stdout = io.StringIO()
        with patch.object(agent_signin.sys, "platform", "darwin"), \
             patch.object(agent_signin, "_invoke", side_effect=invoke), redirect_stdout(stdout):
            self.assertNotEqual(agent_signin.main(["status", "all"]), 0)

        results = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([row["platform"] for row in results], list(agent_signin.PLATFORMS))
        self.assertEqual([row["result"] for row in results], ["ERROR" if platform == "doubao" else "ALREADY" for platform in agent_signin.PLATFORMS])
        self.assertNotIn("private context", stdout.getvalue())

    def test_workbuddy_status_never_calls_claim(self):
        with patch.object(signin, "post", return_value=(200, {"today_checked_in": False})) as post:
            code, result = signin.run_auto({}, "https://example.test", dry_run=True)

        self.assertEqual((code, result["result"]), (0, "DRY_RUN"))
        post.assert_called_once_with(
            "https://example.test/v2/billing/meter/checkin-activity-status", {}, retry=True,
        )

    def test_run_one_passes_through_structured_points(self):
        def invoke(platform, action):
            print(json.dumps({"result": "CLAIMED", "report": "ok",
                              "points": {"amount": 400, "unit": "积分", "expires_at": "2027-01-06"}}))
            return 0

        with patch.object(agent_signin, "_invoke", side_effect=invoke):
            code, row = agent_signin._run_one("minimax", "run")

        self.assertEqual(code, 0)
        self.assertEqual(row["points"], {"amount": 400, "unit": "积分", "expires_at": "2027-01-06"})

    def test_run_one_omits_points_when_adapter_has_none(self):
        def invoke(platform, action):
            print(json.dumps({"result": "ALREADY", "report": "ok"}))
            return 0

        with patch.object(agent_signin, "_invoke", side_effect=invoke):
            code, row = agent_signin._run_one("doubao", "run")

        self.assertEqual(code, 0)
        self.assertNotIn("points", row)

    def test_workbuddy_already_report_carries_structured_points(self):
        out = signin._already_report({"today_credit": 100, "streak_days": 66, "total_credits": 6600})

        self.assertEqual(out["result"], "ALREADY")
        self.assertEqual(out["points"], {"unit": "积分", "amount": 100, "balance": 6600})

    def test_workbuddy_already_report_without_credit_data_omits_point_fields(self):
        out = signin._already_report({})

        self.assertEqual(out["result"], "ALREADY")
        self.assertEqual(out["points"], {"unit": "积分"})
