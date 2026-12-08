import json
from pathlib import Path
import os
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import loomy_signin as loomy


def summary(status="available", amount=5000, date="2026-12-07"):
    return {"permanent": 6500, "daily": 4000,
            "dailyCheckIn": {"status": status, "amount": amount,
                             "businessDate": date, "resetsAt": "2026-12-07T16:00:00.000Z"}}


def claim(status="claimed", amount=5000, date="2026-12-07"):
    return {"dailyCheckIn": {"status": status, "amount": amount,
                             "businessDate": date, "resetsAt": "2026-12-07T16:00:00.000Z"}}


class SigninResultTests(unittest.TestCase):
    def test_status_reports_claimable_without_posting(self):
        api = Mock(return_value=summary())
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("status")
        self.assertEqual((code, out["result"]), (0, "DRY_RUN"))
        self.assertIn("5000", out["report"])
        api.assert_called_once()
        self.assertEqual(api.call_args.args[0], "GET")

    def test_run_claims_the_daily_points(self):
        api = Mock(side_effect=[summary(), claim()])
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("run")
        self.assertEqual((code, out["result"]), (0, "CLAIMED"))
        self.assertIn("5000", out["report"])
        self.assertEqual(out["points"], {"amount": 5000, "unit": "积分"})
        self.assertEqual([call.args[0] for call in api.call_args_list], ["GET", "POST"])
        self.assertEqual(api.call_args.args[2], {"businessDate": "2026-12-07"})

    def test_already_claimed_never_posts(self):
        api = Mock(return_value=summary(status="claimed"))
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("run")
        self.assertEqual((code, out["result"]), (0, "ALREADY"))
        self.assertEqual(out["points"], {"amount": 5000, "unit": "积分"})
        self.assertEqual([call.args[0] for call in api.call_args_list], ["GET"])

    def test_inactive_checkin_is_reported_without_posting(self):
        api = Mock(return_value=summary(status="inactive"))
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("run")
        self.assertEqual((code, out["result"]), (0, "INACTIVE"))
        self.assertEqual([call.args[0] for call in api.call_args_list], ["GET"])

    def test_missing_checkin_card_is_reported(self):
        api = Mock(return_value={"permanent": 100, "daily": 0})
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("status")
        self.assertEqual((code, out["result"]), (0, "INACTIVE"))

    def test_verification_required_asks_for_manual_claim(self):
        api = Mock(side_effect=[
            summary(),
            loomy.ApiError("Loomy 签到需要安全验证", loomy.VERIFICATION_REQUIRED),
        ])
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("run")
        self.assertEqual((code, out["result"]), (1, "VERIFICATION_REQUIRED"))
        self.assertIn("主窗口", out["report"])

    def test_lost_claim_response_is_confirmed_without_replay(self):
        api = Mock(side_effect=[
            summary(),
            loomy.ApiError("无法连接 Loomy 积分接口（URLError）"),
            summary(status="claimed"),
        ])
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("run")
        self.assertEqual((code, out["result"]), (0, "CLAIMED"))
        self.assertEqual([call.args[0] for call in api.call_args_list], ["GET", "POST", "GET"])

    def test_unconfirmed_claim_is_not_replayed(self):
        api = Mock(side_effect=[summary(), claim(status="available"), summary()])
        with patch.object(loomy, "_request", api):
            code, out = loomy._check("run")
        self.assertEqual((code, out["result"]), (1, "UNCONFIRMED"))
        self.assertEqual([call.args[0] for call in api.call_args_list], ["GET", "POST", "GET"])

    def test_expired_session_reports_no_auth(self):
        with patch.object(loomy, "_request", side_effect=loomy.AuthError("Loomy 登录态已失效")):
            code, out = loomy.run("status")
        self.assertEqual((code, out["result"]), (2, "NO_AUTH"))


class SessionFileTests(unittest.TestCase):
    def test_reads_session_from_app_data(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "auth-session.json"
            path.write_text(json.dumps({"session": "s" * 32, "userid": "1"}), "utf-8")
            with patch.dict(os.environ, {"LOOMY_DATA_DIR": directory}):
                self.assertEqual(loomy._session(), "s" * 32)

    def test_missing_session_file_raises_auth_error(self):
        with TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"LOOMY_DATA_DIR": directory}):
                with self.assertRaises(loomy.AuthError):
                    loomy._session()

    def test_empty_session_raises_auth_error(self):
        with TemporaryDirectory() as directory:
            (Path(directory) / "auth-session.json").write_text("{}")
            with patch.dict(os.environ, {"LOOMY_DATA_DIR": directory}):
                with self.assertRaises(loomy.AuthError):
                    loomy._session()


if __name__ == "__main__":
    unittest.main()