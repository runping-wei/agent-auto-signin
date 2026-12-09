import json
from pathlib import Path
import os
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import raccoon_signin as raccoon


def setting(status="claimable", points=300, enabled=True, stamp=1796745600000):
    return {"daily_point_claim": {"enabled": enabled, "status": status,
                                  "points": points, "business_date_timestamp": stamp}}


def balance(available=15993):
    return {"available_points": available, "daily_points": 1973}


def prepared(points=300, token="t" * 64):
    return {"claim_token": token, "business_date": "2026-12-09",
            "points": points, "registered_at": "2026-12-09T17:32:33+08:00"}


class CheckTests(unittest.TestCase):
    def test_status_reports_claimable_without_posting(self):
        api = Mock(side_effect=[setting()])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("status")
        self.assertEqual((code, out["result"]), (0, "DRY_RUN"))
        self.assertIn("300", out["report"])
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET"])

    def test_already_claimed_never_posts(self):
        api = Mock(side_effect=[setting(status="claimed"), balance()])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="c" * 10)
        self.assertEqual((code, out["result"]), (0, "ALREADY"))
        self.assertEqual(out["points"], {"amount": 300, "unit": "积分", "balance": 15993})
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET", "GET"])
        self.assertEqual(api.call_args_list[0].args[1], raccoon.SETTING_PATH)

    def test_disabled_claim_is_inactive(self):
        api = Mock(side_effect=[setting(enabled=False)])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run")
        self.assertEqual((code, out["result"]), (0, "INACTIVE"))
        self.assertEqual(len(api.call_args_list), 1)

    def test_missing_card_is_inactive(self):
        api = Mock(side_effect=[{}])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("status")
        self.assertEqual((code, out["result"]), (0, "INACTIVE"))

    def test_claimable_without_captcha_asks_for_manual_verification(self):
        api = Mock(side_effect=[setting()])
        with patch.dict(os.environ, {"RACCOON_CAPTCHA_PARAM": ""}):
            with patch.object(raccoon, "_request", api):
                code, out = raccoon._check("run")
        self.assertEqual((code, out["result"]), (1, "CAPTCHA_REQUIRED"))
        self.assertIn("领取积分", out["report"])
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET"])

    def test_claim_with_captcha_uses_prepare_then_claim(self):
        api = Mock(side_effect=[setting(), prepared(),
                                {"status": "claimed", "granted_points": 300, "available_points": 16293}])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="captcha-blob")
        self.assertEqual((code, out["result"]), (0, "CLAIMED"))
        self.assertIn("300", out["report"])
        self.assertEqual(out["points"], {"amount": 300, "unit": "积分", "balance": 16293})
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET", "POST", "POST"])
        self.assertEqual(api.call_args_list[1].args[1], raccoon.PREPARE_PATH)
        self.assertEqual(api.call_args_list[2].args[1], raccoon.CLAIM_PATH)
        self.assertEqual(api.call_args_list[2].args[2],
                         {"claim_token": "t" * 64, "captcha_param": "captcha-blob"})

    def test_invalid_captcha_is_reported_as_verification_required(self):
        api = Mock(side_effect=[setting(), prepared(),
                                raccoon.ApiError("验证码校验失败", raccoon.CODE_CAPTCHA_INVALID)])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="bad")
        self.assertEqual((code, out["result"]), (1, "VERIFICATION_REQUIRED"))
        self.assertEqual(len(api.call_args_list), 3)

    def test_busy_claim_is_reported_without_replay(self):
        api = Mock(side_effect=[setting(), prepared(),
                                raccoon.ApiError("busy", raccoon.CODE_BUSY)])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="c" * 10)
        self.assertEqual((code, out["result"]), (1, "BUSY"))
        self.assertEqual(len(api.call_args_list), 3)

    def test_lost_claim_response_is_confirmed_without_replay(self):
        api = Mock(side_effect=[setting(), prepared(),
                                raccoon.ApiError("连接中断"),
                                setting(status="claimed"), balance()])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="c" * 10)
        self.assertEqual((code, out["result"]), (0, "CLAIMED"))
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET", "POST", "POST", "GET", "GET"])

    def test_unconfirmed_claim_is_not_replayed(self):
        api = Mock(side_effect=[setting(), prepared(),
                                {"status": "processing"}, setting(), balance()])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="c" * 10)
        self.assertEqual((code, out["result"]), (1, "UNCONFIRMED"))
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET", "POST", "POST", "GET"])

    def test_already_claimed_during_prepare_is_not_an_error(self):
        api = Mock(side_effect=[setting(), raccoon.ApiError("已领取", raccoon.CODE_ALREADY_CLAIMED),
                                balance()])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param="c" * 10)
        self.assertEqual((code, out["result"]), (0, "ALREADY"))

    def test_expired_session_reports_no_auth(self):
        with patch.object(raccoon, "_request", side_effect=raccoon.AuthError("小浣熊登录态已失效")):
            code, out = raccoon.run("status")
        self.assertEqual((code, out["result"]), (2, "NO_AUTH"))

    def test_doctor_reports_status_without_claiming(self):
        api = Mock(side_effect=[setting(status="claimed")])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon.run("doctor")
        self.assertEqual((code, out["result"]), (0, "OK"))
        self.assertIn("已领取", out["report"])
        self.assertEqual(len(api.call_args_list), 1)


class CredentialTests(unittest.TestCase):
    def test_reads_access_token_from_auth_json(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "auth.json"
            path.write_text(json.dumps({"access_token": "tok", "office_identity": "personal"}), "utf-8")
            with patch.dict(os.environ, {"RACCOON_AUTH_FILE": str(path)}):
                self.assertEqual(raccoon._token(), "tok")

    def test_missing_file_raises_auth_error(self):
        with TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"RACCOON_AUTH_FILE": str(Path(directory) / "auth.json")}):
                with self.assertRaises(raccoon.AuthError):
                    raccoon._token()

    def test_file_without_token_raises_auth_error(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "auth.json"
            path.write_text(json.dumps({"office_identity": "personal"}), "utf-8")
            with patch.dict(os.environ, {"RACCOON_AUTH_FILE": str(path)}):
                with self.assertRaises(raccoon.AuthError):
                    raccoon._token()

    def test_token_with_whitespace_is_rejected(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "auth.json"
            path.write_text(json.dumps({"access_token": "a\nb"}), "utf-8")
            with patch.dict(os.environ, {"RACCOON_AUTH_FILE": str(path)}):
                with self.assertRaises(raccoon.AuthError):
                    raccoon._token()


class BoundaryTests(unittest.TestCase):
    """验证码串是一次一签的：换凭证复用会被服务端判 captcha_invalid。"""

    def test_reused_captcha_is_reported_without_second_attempt(self):
        api = Mock(side_effect=[setting(), prepared(),
                                raccoon.ApiError("captcha_invalid", raccoon.CODE_CAPTCHA_INVALID)])
        with patch.object(raccoon, "_request", api):
            code, out = raccoon._check("run", captcha_param=json.dumps(
                {"sceneId": raccoon.CAPTCHA_SCENE_ID, "certifyId": "x", "deviceToken": "y", "data": "z"}))
        self.assertEqual((code, out["result"]), (1, "VERIFICATION_REQUIRED"))
        # 一次 prepare + 一次 claim，随后不再重试
        self.assertEqual([c.args[0] for c in api.call_args_list], ["GET", "POST", "POST"])

    def test_doctor_never_posts(self):
        api = Mock(side_effect=[setting()])
        with patch.object(raccoon, "_request", api):
            raccoon.run("doctor")
        self.assertTrue(all(c.args[0] == "GET" for c in api.call_args_list))


class ParsingTests(unittest.TestCase):
    def test_business_date_uses_utc8(self):
        state = raccoon._qualification(setting(stamp=1796745600000))
        self.assertEqual(state["business_date"], "2026-12-09")

    def test_non_dict_claim_is_rejected(self):
        with self.assertRaises(raccoon.ApiError):
            raccoon._qualification({"daily_point_claim": "claimed"})

    def test_claim_error_maps_to_api_error_with_code(self):
        payload = json.dumps({"code": raccoon.CODE_CAPTCHA_INVALID, "message": "bad"}).encode()
        with patch.object(raccoon, "_token", return_value="t"), \
             patch.object(raccoon.urllib.request, "urlopen",
                          side_effect=raccoon.urllib.error.HTTPError(
                              "u", 400, "bad", {}, __import__("io").BytesIO(payload))):
            with self.assertRaises(raccoon.ApiError) as ctx:
                raccoon._request("POST", raccoon.CLAIM_PATH, {})
        self.assertEqual(ctx.exception.code, raccoon.CODE_CAPTCHA_INVALID)

    def test_http_401_is_auth_error(self):
        payload = b'{"message":"unauthorized"}'
        with patch.object(raccoon, "_token", return_value="t"), \
             patch.object(raccoon.urllib.request, "urlopen",
                          side_effect=raccoon.urllib.error.HTTPError(
                              "u", 401, "unauthorized", {}, __import__("io").BytesIO(payload))):
            with self.assertRaises(raccoon.AuthError):
                raccoon._request("GET", raccoon.SETTING_PATH)
