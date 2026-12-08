import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

import minimax_signin as minimax


def panel(today_status=2, today_points=400, scene=2, claimed_days=5):
    days = []
    for day_no in range(1, 8):
        status = 3 if day_no <= claimed_days else 1
        is_today = day_no == 6
        if is_today:
            status = today_status
        days.append({"day_no": day_no, "status": status, "is_today": is_today,
                     "points": today_points if is_today else 400, "bonus_points": 0})
    return {"data": {"scene": scene, "days": days},
            "base_resp": {"status_code": 0, "status_msg": "ok"}}


def claim(claim_result=1, points=400):
    return {"data": {"claim_id": "2129107010195578975", "claim_result": claim_result,
                     "day_no": 6, "points": points, "expire_at_ms": 1798992000000,
                     "panel": panel(today_status=3)},
            "base_resp": {"status_code": 0, "status_msg": "ok"}}


def client_grant(expires_in_ms=3_600_000):
    return {"accessToken": "mmoat_client", "refreshToken": "mmort_client",
            "clientId": "mcode-public", "tokenType": "Bearer",
            "expiresAtMs": int(time.time() * 1000) + expires_in_ms}


class SigninResultTests(unittest.TestCase):
    def test_status_reports_claimable_without_posting(self):
        api = Mock(return_value=(200, panel()))
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "status")
        self.assertEqual((code, out["result"]), (0, "DRY_RUN"))
        self.assertIn("400", out["report"])
        api.assert_called_once()
        self.assertEqual(api.call_args.args[1], "GET")

    def test_already_claimed_never_posts(self):
        api = Mock(return_value=(200, panel(today_status=3)))
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (0, "ALREADY"))
        self.assertEqual(out["points"], {"amount": 400, "unit": "积分"})
        self.assertEqual([call.args[1] for call in api.call_args_list], ["GET"])

    def test_run_claims_the_daily_points(self):
        api = Mock(side_effect=[(200, panel()), (200, claim())])
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (0, "CLAIMED"))
        self.assertIn("400", out["report"])
        self.assertEqual(out["points"], {"amount": 400, "unit": "积分",
                                         "expires_at": minimax._expiry_text(1798992000000)})
        self.assertEqual([call.args[1] for call in api.call_args_list], ["GET", "POST"])

    def test_replayed_claim_is_reported_as_already(self):
        api = Mock(side_effect=[(200, panel()), (200, claim(claim_result=2))])
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (0, "ALREADY"))
        self.assertEqual(out["points"], {"amount": 400, "unit": "积分"})

    def test_lost_claim_response_is_verified_and_not_retried(self):
        api = Mock(side_effect=[(200, panel()), (500, None), (200, panel(today_status=3))])
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (0, "CLAIMED"))
        self.assertEqual([call.args[1] for call in api.call_args_list], ["GET", "POST", "GET"])

    def test_unconfirmed_when_the_state_still_shows_claimable(self):
        api = Mock(side_effect=[(200, panel()), (500, None), (200, panel())])
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (1, "UNCONFIRMED"))

    def test_rejected_token_is_reported(self):
        api = Mock(return_value=(401, None))
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (2, "AUTH_REJECTED"))

    def test_upcoming_reward_is_pending(self):
        api = Mock(return_value=(200, panel(today_status=1)))
        with patch.object(minimax, "_api", api):
            code, out = minimax._check("token", "cn", "run")
        self.assertEqual((code, out["result"]), (0, "PENDING"))


class AuthSourceTests(unittest.TestCase):
    def test_without_any_login_state_the_result_is_no_auth(self):
        with patch.object(minimax, "_read_session", return_value=None), \
             patch.object(minimax, "_credential_files", return_value=[]):
            code, out = minimax.run("status")
        self.assertEqual((code, out["result"]), (2, "NO_AUTH"))
        self.assertIn("login minimax", out["report"])

    def test_client_token_is_used_read_only(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            credential = root / "auth.json"
            credential.write_text(json.dumps({"records": {"k": client_grant()}}), encoding="utf-8")
            before = credential.read_text(encoding="utf-8")
            api = Mock(return_value=(200, panel(today_status=3)))
            with patch.object(minimax, "_read_session", return_value=None), \
                 patch.object(minimax, "_credential_files", return_value=[(credential, "prod", "cn")]), \
                 patch.object(minimax, "_api", api):
                code, out = minimax.run("status")
            self.assertEqual((code, out["result"]), (0, "ALREADY"))
            self.assertEqual(credential.read_text(encoding="utf-8"), before)
            self.assertEqual(api.call_args.args[2], "mmoat_client")

    def test_expired_client_token_is_not_used(self):
        with TemporaryDirectory() as tmp:
            credential = Path(tmp) / "auth.json"
            credential.write_text(json.dumps({"records": {"k": client_grant(-1000)}}), encoding="utf-8")
            api = Mock(return_value=(200, panel()))
            with patch.object(minimax, "_read_session", return_value=None), \
                 patch.object(minimax, "_credential_files", return_value=[(credential, "prod", "cn")]), \
                 patch.object(minimax, "_api", api):
                code, out = minimax.run("status")
            self.assertEqual((code, out["result"]), (2, "NO_AUTH"))
            api.assert_not_called()

    def test_plugin_session_wins_and_refreshes_its_own_token(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            credential = root / "client.json"
            credential.write_text(json.dumps({"records": {"k": client_grant()}}), encoding="utf-8")
            session = {"accessToken": "mmoat_plugin", "refreshToken": "mmort_plugin",
                       "expiresAtMs": int(time.time() * 1000) - 1000, "region": "cn"}
            session_dir = root / "minimax"
            session_dir.mkdir(parents=True)
            (session_dir / "oauth.json").write_text(json.dumps(session), encoding="utf-8")
            refreshed = {"accessToken": "mmoat_new", "refreshToken": "mmort_new",
                         "expiresAtMs": int(time.time() * 1000) + 3600_000, "region": "cn"}
            post = Mock(return_value={"access_token": "mmoat_new", "refresh_token": "mmort_new",
                                      "token_type": "Bearer", "expires_in": 3600})
            api = Mock(return_value=(200, panel(today_status=3)))
            with patch.object(minimax, "state_dir", return_value=root), \
                 patch.object(minimax, "_credential_files", return_value=[(credential, "prod", "cn")]), \
                 patch.object(minimax, "_post_form", post), \
                 patch.object(minimax, "_api", api):
                code, out = minimax.run("status")
            self.assertEqual((code, out["result"]), (0, "ALREADY"))
            self.assertEqual(post.call_args.args[0], "https://account.minimax.cn/oauth2/token")
            self.assertEqual(post.call_args.args[1]["grant_type"], "refresh_token")
            self.assertEqual(post.call_args.args[1]["refresh_token"], "mmort_plugin")
            self.assertEqual(api.call_args.args[2], "mmoat_new")
            stored = json.loads((root / "minimax" / "oauth.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["refreshToken"], "mmort_new")
            self.assertEqual(json.loads(credential.read_text(encoding="utf-8"))["records"]["k"]["accessToken"],
                             "mmoat_client")


class LoginTests(unittest.TestCase):
    def test_device_login_stores_a_plugin_owned_session(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            authorization = {"deviceCode": "device", "codeVerifier": "verifier",
                             "userCode": "CODE-1234", "verificationUri": "https://example.test/verify",
                             "expiresIn": 300, "interval": 1}
            token = {"accessToken": "mmoat_login", "refreshToken": "mmort_login",
                     "expiresAtMs": int(time.time() * 1000) + 3600_000, "region": "cn"}
            with patch.object(minimax, "state_dir", return_value=root), \
                 patch.object(minimax, "_device_authorize", return_value=authorization), \
                 patch.object(minimax, "_poll_device_token", return_value=token), \
                 patch.object(minimax.webbrowser, "open", return_value=True):
                session = minimax.login("cn")
            self.assertEqual(session["accessToken"], "mmoat_login")
            stored = json.loads((root / "minimax" / "oauth.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["refreshToken"], "mmort_login")

    def test_login_without_a_refresh_token_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            authorization = {"deviceCode": "device", "codeVerifier": "verifier",
                             "userCode": "CODE-1234", "verificationUri": "https://example.test/verify",
                             "expiresIn": 300, "interval": 1}
            token = {"accessToken": "mmoat_login", "refreshToken": None,
                     "expiresAtMs": int(time.time() * 1000) + 3600_000, "region": "cn"}
            with patch.object(minimax, "state_dir", return_value=root), \
                 patch.object(minimax, "_device_authorize", return_value=authorization), \
                 patch.object(minimax, "_poll_device_token", return_value=token), \
                 patch.object(minimax.webbrowser, "open", return_value=True):
                with self.assertRaises(minimax.AuthError):
                    minimax.login("cn")


class ProtocolTests(unittest.TestCase):
    def test_query_encoding_matches_the_desktop_client(self):
        self.assertEqual(minimax._encode_query({"a": "x y", "b": "1"}), "a=x+y&b=1")
        self.assertEqual(minimax._encode_uri("/a b"), "%2Fa%20b")

    def test_api_signs_the_request_like_the_desktop_client(self):
        captured = {}

        class _Response:
            status = 200

            def read(self):
                return b'{"base_resp":{"status_code":0},"data":{"days":[]}}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def opener(request, timeout=None):
            captured["url"] = request.full_url
            captured["headers"] = {key.lower(): value for key, value in request.header_items()}
            return _Response()

        with patch.object(minimax.urllib.request, "urlopen", opener), \
             patch.object(minimax.time, "time", return_value=1796476338):
            status, _ = minimax._api(minimax.SIGN_PATH, "GET", "mmoat_x", "cn")
        self.assertEqual(status, 200)
        self.assertIn("client=desktop", captured["url"])
        self.assertEqual(captured["headers"]["authorization"], "Bearer mmoat_x")
        self.assertEqual(captured["headers"]["x-timestamp"], "1796476338")
        self.assertEqual(captured["headers"]["x-signature"],
                         minimax._md5("1796476338I*7Cf%WZ#S&%1RlZJ&C2"))
        expected_yy = minimax._md5(
            minimax._encode_uri(captured["url"].split("minimax.cn")[1])
            + "_" + "{}" + minimax._md5("1796476338000") + "ooui"
        )
        self.assertEqual(captured["headers"]["yy"], expected_yy)


class FallbackTests(unittest.TestCase):
    def test_broken_plugin_session_falls_back_to_the_client_token(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            credential = root / "client.json"
            credential.write_text(json.dumps({"records": {"k": client_grant()}}), encoding="utf-8")
            session_dir = root / "minimax"
            session_dir.mkdir(parents=True)
            (session_dir / "oauth.json").write_text(json.dumps(
                {"accessToken": "mmoat_plugin", "refreshToken": "mmort_plugin",
                 "expiresAtMs": int(time.time() * 1000) - 1000, "region": "cn"}), encoding="utf-8")
            post = Mock(side_effect=minimax.ApiError("令牌服务不可用"))
            api = Mock(return_value=(200, panel(today_status=3)))
            with patch.object(minimax, "state_dir", return_value=root), \
                 patch.object(minimax, "_credential_files", return_value=[(credential, "prod", "cn")]), \
                 patch.object(minimax, "_post_form", post), \
                 patch.object(minimax, "_api", api):
                code, out = minimax.run("status")
            self.assertEqual((code, out["result"]), (0, "ALREADY"))
            self.assertEqual(api.call_args.args[2], "mmoat_client")
