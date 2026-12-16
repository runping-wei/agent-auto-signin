import base64
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import agent_signin
import autoclaw_signin


def _make_token(exp, typ="autoclawaccess_token"):
    pad = lambda part: part + "=" * (-len(part) % 4)  # noqa: E731
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = json.dumps({"user_id": 1, "typ": typ, "exp": exp}).encode()
    body = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    return f"{header}.{body}.sig"


def _v10_blob(password, plaintext):
    key = autoclaw_signin._derive_key(password)
    import hashlib as _hashlib

    iv = b" " * 16
    return b"v10" + autoclaw_signin.aes_cbc_encrypt(key, iv, plaintext)


@unittest.skipUnless(sys.platform == "darwin", "CommonCrypto 只在 macOS 上可用")
class VaultDecryptTests(unittest.TestCase):
    def test_roundtrip_recovers_nested_token(self):
        token = _make_token(exp=9_999_999_999)
        vault = {"schemaVersion": 1, "credentials": {"accessToken": token}}
        blob = _v10_blob("pw123", json.dumps(vault).encode())
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as handle:
            handle.write(blob)
            path = Path(handle.name)
        try:
            tokens = autoclaw_signin._tokens_from_node(
                autoclaw_signin._decrypt_vault(path, "pw123")
            )
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(tokens, [token])

    def test_wrong_password_raises_auth_error(self):
        blob = _v10_blob("right", json.dumps({"a": 1}).encode())
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as handle:
            handle.write(blob)
            path = Path(handle.name)
        try:
            with self.assertRaises(autoclaw_signin.AuthError):
                autoclaw_signin._decrypt_vault(path, "wrong")
        finally:
            path.unlink(missing_ok=True)

    def test_non_v10_prefix_rejected(self):
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as handle:
            handle.write(b"DPAPIrest")
            path = Path(handle.name)
        try:
            with self.assertRaises(autoclaw_signin.AuthError):
                autoclaw_signin._decrypt_vault(path, "pw")
        finally:
            path.unlink(missing_ok=True)


class TokenTests(unittest.TestCase):
    def test_usable_and_expired_tokens(self):
        self.assertTrue(autoclaw_signin._token_usable(_make_token(exp=9_999_999_999)))
        self.assertFalse(autoclaw_signin._token_usable(_make_token(exp=1_000)))
        self.assertFalse(autoclaw_signin._token_usable("not-a-jwt"))
        self.assertFalse(autoclaw_signin._token_usable(None))

    def test_collect_tokens_from_nested_dict(self):
        fresh = _make_token(exp=9_999_999_999)
        stale = _make_token(exp=1_000)
        node = {"credentials": {"accessToken": fresh, "refreshToken": stale},
                "notes": f"Bearer {stale} expired"}
        self.assertEqual(autoclaw_signin._tokens_from_node(node), [fresh])

    def test_collect_tokens_skips_refresh_token_even_when_unexpired(self):
        """refreshToken 即使本地"未过期"也不能当 accessToken 收录。"""
        fresh = _make_token(exp=9_999_999_999)
        refresh = _make_token(exp=9_999_999_999)
        node = {"accessToken": fresh, "refreshToken": refresh}
        self.assertEqual(autoclaw_signin._tokens_from_node(node), [fresh])

    def test_collect_tokens_strips_bearer_prefix(self):
        """凭据文件里 accessToken 值自带 "Bearer " 前缀，收录时必须剥掉。"""
        bare = _make_token(exp=9_999_999_999)
        node = {"accessToken": "Bearer " + bare}
        self.assertEqual(autoclaw_signin._tokens_from_node(node), [bare])

    def test_collect_tokens_rejects_expired_bearer_prefixed_token(self):
        """带前缀的过期令牌剥掉后仍按 exp 正确淘汰。"""
        stale = _make_token(exp=1_000)
        node = {"accessToken": "Bearer " + stale}
        self.assertEqual(autoclaw_signin._tokens_from_node(node), [])


class ClaimMappingTests(unittest.TestCase):
    def _patch_gateway(self, payload):
        return patch.object(autoclaw_signin, "_gateway", return_value=payload)

    def _run(self, action, payload):
        with patch.object(autoclaw_signin, "best_token",
                          return_value=("header.payload.sig", "测试凭据")), \
             self._patch_gateway(payload):
            return autoclaw_signin.run(action)

    def test_run_claim_success_reports_amount(self):
        code, result = self._run("run", {"code": 0, "data": {
                "outcome": "success", "checkinDate": "2026-12-05",
                "claimedAmount": 50, "items": []}})
        self.assertEqual((code, result["result"]), (0, "CLAIMED"))
        self.assertIn("50", result["report"])

    def test_run_claim_already_is_not_an_error(self):
        code, result = self._run("run", {"code": 650304, "msg": "今日已领取"})
        self.assertEqual((code, result["result"]), (0, "ALREADY"))

    def test_run_claim_idempotent_outcome_is_already(self):
        code, result = self._run("run", {"code": 0, "data": {
                "result": "success", "claim_status": "claimed", "claimed_amount": 600,
                "items": [{"amount": 600, "replayed": True, "title": "每日签到"}]}})
        self.assertEqual((code, result["result"]), (0, "ALREADY"))

    def test_run_claim_success_fresh_items(self):
        code, result = self._run("run", {"code": 0, "data": {
                "result": "success", "claim_status": "unclaimed", "claimed_amount": 600,
                "items": [{"amount": 600, "replayed": False}]}})
        self.assertEqual((code, result["result"]), (0, "CLAIMED"))
        self.assertIn("600", result["report"])

    def test_run_claim_not_eligible(self):
        code, result = self._run("run", {"code": 650301, "msg": "not eligible"})
        self.assertEqual((code, result["result"]), (0, "INACTIVE"))

    def test_unauthenticated_falls_back_to_client(self):
        """旧令牌被服务端作废（410000/401）不再报 NO_AUTH，转客户端兜底。"""
        with patch.object(autoclaw_signin, "best_token",
                          return_value=("header.payload.sig", "测试凭据")), \
             patch.object(autoclaw_signin, "_gateway",
                          side_effect=autoclaw_signin.AuthError("登录态已失效")), \
             patch.object(autoclaw_signin, "_clear_cached_token") as clear, \
             patch.object(autoclaw_signin, "_client_check",
                          return_value=(0, {"result": "CLAIMED", "report": "客户端已领"})) as fb:
            code, result = autoclaw_signin.run("run")
        clear.assert_called_once()
        fb.assert_called_once()
        self.assertEqual((code, result["result"]), (0, "CLAIMED"))

    def test_vault_token_rejected_goes_straight_to_client(self):
        """凭据文件令牌刚被拒就不再重读凭据文件，也不清别人的缓存。"""
        with patch.object(autoclaw_signin, "best_token",
                          return_value=("header.payload.sig",
                                        "客户端凭据（account-credentials.enc，已缓存）")), \
             patch.object(autoclaw_signin, "_gateway",
                          side_effect=autoclaw_signin.AuthError("登录态已失效")), \
             patch.object(autoclaw_signin, "_clear_cached_token") as clear, \
             patch.object(autoclaw_signin, "_client_check",
                          return_value=(1, {"result": "UNCONFIRMED", "report": "x"})) as fb:
            code, result = autoclaw_signin.run("run")
        clear.assert_not_called()
        fb.assert_called_once()
        self.assertEqual((code, result["result"]), (1, "UNCONFIRMED"))

    def test_cached_token_rejected_then_vault_token_recovers(self):
        """缓存令牌 401 → 清缓存重读凭据文件 → 新令牌直签成功，不启动客户端。"""
        fresh = _make_token(exp=9_999_999_999)
        with patch.object(autoclaw_signin, "best_token",
                          side_effect=[("stale", "缓存的登录态（autoclaw-token.json）"),
                                       (fresh, "客户端凭据（account-credentials.enc，已缓存）")]), \
             patch.object(autoclaw_signin, "_gateway",
                          side_effect=[autoclaw_signin.AuthError("登录态已失效"),
                                       {"code": 0, "data": {"claim_status": "claimed"}}]), \
             patch.object(autoclaw_signin, "_clear_cached_token") as clear, \
             patch.object(autoclaw_signin, "_client_check") as fb:
            code, result = autoclaw_signin.run("status")
        clear.assert_called_once()
        fb.assert_not_called()
        self.assertEqual((code, result["result"]), (0, "ALREADY"))

    def test_status_checked_card(self):
        code, result = self._run("status", {"code": 0, "data": {"claim_status": "claimed"}})
        self.assertEqual((code, result["result"]), (0, "ALREADY"))

    def test_status_unclaimed_card_is_dry_run(self):
        code, result = self._run("status", {"code": 0, "data": {"claim_status": "unclaimed"}})
        self.assertEqual((code, result["result"]), (0, "DRY_RUN"))


class ClientFallbackTests(unittest.TestCase):
    def test_running_client_already_claimed(self):
        with patch.object(autoclaw_signin, "app_running", return_value=True), \
             patch.object(autoclaw_signin, "claimed_today", return_value=True):
            code, result = autoclaw_signin._client_check("run", "无凭据")
        self.assertEqual((code, result["result"]), (0, "ALREADY"))

    def test_running_client_never_restarted(self):
        with patch.object(autoclaw_signin, "app_running", return_value=True), \
             patch.object(autoclaw_signin, "claimed_today", return_value=False), \
             patch.object(autoclaw_signin, "_launch") as launch:
            code, result = autoclaw_signin._client_check("run", "无凭据")
        launch.assert_not_called()
        self.assertEqual((code, result["result"]), (1, "UNCONFIRMED"))

    def test_status_never_launches_client(self):
        with patch.object(autoclaw_signin, "app_running", return_value=False), \
             patch.object(autoclaw_signin, "_launch") as launch:
            code, result = autoclaw_signin._client_check("status", "无凭据")
        launch.assert_not_called()
        self.assertEqual((code, result["result"]), (0, "DRY_RUN"))

    def test_run_launches_then_quits(self):
        with patch.object(autoclaw_signin, "app_running", return_value=False), \
             patch.object(autoclaw_signin, "_launch", return_value=True) as launch, \
             patch.object(autoclaw_signin, "_log_snap", return_value={}), \
             patch.object(autoclaw_signin, "_wait_for_settle", return_value=30.0), \
             patch.object(autoclaw_signin, "_quit") as quit_app:
            code, result = autoclaw_signin._client_check("run", "无凭据")
        launch.assert_called_once()
        quit_app.assert_called_once()
        self.assertEqual((code, result["result"]), (0, "CLAIMED"))

    def test_run_without_settle_reports_unconfirmed_and_quits(self):
        with patch.object(autoclaw_signin, "app_running", return_value=False), \
             patch.object(autoclaw_signin, "_launch", return_value=True), \
             patch.object(autoclaw_signin, "_log_snap", return_value={}), \
             patch.object(autoclaw_signin, "_wait_for_settle", return_value=False), \
             patch.object(autoclaw_signin, "_quit") as quit_app, \
             patch.object(autoclaw_signin, "claimed_today", return_value=False):
            code, result = autoclaw_signin._client_check("run", "无凭据")
        quit_app.assert_called_once()
        self.assertEqual((code, result["result"]), (1, "UNCONFIRMED"))

    def test_run_settle_flushed_after_quit_reports_already(self):
        with patch.object(autoclaw_signin, "app_running", return_value=False), \
             patch.object(autoclaw_signin, "_launch", return_value=True), \
             patch.object(autoclaw_signin, "_log_snap", return_value={}), \
             patch.object(autoclaw_signin, "_wait_for_settle", return_value=False), \
             patch.object(autoclaw_signin, "_quit"), \
             patch.object(autoclaw_signin, "claimed_today", return_value=True):
            code, result = autoclaw_signin._client_check("run", "无凭据")
        self.assertEqual((code, result["result"]), (0, "ALREADY"))

    def test_best_token_without_keychain_falls_back_to_client(self):
        with patch.object(autoclaw_signin, "_cached_token", return_value=None), \
             patch.object(autoclaw_signin, "_keychain_password", return_value=None), \
             patch.object(autoclaw_signin, "_tokens_from_localstorage", return_value=[]):
            token, reason = autoclaw_signin.best_token()
        self.assertIsNone(token)
        self.assertIn("钥匙串", reason)

    def test_token_cache_roundtrip_and_expiry(self):
        fresh = _make_token(exp=9_999_999_999)
        stale = _make_token(exp=1_000)
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder) / "autoclaw-token.json"
            with patch.object(autoclaw_signin, "_cache_path", return_value=cache):
                autoclaw_signin._cache_token(fresh)
                self.assertEqual(autoclaw_signin._cached_token(), fresh)
                autoclaw_signin._cache_token(stale)
                self.assertIsNone(autoclaw_signin._cached_token())
                self.assertFalse(cache.exists())

    def test_background_runs_never_prompt_keychain(self):
        token = _make_token(exp=9_999_999_999)
        # 后台（非终端）默认不读钥匙串，即使被调用也返回缓存令牌
        with patch.object(autoclaw_signin, "_cached_token", return_value=token), \
             patch.object(autoclaw_signin, "_keychain_password") as keychain, \
             patch.object(autoclaw_signin, "_is_interactive", return_value=False):
            got, source = autoclaw_signin.best_token()
        keychain.assert_not_called()
        self.assertEqual(got, token)
        self.assertIn("缓存", source)

    def test_piped_stdout_still_counts_as_interactive(self):
        """_run_one 会把 stdout 重定向进管道；终端判定不能被它欺骗。"""
        import io
        from contextlib import redirect_stdout

        captured = io.StringIO()
        with redirect_stdout(captured):
            self.assertTrue(autoclaw_signin._is_interactive() in (True, False))
        # 真实终端：stdin/stderr 是 TTY；管道环境：不是。这里只验证读取原始流而非被重定向的 stdout
        expected = sys.__stderr__.isatty() or sys.__stdin__.isatty()
        with redirect_stdout(captured):
            self.assertEqual(autoclaw_signin._is_interactive(), expected)

    def test_forced_env_allows_keychain_read(self):
        token = _make_token(exp=9_999_999_999)
        with patch.object(autoclaw_signin, "_cached_token", return_value=None), \
             patch.dict(os.environ, {"AUTOCLAW_KEYCHAIN_READ": "1"}), \
             patch.object(autoclaw_signin, "_keychain_password", return_value="pw"), \
             patch.object(autoclaw_signin, "_vault_files", return_value=["fake.enc"]), \
             patch.object(autoclaw_signin, "_decrypt_vault", return_value={"k": "v"}), \
             patch.object(autoclaw_signin, "_tokens_from_node", return_value=[token]) as node, \
             patch.object(autoclaw_signin, "_cache_token") as cache:
            got, source = autoclaw_signin.best_token()
        node.assert_called()
        cache.assert_called_once_with(token)
        self.assertEqual(got, token)


class LogParsingTests(unittest.TestCase):
    SETTLED = ('2026-12-05T07:01:01.917Z INFO ["zwork.checkin.claim_settled",'
               '{"trigger":"popup","outcome":"success","items":1}]')
    WRAPPED = ('{"schemaVersion":1,"timestamp":"2026-12-05T07:01:01.917Z",'
               '"level":"info","event":"zwork.checkin.claim_settled",'
               '"component":"renderer.checkin","context":{"outcome":"success"}}')
    OTHER = ('2026-12-05T07:01:01.649Z INFO ["zwork.checkin.claim_requested',
             '",{"trigger":"popup","silent":false,"retry":false}]')
    ESCAPED = ('2026-12-05T07:01:01.917Z INFO ["{\\"schemaVersion\\":1,'
               'timestamp\\":null,"event\\":\\"zwork.checkin.claim_settled\\",'
               'context\\":{\\"trigger\\":\\"popup\\",\\"outcome\\":\\"success\\",'
               'items\\":1}}"]')

    def test_line_dates(self):
        expected = "2026-12-05"
        self.assertEqual(autoclaw_signin._line_utc8_date(self.SETTLED), expected)
        self.assertEqual(autoclaw_signin._line_utc8_date(self.WRAPPED), expected)
        self.assertIsNone(autoclaw_signin._line_utc8_date("no timestamp in this line"))

    def test_settled_amount_extracted(self):
        amount_line = ('2026-12-05T07:01:01Z INFO ["zwork.checkin.claim_settled",'
                       '{"outcome":"success","claimedAmount":25}]')
        self.assertEqual(autoclaw_signin._settled_amount(amount_line), 25.0)

    def test_escaped_line_is_recognized(self):
        expected = "2026-12-05"
        self.assertEqual(autoclaw_signin._settled_line_date(self.ESCAPED), expected)
        plain = ('2026-12-05T07:01:01.917Z INFO ["zwork.checkin.claim_settled",'
                 '{"trigger":"popup","outcome":"success","items":1}]')
        self.assertEqual(autoclaw_signin._settled_line_date(plain), expected)
        failed = ('2026-12-05T07:01:01.917Z INFO ["zwork.checkin.claim_settled",'
                  '{"trigger":"retry","outcome":"unavailable"}]')
        self.assertIsNone(autoclaw_signin._settled_line_date(failed))

    def test_claimed_today_uses_wrapped_line(self):
        with patch.object(autoclaw_signin, "_log_files", return_value=[]):
            self.assertFalse(autoclaw_signin.claimed_today())


class SignedHeaderTests(unittest.TestCase):
    def test_signature_matches_documented_formula(self):
        import hashlib

        headers = autoclaw_signin._signed_headers("tok")
        stamp = headers["X-Auth-TimeStamp"]
        self.assertEqual(
            headers["X-Auth-Sign"],
            hashlib.md5(f"{autoclaw_signin.SIGN_APP_ID}&{stamp}&{autoclaw_signin.SIGN_APP_KEY}".encode()).hexdigest(),
        )
        self.assertEqual(headers["X-Product"], "autoclaw")
        self.assertEqual(headers["X-Tm"], "mac")
        self.assertTrue(headers["Authorization"].startswith("Bearer tok"))
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_app_version_readable(self):
        self.assertRegex(autoclaw_signin._app_version(), r"^\d+(\.\d+)*$")


class UnifiedRegistrationTests(unittest.TestCase):
    def test_autoclaw_registered_for_macos(self):
        self.assertIn("autoclaw", agent_signin.PLATFORMS)
        self.assertIn("autoclaw", agent_signin.supported_platforms("darwin"))
        self.assertNotIn("autoclaw", agent_signin.supported_platforms("win32"))
        self.assertNotIn("autoclaw", agent_signin.supported_platforms("linux"))

    def test_invoke_routes_to_adapter(self):
        with patch.object(autoclaw_signin, "run",
                          return_value=(0, {"result": "ALREADY", "report": "ok"})):
            code = agent_signin._invoke("autoclaw", "status")
        self.assertEqual(code, 0)

    def test_run_one_reports_platform_row(self):
        with patch.object(agent_signin, "_invoke", side_effect=lambda platform, action: (
                print(json.dumps({"result": "ALREADY", "report": "ok"})) or 0)):
            code, row = agent_signin._run_one("autoclaw", "status")
        self.assertEqual(row["platform"], "autoclaw")
        self.assertEqual(row["result"], "ALREADY")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
