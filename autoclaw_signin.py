"""AutoClaw（智谱桌面客户端）每日签到。

AutoClaw 的规则与WorkBuddy 等不同：服务端没有独立的"签到"活动入口，客户端
每天首次启动时弹出签到卡并自动领取（renderer 里 popupMode==="on_login"）。
当天一次都没启动客户端，那天的签到就错过。

本适配器提供两条领取路径，优先 API 直签：

1. API 直签：读取客户端落盘的 accessToken，直接调用
     GET  /asset-operation/api/v1/checkin/card   查询今日签到卡
     POST /asset-operation/api/v1/checkin/claim  领取，body {"client_request_id": uuid}
   accessToken 放在 accounts/<id>/account-credentials.enc，用 Electron
   safeStorage 加密（macOS 后端：钥匙串 "AutoClaw Safe Storage" 派生密钥，
   Chromium v10 格式，PBKDF2-HMAC-SHA1/saltysalt/1003 轮 + AES-128-CBC，
   IV 为 16 个空格）。钥匙串密码默认只允许 AutoClaw 自身无提示读取；
   其他程序首次读取需要在弹窗里点一次"始终允许"。

2. 客户端兜底：凭据不可用、或 accessToken 被服务端作废时（有效期约一日，
   且 JWT 不带 exp 字段，本地无法预判失效），若客户端没有在运行，就后台
   启动它一次（open -g），等它自己弹卡领取（日志 zwork.checkin.claim_settled，
   outcome==="success"），随后退出。正在运行的客户端绝不会被重启或退出。
   实践中 accessToken 的服务端失效就是每天 NO_AUTH 的根因：客户端只有
   运行时才会刷新凭据文件，前一天留下的令牌到中午多半已被作废。

接口业务码（e4 解包后）：0 成功；410000 未登录；650301 账号不适用；
650302 发放处理中；650304 今日已领。
claim 成功响应 data 形如 {outcome:"success"|"partial_success",
checkinDate, claimedAmount, retryable, items[], rewardGroups[], today}。

本适配器只在 macOS 注册（依赖钥匙串、open 与 osascript）。
任何模式下都不会打印令牌，可安全分享输出。
"""
import ctypes
from datetime import datetime, timedelta, timezone
from pathlib import Path
import glob
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

from platform_paths import state_dir
from results import outcome

APP_BUNDLE_ID = "com.zhipuai.autoclaw2"
APP_NAME = "AutoClaw"
SUPPORT_DIR = Path("~/Library/Application Support/AutoClaw-official").expanduser()
KEYCHAIN_SERVICE = "AutoClaw Safe Storage"
KEYCHAIN_ACCOUNT = "AutoClaw Key"
ORIGIN = "https://autoglm-api.zhipuai.cn"
CARD_PATH = "/asset-operation/api/v1/checkin/card"
CLAIM_PATH = "/asset-operation/api/v1/checkin/claim"
# identity 网关要求应用签名头（从客户端 enn/kxc 逆向）：
# X-Auth-Sign = md5(appId & 秒级时间戳 & appKey)，缺了报 400001 请求数据有问题
SIGN_APP_ID = "100003"
SIGN_APP_KEY = "38d2391985e2369a5fb8227d8e6cd5e5"
SIGN_PRODUCT = "autoclaw"
SIGN_CHANNEL = "official"
SIGN_APP_PATH = "/Applications/AutoClaw2.app/Contents/Info.plist"
SIGN_FALLBACK_VERSION = "2.6.0"
REWARD_TZ = timezone(timedelta(hours=8))
POLL_SECONDS = 150  # 后台冷启动 + 登录恢复 + 弹卡领取，90 秒实测不够宽裕
POLL_INTERVAL = 3
CARD_STATES = {"checked", "missed", "today", "upcoming", "unclaimed"}
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\b")
_CLAIM_FILE_KEYS = ("accessToken", "access_token", "jwt", "token")
_SETTLED_MARK = "zwork.checkin.claim_settled"


class AuthError(Exception):
    pass


class ApiError(Exception):
    pass


# ---------- Chromium os_crypt（macOS）解密 ----------

_CCCrypt = None


def _cc_crypt(op, options, key, iv, data):
    """通过 CommonCrypto 做 AES-CBC；op 0 加密 1 解密。"""
    global _CCCrypt
    if _CCCrypt is None:
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        except OSError as exc:
            raise ApiError(f"无法加载 CommonCrypto（{exc}）") from None
        _CCCrypt = lib.CCCrypt
        _CCCrypt.argtypes = [
            ctypes.c_int, ctypes.c_int, ctypes.c_uint,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        _CCCrypt.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(len(data) + 32)
    moved = ctypes.c_size_t()
    status = _CCCrypt(
        op, 0, options,
        bytes(key), len(key), bytes(iv),
        bytes(data), len(data),
        buffer, len(buffer), ctypes.byref(moved),
    )
    if status != 0:
        raise ApiError(f"CommonCrypto AES 失败（status={status}）")
    return buffer.raw[: moved.value]


def _pkcs7_unpad(plain):
    if not plain:
        return plain
    pad = plain[-1]
    if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
        return plain[:-pad]
    return plain


def _derive_key(password):
    return hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), b"saltysalt", 1003, 16)


def aes_cbc_decrypt(key, iv, data):
    if len(key) not in (16, 24, 32) or len(iv) != 16:
        raise ApiError("AES 密钥或 IV 长度不合法")
    return _pkcs7_unpad(_cc_crypt(1, 0, key, iv, data))


def aes_cbc_encrypt(key, iv, data):
    """仅用于测试构造 v10 样本；生产路径只解密。"""
    pad = 16 - len(data) % 16
    padded = data + bytes([pad]) * pad
    return _cc_crypt(0, 0, key, iv, padded)


def _is_interactive():
    """是否处于用户可见的终端环境（能弹钥匙串窗且不被无人看见地丢弃）。

    注意不能看 sys.stdout：统一入口 _run_one 会把 stdout 重定向到管道
    收集结果，那样永远误判为后台；要看进程原始的 stderr/stdin。
    AUTOCLAW_KEYCHAIN_READ=1/0 可强制开/关。
    """
    forced = os.environ.get("AUTOCLAW_KEYCHAIN_READ", "").strip()
    if forced == "1":
        return True
    if forced == "0":
        return False
    try:
        return sys.__stderr__.isatty() or sys.__stdin__.isatty()
    except (AttributeError, ValueError):
        return False


def _keychain_password():
    """读钥匙串里 safeStorage 的密钥口令；失败返回 None（不打印口令）。

    未授权时 security 会弹钥匙串授权窗：只在终端交互下才允许弹，
    launchd 等后台环境默认跳过（可用 AUTOCLAW_KEYCHAIN_READ=1 强开、
    =0 强关）。否则后台轮询每分钟弹一次窗，弹窗还会因进程被超时杀死
    而"始终允许"也写不进 ACL。授权后请改用令牌缓存（见 _cached_token）。
    """
    if not _is_interactive():
        return None
    try:
        proc = subprocess.run(
            ["security", "find-generic-password",
             "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w"],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0:
        password = proc.stdout.strip()
        return password or None
    return None


def _vault_files():
    root = SUPPORT_DIR / "accounts"
    files = sorted(
        Path(path) for path in glob.glob(str(root / "*" / "account-credentials.enc"))
    )
    return sorted(files, key=lambda path: path.stat().st_mtime, reverse=True)


def _decrypt_vault(path, password):
    raw = path.read_bytes()
    if raw[:3] != b"v10":
        raise AuthError(f"{path.name} 不是受支持的 v10 加密格式")
    plain = aes_cbc_decrypt(_derive_key(password), b" " * 16, raw[3:])
    try:
        return json.loads(plain.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise AuthError("凭据解密失败，密钥口令可能不匹配") from None


# ---------- 令牌识别 ----------

def _jwt_payload(token):
    try:
        header_b64, payload_b64, _ = token.split(".")
        import base64

        pad = lambda part: part + "=" * (-len(part) % 4)  # noqa: E731
        json.loads(base64.urlsafe_b64decode(pad(header_b64)))
        payload = json.loads(base64.urlsafe_b64decode(pad(payload_b64)))
    except (ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _token_usable(token):
    if not token or token.count(".") != 2:
        return False
    payload = _jwt_payload(token)
    if not payload:
        return False
    exp = payload.get("exp")
    if isinstance(exp, (int, float)):
        return exp > time.time()
    return True  # 无 exp 时交由接口判定


_BEARER_RE = re.compile(r"^\s*Bearer\s+", re.IGNORECASE)


def _strip_bearer(token):
    """凭据文件里的令牌值自带 "Bearer " 前缀（revision 21 实测），剥掉才能按 JWT 解析。"""
    return _BEARER_RE.sub("", token, count=1)


def _collect_tokens(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            lowered = str(key).lower()
            if isinstance(value, str) and (
                lowered in _CLAIM_FILE_KEYS or lowered.endswith("token")
            ):
                if lowered.startswith("refresh"):
                    # refreshToken 不能当 accessToken 用：服务端对它 401/410000，
                    # 而它的 JWT exp 极远，本地永远判"可用"，混进来会长期污染缓存
                    continue
                value = _strip_bearer(value)
                if _token_usable(value) and value not in found:
                    found.append(value)
                continue  # 已按 accessToken 收录，不再当作普通字符串重复扫
            _collect_tokens(value, found)
    elif isinstance(node, list):
        for item in node:
            _collect_tokens(item, found)
    elif isinstance(node, str):
        for match in JWT_RE.findall(node):
            if _token_usable(match) and match not in found:
                found.append(match)


def _tokens_from_node(node):
    found = []
    _collect_tokens(node, found)
    return found


def _tokens_from_localstorage():
    """兜底：leveldb 里可能留有历史令牌（多数已过期，可用才算数）。"""
    pattern = str(
        SUPPORT_DIR / "Partitions" / "zwork-account-*" / "Local Storage" / "leveldb" / "*"
    )
    tokens = []
    for path in glob.glob(pattern):
        try:
            blob = Path(path).read_bytes()
        except OSError:
            continue
        for match in JWT_RE.findall(re.sub(rb"[^\x20-\x7e]", b" ", blob).decode("latin-1")):
            if _token_usable(match):
                tokens.append(match)
    return tokens


def _cache_path():
    return state_dir() / "autoclaw-token.json"


def _cached_token():
    """读终端授权后缓存的令牌（只存 accessToken，文件 0600）；过期则清除。"""
    try:
        blob = json.loads(_cache_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    token = blob.get("accessToken") if isinstance(blob, dict) else None
    if not _token_usable(token):
        _clear_cached_token()
        return None
    return token


def _cache_token(token):
    try:
        path = _cache_path()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {"accessToken": token, "cachedAt": int(time.time())}
        exp = (_jwt_payload(token) or {}).get("exp")
        if isinstance(exp, (int, float)):
            payload["exp"] = exp
        path.write_text(json.dumps(payload), encoding="utf-8")
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _clear_cached_token():
    """缓存令牌被服务端作废时清掉，让下一轮改从凭据文件重读。"""
    try:
        _cache_path().unlink(missing_ok=True)
    except OSError:
        pass


def best_token():
    """返回 (token, 来源说明)；拿不到时 token 为 None，说明放第二个元素。

    顺序：终端授权后缓存的令牌 → 钥匙串解密（仅终端交互，避免后台弹窗）
    → leveldb 历史令牌（基本过期，只是多试一次）。
    """
    cached = _cached_token()
    if cached:
        return cached, "缓存的登录态（autoclaw-token.json）"
    password = _keychain_password()
    if password:
        for path in _vault_files():
            try:
                tokens = _tokens_from_node(_decrypt_vault(path, password))
            except (AuthError, ApiError, OSError):
                continue
            if tokens:
                usable = [t for t in tokens if _token_usable(t)]
                if usable:
                    _cache_token(usable[0])
                    return usable[0], "客户端凭据（account-credentials.enc，已缓存）"
        return None, "凭据文件里没有可用的 accessToken（请在客户端重新登录一次）"
    for token in _tokens_from_localstorage():
        return token, "本地存储历史登录态"
    if os.environ.get("AUTOCLAW_KEYCHAIN_READ") == "1":
        return None, "钥匙串口令读取失败（请确认已在弹窗中点击始终允许）"
    return None, (
        "钥匙串只在终端交互时读取（避免后台定时任务反复弹窗）。"
        "在终端跑一次 .venv/bin/python agent_signin.py run autoclaw 完成授权并缓存登录态，"
        "或用 AUTOCLAW_KEYCHAIN_READ=1 强制读取"
    )


# ---------- 网关接口 ----------

def _app_version():
    try:
        import plistlib

        info = plistlib.loads(Path(SIGN_APP_PATH).read_bytes())
        version = info.get("CFBundleShortVersionString")
        if version:
            return str(version)
    except (OSError, ValueError, AttributeError):
        pass
    return SIGN_FALLBACK_VERSION


def _signed_headers(token):
    """identity 网关托管头 + 鉴权头；时间戳变化则重算签名。"""
    stamp = str(int(time.time()))
    sign = hashlib.md5(
        f"{SIGN_APP_ID}&{stamp}&{SIGN_APP_KEY}".encode("utf-8")
    ).hexdigest()
    request_id = str(uuid.uuid4())
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Request-ID": request_id,
        "x-trace-id": request_id,
        "X-Version": _app_version(),
        "X-Tm": "mac",
        "X-Product": SIGN_PRODUCT,
        "X-Auth-Appid": SIGN_APP_ID,
        "X-Auth-TimeStamp": stamp,
        "X-Auth-Sign": sign,
        "X-Lang": "zh-CN",
        "X-Channel": SIGN_CHANNEL,
    }


def _gateway(path, token, method="GET", body=None):
    request = urllib.request.Request(
        ORIGIN + path,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        method=method,
        headers=_signed_headers(token),
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read(128 * 1024)
            payload = json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise AuthError("AutoClaw 登录态已失效，请在客户端重新登录") from None
        raise ApiError(f"AutoClaw 接口返回 HTTP {exc.code}") from None
    except (OSError, urllib.error.URLError) as exc:
        raise ApiError(f"无法连接 AutoClaw 接口（{type(exc).__name__}）") from None
    if not isinstance(payload, dict):
        raise ApiError("AutoClaw 接口返回格式异常")
    return payload


def _deep_find(node, key):
    if isinstance(node, dict):
        if key in node:
            return node[key]
        for value in node.values():
            found = _deep_find(value, key)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _deep_find(item, key)
            if found is not None:
                return found
    return None


def _claim_result(payload):
    """业务包解析：{"code":0,"data":{...}} / 错误码。"""
    code = payload.get("code")
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    if code == 0:
        return data
    if code == 650304:
        return "ALREADY"
    if code == 650301:
        return "NOT_ELIGIBLE"
    if code == 650302:
        return "PROCESSING"
    if code == 410000:
        raise AuthError("AutoClaw 登录态已失效，请在客户端重新登录")
    raise ApiError(payload.get("msg") or f"AutoClaw 接口错误（code={code}）")


def _amount_label(data):
    amount = None
    if isinstance(data, dict):
        amount = data.get("claimed_amount") or data.get("claimedAmount")
    if isinstance(amount, (int, float)) and amount > 0:
        return f"（{amount:g} 积分）"
    items = data.get("items") if isinstance(data, dict) else None
    if isinstance(items, list) and items:
        return f"（{len(items)} 项奖励）"
    return ""


def _api_check(action, token):
    if action == "status":
        payload = _gateway(CARD_PATH, token)
        data = _claim_result(payload)
        if data == "ALREADY":
            return outcome("ALREADY", "AutoClaw 今日已签到")
        if data == "NOT_ELIGIBLE":
            return outcome("INACTIVE", "AutoClaw 当前账号无可用签到活动")
        state = _deep_find(data, "claim_status") or _deep_find(data, "claimStatus")
        if isinstance(state, str) and state in ("claimed", "checked"):
            return outcome("ALREADY", "AutoClaw 今日已签到")
        if isinstance(state, str) and state in CARD_STATES:
            return outcome("DRY_RUN", "AutoClaw 今日可签到，本次仅查询未领取")
        return outcome("UNCONFIRMED", "AutoClaw 未返回可确认的签到状态，请查看客户端", 1)
    result = _claim_result(_gateway(CLAIM_PATH, token, method="POST",
                                    body={"client_request_id": str(uuid.uuid4())}))
    if result == "ALREADY":
        return outcome("ALREADY", "AutoClaw 今日已签到")
    if result == "NOT_ELIGIBLE":
        return outcome("INACTIVE", "AutoClaw 当前账号无可用签到活动")
    if result == "PROCESSING":
        return outcome("UNCONFIRMED", "AutoClaw 奖励发放处理中，稍后在客户端确认", 1)
    # 服务端幂等：重复领取时仍返回 code 0，但 claim_status=claimed 且 items 带 replayed
    if isinstance(result, dict) and (
        result.get("claim_status") == "claimed"
        or result.get("outcome") == "already_claimed"
        or any(
            isinstance(item, dict) and item.get("replayed") is True
            for item in result.get("items") or []
        )
    ):
        return outcome("ALREADY", "AutoClaw 今日已签到")
    return outcome("CLAIMED", f"AutoClaw 已领取{_amount_label(result)}")


# ---------- 客户端兜底 ----------

def _osascript(script):
    try:
        proc = subprocess.run(
            ["osascript", "-e", script], capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip().lower() or None


def app_running():
    answer = _osascript(f'application id "{APP_BUNDLE_ID}" is running')
    return answer == "true"


def _log_files():
    files = sorted(SUPPORT_DIR.glob("logs/zwork-main-*.log"))
    return files[-2:]


def _log_snap():
    snap = {}
    for path in _log_files():
        try:
            snap[path] = path.stat().st_size
        except OSError:
            snap[path] = 0
    return snap


_TS_RE = re.compile(r'"timestamp":"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z)"')


def _line_utc8_date(line):
    match = _TS_RE.search(line) or re.match(r"^(\d{4}-\d{2}-\d{2}T[0-9:.]+Z)", line)
    if not match:
        return None
    try:
        moment = datetime.strptime(match.group(1)[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    return moment.replace(tzinfo=timezone.utc).astimezone(REWARD_TZ).date().isoformat()


def _settled_amount(line):
    match = re.search(r'"claimedAmount"\s*:\s*([0-9.]+)', line)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            return None
    return None


def _normalize_log_line(line):
    """日志有两种包裹格式，其中一种把 JSON 转义后塞进字符串；先反转义再匹配。"""
    return line.replace('\\"', '"') if '\\"' in line else line


def _settled_line_date(line):
    """若该行是当日的成功签到记录，返回其北京时间日期，否则返回 None。"""
    row = _normalize_log_line(line)
    if _SETTLED_MARK not in row or '"outcome":"success"' not in row:
        return None
    return _line_utc8_date(row)


def claimed_today():
    """当天日志里是否已观察到成功的签到领取（北京时间当日）。"""
    today = datetime.now(REWARD_TZ).date().isoformat()
    for path in _log_files():
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if _settled_line_date(line) == today:
                return True
    return False


def _wait_for_settle(baseline, deadline):
    """轮询日志新增内容（含新出现的日志文件），等待签到完成事件。"""
    end = time.time() + deadline
    while time.time() < end:
        snap = _log_snap()
        for path, current in snap.items():
            start = baseline.get(path, 0)
            if current <= start:
                continue
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(start)
                fresh = handle.read()
            baseline[path] = current
            for line in fresh.splitlines():
                if _settled_line_date(line) is None:
                    continue
                return _settled_amount(_normalize_log_line(line))
        time.sleep(POLL_INTERVAL)
    return False


def _launch():
    try:
        subprocess.run(["open", "-g", "-b", APP_BUNDLE_ID], check=True, timeout=30)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _quit():
    _osascript(f'tell application id "{APP_BUNDLE_ID}" to quit')


def _client_check(action, reason):
    running = app_running()
    if running:
        if claimed_today():
            return outcome("ALREADY", "AutoClaw 今日已签到（客户端运行中）")
        if action == "status":
            return outcome("DRY_RUN", "客户端正在运行，客户端会自行弹卡领取；本次未干预")
        return outcome(
            "UNCONFIRMED",
            "客户端运行中但尚未观察到今日领取；为不打断使用，未重启客户端"
            "（客户端会静默重试，或手动重启一次触发领取）",
            1,
        )
    if action == "status":
        return outcome(
            "DRY_RUN",
            f"今日尚未领取（{reason}）。执行领取时将后台启动一次客户端代领",
        )
    baseline = _log_snap()
    if not _launch():
        return outcome("ERROR", "无法启动 AutoClaw 客户端（open 失败）", 1)
    settled = _wait_for_settle(baseline, POLL_SECONDS)
    _quit()
    if settled:
        amount = f"（{settled:g} 积分）" if isinstance(settled, (int, float)) else ""
        return outcome("CLAIMED", f"AutoClaw 客户端已完成领取{amount}")
    if claimed_today():
        # 客户端日志存在写缓冲：完成事件可能在本轮轮询结束后才落盘
        return outcome("ALREADY", "AutoClaw 今日已签到（客户端延迟落盘的领取记录，退出客户端后确认）")
    return outcome(
        "UNCONFIRMED",
        "已启动过客户端但未观察到领取记录；请打开客户端查看签到卡",
        1,
    )


# ---------- 入口 ----------

def _doctor():
    vaults = _vault_files()
    if not vaults:
        return outcome("NOT_INSTALLED", "未找到 AutoClaw 客户端凭据目录", 2)
    if _cached_token():
        return outcome("OK", "已有缓存的登录态，后台直签可用（无需钥匙串弹窗）")
    password = _keychain_password()
    if not password:
        if _is_interactive():
            return outcome(
                "NO_AUTH",
                "钥匙串口令不可读：请在弹窗中点\"始终允许\"后重试；"
                "或按 README 在\"钥匙串访问\"里给该条目添加 /usr/bin/security",
                2,
            )
        return outcome(
            "OK",
            "后台模式默认不读钥匙串（避免反复弹窗）：将走客户端兜底方式；"
            "想启用 API 直签请在终端跑一次 run autoclaw 完成授权并缓存登录态",
            0,
        )
    for path in vaults:
        try:
            tokens = _tokens_from_node(_decrypt_vault(path, password))
        except (AuthError, ApiError, OSError) as exc:
            return outcome("NO_AUTH", f"凭据解密失败（{exc}）", 2)
        if tokens:
            _cache_token(tokens[0])
            return outcome("OK", "AutoClaw 登录态可读取且已缓存，后台直签可用（无需打开客户端）")
    return outcome("NO_AUTH", "凭据里没有可用的 accessToken，请在客户端重新登录一次", 2)


def run(action):
    try:
        if action == "doctor":
            return _doctor()
        token, reason = best_token()
        if token:
            try:
                return _api_check(action, token)
            except AuthError:
                if reason.startswith("客户端凭据"):
                    # 凭据文件里的令牌刚被服务端拒绝，重读也是同一个，直接兜底
                    token, reason = None, "登录态已被服务端作废"
                else:
                    # 缓存的令牌被服务端拒绝（可能陈旧甚至混入了 refreshToken）：
                    # 清缓存改从凭据文件重读，客户端运行过就有新令牌
                    _clear_cached_token()
                    token, reason = best_token()
        if token:
            try:
                return _api_check(action, token)
            except AuthError:
                token, reason = None, "登录态已被服务端作废"
        return _client_check(action, reason)
    except ApiError as exc:
        return outcome("ERROR", str(exc), 1)
    except Exception as exc:  # noqa: BLE001
        return outcome("ERROR", f"AutoClaw 运行失败（{type(exc).__name__}）", 1)


if __name__ == "__main__":  # pragma: no cover
    import sys

    print(json.dumps(run(sys.argv[1] if len(sys.argv) > 1 else "status")[1],
                     ensure_ascii=False))
