"""MiniMax Code 每日签到领取积分。

登录态有两个来源，优先用插件自己的会话，其次只读复用 MiniMax Code 客户端的令牌：
- 插件会话：``login minimax`` 用设备码授权一次，之后脚本自己续期，不依赖客户端。
- 客户端令牌：读取 MiniMax Code 保存的 OAuth 令牌，只读，不回写、不替客户端续期。

签到接口是 MiniMax Code 自己用的那套：``/minimax-cloud/api/v1/signin/status`` 和
``/minimax-cloud/api/v1/signin/claim``，鉴权用 OAuth Bearer 令牌。
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

from platform_paths import state_dir
from results import outcome

CLIENT_ID = "mcode-public"
SCOPES = "agent.default"
AUDIENCE = "agent-backend"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
REQUEST_TIMEOUT = 30
EXPIRY_SKEW_MS = 60_000
SIGN_PATH = "/minimax-cloud/api/v1/signin/status"
CLAIM_PATH = "/minimax-cloud/api/v1/signin/claim"

REGIONS = {
    "cn": {"api": "https://agent.minimax.cn", "account": "https://account.minimax.cn"},
    "en": {"api": "https://agent.minimax.io", "account": "https://account.minimax.io"},
}

# 客户端协议里的签到面板取值
SCENE_UNKNOWN, SCENE_FIRST, SCENE_ACTIVE, SCENE_COMPLETED, SCENE_BROKEN = 0, 1, 2, 3, 4
DAY_UPCOMING, DAY_CLAIMABLE, DAY_CLAIMED, DAY_DISABLED = 1, 2, 3, 4
CLAIM_CLAIMED, CLAIM_ALREADY = 1, 2

USER_AGENT = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")


class AuthError(Exception):
    """本地没有可用登录态。"""


class ApiError(Exception):
    """接口没有给出可确认的结果。"""


def _md5(text):
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _encode_uri(text):
    """和浏览器里的 encodeURIComponent 一致。"""
    safe = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()")
    out = []
    for byte in text.encode("utf-8"):
        char = chr(byte)
        out.append(char if char in safe else f"%{byte:02X}")
    return "".join(out)


def _encode_query(params):
    """和 URLSearchParams.toString() 一致：空格转加号，其余按 x-www-form-urlencoded 转义。"""
    safe = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789*-._")
    def encode(value):
        out = []
        for byte in str(value).encode("utf-8"):
            char = chr(byte)
            if char in safe:
                out.append(char)
            elif char == " ":
                out.append("+")
            else:
                out.append(f"%{byte:02X}")
        return "".join(out)
    return "&".join(f"{encode(key)}={encode(value)}" for key, value in params.items())


# --------------------------------------------------------------------------- 登录态


def _data_roots():
    """MiniMax Code 的数据目录，默认在用户主目录下的 .minimax（含多开配置档）。"""
    override = os.environ.get("MINIMAX_CODE_DATA_DIR")
    if override:
        return [Path(override).expanduser()]
    home = Path.home()
    roots = []
    direct = home / ".minimax"
    if direct.is_dir():
        roots.append(direct)
    for profile in sorted(home.glob(".minimax-*")):
        if profile.is_dir():
            roots.append(profile)
    return roots


def _credential_files():
    """返回 [(路径, build_env, region)]，即客户端保存的 OAuth 凭据文件。"""
    found = []
    for root in _data_roots():
        auth = root / "auth"
        if not auth.is_dir():
            continue
        for path in sorted(auth.glob("*/*/mcode-public/auth.json")):
            parts = path.relative_to(auth).parts
            found.append((path, parts[0], parts[1]))
    return found


def _read_client_grant(path):
    """从客户端的 auth.json 里取出 OAuth 凭据。"""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuthError("MiniMax Code 登录态无法读取") from exc
    records = data.get("records") if isinstance(data, dict) else None
    if not isinstance(records, dict):
        raise AuthError("MiniMax Code 登录态格式无法读取")
    candidates = []
    for record in records.values():
        if not isinstance(record, dict):
            continue
        token = record.get("accessToken")
        if not isinstance(token, str) or not token:
            continue
        expires_at = record.get("expiresAtMs")
        expires_at = expires_at if isinstance(expires_at, (int, float)) else 0
        candidates.append((record.get("clientId") == CLIENT_ID, expires_at, record))
    if not candidates:
        raise AuthError("MiniMax Code 登录态里没有可用的访问令牌")
    # 同名客户端的凭据优先，其次取有效期最晚的那条。
    best = max(candidates, key=lambda item: (item[0], item[1]))
    record = best[2]
    return {
        "accessToken": record["accessToken"],
        "refreshToken": record.get("refreshToken"),
        "expiresAtMs": record.get("expiresAtMs"),
    }


def _session_dir():
    return state_dir() / "minimax"


def _session_path():
    return _session_dir() / "oauth.json"


def _fingerprint_path():
    return _session_dir() / "device.json"


def _read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def _read_session():
    data = _read_json(_session_path())
    if not isinstance(data, dict):
        return None
    if not isinstance(data.get("accessToken"), str) or not data["accessToken"]:
        return None
    if data.get("region") not in REGIONS:
        return None
    return data


def _fingerprint():
    """稳定的设备指纹，和客户端一样按安装保留，不随每次运行变化。"""
    data = _read_json(_fingerprint_path())
    if isinstance(data, dict) and data.get("uuid") and data.get("device_id"):
        return data
    data = {"uuid": str(uuid.uuid4()),
            "device_id": str(10_000_000 + secrets.randbelow(90_000_000))}
    try:
        _write_json(_fingerprint_path(), data)
    except OSError:
        pass
    return data


def _expired(grant):
    expires_at = grant.get("expiresAtMs")
    if not isinstance(expires_at, (int, float)):
        return False
    return expires_at <= time.time() * 1000 + EXPIRY_SKEW_MS


# --------------------------------------------------------------------------- OAuth


def _post_form(url, values):
    body = urllib.parse.urlencode(values).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            raw = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
    except (OSError, urllib.error.URLError) as exc:
        raise ApiError(f"请求 MiniMax 账号服务失败（{type(exc).__name__}）") from exc
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ApiError("MiniMax 账号服务返回了无法解析的内容") from exc


def _refresh_session(session):
    """用插件自己的 refresh token 续期，只更新插件自己的会话文件。"""
    refresh_token = session.get("refreshToken")
    if not refresh_token:
        raise AuthError("插件会话缺少 refresh token，请重新执行 login minimax")
    region = session["region"]
    payload = _post_form(f"{REGIONS[region]['account']}/oauth2/token", {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": CLIENT_ID,
        "scope": SCOPES,
        "audience": AUDIENCE,
    })
    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise AuthError("刷新 MiniMax 登录态失败，请重新执行 login minimax")
    expires_in = payload.get("expires_in")
    updated = {
        "accessToken": access_token,
        "refreshToken": payload.get("refresh_token") or refresh_token,
        "expiresAtMs": int(time.time() * 1000 + expires_in * 1000) if isinstance(expires_in, (int, float)) else None,
        "region": region,
    }
    _write_json(_session_path(), updated)
    return updated


def _device_authorize(region):
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
    payload = _post_form(f"{REGIONS[region]['account']}/oauth2/device/code", {
        "client_id": CLIENT_ID,
        "scope": SCOPES,
        "audience": AUDIENCE,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    device_code = payload.get("device_code")
    user_code = payload.get("user_code")
    verification = payload.get("verification_uri_complete") or payload.get("verification_uri")
    if not device_code or not user_code or not verification:
        raise ApiError("MiniMax 账号服务没有返回可用的设备码")
    return {
        "deviceCode": device_code,
        "codeVerifier": verifier,
        "userCode": user_code,
        "verificationUri": verification,
        "expiresIn": payload.get("expires_in") if isinstance(payload.get("expires_in"), (int, float)) else 300,
        "interval": payload.get("interval") if isinstance(payload.get("interval"), (int, float)) else 5,
    }


def _poll_device_token(region, authorization, deadline):
    interval = max(1, int(authorization["interval"]))
    while time.time() < deadline:
        time.sleep(interval)
        payload = _post_form(f"{REGIONS[region]['account']}/oauth2/token", {
            "grant_type": DEVICE_GRANT,
            "device_code": authorization["deviceCode"],
            "client_id": CLIENT_ID,
            "code_verifier": authorization["codeVerifier"],
        })
        access_token = payload.get("access_token")
        if isinstance(access_token, str) and access_token:
            expires_in = payload.get("expires_in")
            return {
                "accessToken": access_token,
                "refreshToken": payload.get("refresh_token"),
                "expiresAtMs": int(time.time() * 1000 + expires_in * 1000) if isinstance(expires_in, (int, float)) else None,
                "region": region,
            }
        status = payload.get("status") or payload.get("error")
        if status in ("pending", "authorization_pending"):
            continue
        if status == "slow_down":
            interval += 5
            continue
        if status in ("denied", "access_denied"):
            raise AuthError("授权被拒绝，没有拿到 MiniMax 登录态")
        if status in ("expired", "expired_token"):
            raise AuthError("设备码已过期，请重新执行 login minimax")
        raise ApiError(f"设备码授权没有成功（{status or 'unknown'}）")
    raise AuthError("设备码授权超时，请重新执行 login minimax")


def login(region=None):
    """用设备码登录一次，拿到插件自己的会话。"""
    region = region if region in REGIONS else _default_region()
    authorization = _device_authorize(region)
    url = authorization["verificationUri"]
    print(f"请在浏览器打开下面的链接完成授权：\n{url}\n")
    print(f"如果页面要求输入验证码，输入：{authorization['userCode']}")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    deadline = time.time() + min(600, float(authorization["expiresIn"]) + 30)
    session = _poll_device_token(region, authorization, deadline)
    if not session.get("refreshToken"):
        raise AuthError("这次授权没有拿到 refresh token，无法长期续期")
    _write_json(_session_path(), session)
    return session


def _default_region():
    for path, _build, region in _credential_files():
        if region in REGIONS:
            return region
    session = _read_session()
    if session:
        return session["region"]
    return "cn"


# --------------------------------------------------------------------------- 接口


def _device_params(timestamp_ms):
    fingerprint = _fingerprint()
    local = time.localtime()
    offset = -time.altzone if local.tm_isdst > 0 else -time.timezone
    return {
        "device_platform": "web",
        "biz_id": 3,
        "app_id": "3001",
        "version_code": "22201",
        "unix": timestamp_ms,
        "timezone_offset": offset,
        "is_desktop": 1,
        "sys_language": "zh",
        "lang": "zh",
        "uuid": fingerprint["uuid"],
        "device_id": fingerprint["device_id"],
        "os_name": "macOS" if sys.platform == "darwin" else ("Windows" if sys.platform == "win32" else "Linux"),
        "browser_name": "Chrome",
        "client": "desktop",
    }


def _api(path, method, token, region, body=None):
    """调用 MiniMax Code 自己的接口，返回 (HTTP 状态码, 解析后的 JSON)。"""
    timestamp_ms = int(time.time() * 1000)
    timestamp = timestamp_ms // 1000
    query = _encode_query(_device_params(timestamp_ms))
    signed_path = f"{path}?{query}"
    payload = json.dumps(body or {}, separators=(",", ":")) if method == "POST" else ""
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-type": "application/json",
        "User-Agent": USER_AGENT,
        "x-timestamp": str(timestamp),
        "x-signature": _md5(f"{timestamp}I*7Cf%WZ#S&%1RlZJ&C2{payload}"),
        "yy": _md5(f"{_encode_uri(signed_path)}_{payload if method == 'POST' else '{}'}"
                   f"{_md5(str(timestamp_ms))}ooui"),
    }
    request = urllib.request.Request(f"{REGIONS[region]['api']}{signed_path}",
                                     data=payload.encode("utf-8") if method == "POST" else None,
                                     method=method)
    for name, value in headers.items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            raw = response.read().decode("utf-8", "replace")
            status = response.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        status = exc.code
    except (OSError, urllib.error.URLError) as exc:
        raise ApiError(f"请求 MiniMax 接口失败（{type(exc).__name__}）") from exc
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, None


def _data(payload):
    base = payload.get("base_resp") if isinstance(payload, dict) else None
    if isinstance(base, dict) and base.get("status_code") not in (None, 0):
        raise ApiError(str(base.get("status_msg") or "接口拒绝了这次请求"))
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise ApiError("接口返回里没有可用的数据")
    return data


def _panel(data):
    """校验签到面板，取出今天的记录。规则和客户端一致：7 天、状态取值合法、只有一天是今天。"""
    scene = data.get("scene")
    if scene not in (SCENE_UNKNOWN, SCENE_FIRST, SCENE_ACTIVE, SCENE_COMPLETED, SCENE_BROKEN):
        raise ApiError("签到活动状态无法识别")
    days = data.get("days")
    if not isinstance(days, list) or len(days) != 7:
        raise ApiError("签到面板格式无法识别")
    seen = set()
    today = []
    claimable = 0
    for day in days:
        if not isinstance(day, dict):
            raise ApiError("签到面板格式无法识别")
        number = day.get("day_no")
        if type(number) is not int or not 1 <= number <= 7 or number in seen:
            raise ApiError("签到面板里的日期无法识别")
        seen.add(number)
        status = day.get("status")
        if status not in (DAY_UPCOMING, DAY_CLAIMABLE, DAY_CLAIMED, DAY_DISABLED):
            raise ApiError("签到面板里的状态无法识别")
        points = day.get("points")
        bonus = day.get("bonus_points", 0)
        for value in (points, bonus):
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                raise ApiError("签到面板里的积分数量无法识别")
        if status == DAY_CLAIMABLE:
            claimable += 1
        if day.get("is_today") is True:
            today.append(day)
    if len(today) != 1 or claimable > 1:
        raise ApiError("签到面板里没有唯一的今天")
    day = today[0]
    return {
        "scene": scene,
        "day_no": day.get("day_no"),
        "status": day.get("status"),
        "points": int(day.get("points")),
        "bonus": int(day.get("bonus_points") or 0),
        "total": int(day.get("points")) + int(day.get("bonus_points") or 0),
    }


def _expiry_text(expire_at_ms):
    if not isinstance(expire_at_ms, (int, float)):
        return ""
    stamp = time.localtime(expire_at_ms / 1000)
    return time.strftime("%Y-%m-%d", stamp)


# --------------------------------------------------------------------------- 签到


def _check(token, region, action):
    status, payload = _api(SIGN_PATH, "GET", token, region)
    if status == 401:
        return outcome("AUTH_REJECTED", "MiniMax 登录态已失效，请重新登录", 2)
    if status != 200:
        return outcome("ERROR", f"无法查询 MiniMax 签到状态（HTTP {status}）", 1)
    try:
        panel = _panel(_data(payload))
    except ApiError as exc:
        return outcome("UNCONFIRMED", str(exc), 1)

    if panel["status"] == DAY_CLAIMED:
        return outcome("ALREADY", f"MiniMax 今日积分已领取（{panel['total']} 积分）",
                       points={"amount": panel["total"], "unit": "积分"})
    if panel["status"] == DAY_UPCOMING:
        return outcome("PENDING", "MiniMax 今日积分尚未开放")
    if panel["status"] == DAY_DISABLED:
        return outcome("INACTIVE", "MiniMax 今日签到未开放")
    if panel["status"] != DAY_CLAIMABLE:
        return outcome("UNCONFIRMED", "MiniMax 签到状态无法识别", 1)
    if action == "status":
        return outcome("DRY_RUN", f"MiniMax 可领取 {panel['total']} 积分，本次未领取")

    code, payload = _api(CLAIM_PATH, "POST", token, region, {})
    if code == 401:
        return outcome("AUTH_REJECTED", "MiniMax 登录态已失效，请重新登录", 2)
    if code != 200 or not isinstance(payload, dict):
        return _verify(token, region, f"未能确认 MiniMax 领取结果（HTTP {code}）")
    try:
        data = _data(payload)
    except ApiError as exc:
        return _verify(token, region, str(exc))
    result = data.get("claim_result")
    points = data.get("points")
    amount = int(points) if isinstance(points, (int, float)) else panel["total"]
    expiry = _expiry_text(data.get("expire_at_ms"))
    extra = {"amount": amount, "unit": "积分"}
    if result == CLAIM_CLAIMED:
        suffix = f"，有效期至 {expiry}" if expiry else ""
        return outcome("CLAIMED", f"MiniMax 已领取 {amount} 积分{suffix}",
                       points={**extra, **({"expires_at": expiry} if expiry else {})})
    if result == CLAIM_ALREADY:
        return outcome("ALREADY", f"MiniMax 今日积分已领取（{amount} 积分）", points=extra)
    return _verify(token, region, "未能确认 MiniMax 领取结果")


def _verify(token, region, message):
    """领取结果不明时回查一次状态，不重复领取。"""
    try:
        status, payload = _api(SIGN_PATH, "GET", token, region)
        if status == 200:
            panel = _panel(_data(payload))
            if panel["status"] == DAY_CLAIMED:
                return outcome("CLAIMED", f"MiniMax 已确认今日积分已领取（{panel['total']} 积分）")
    except ApiError:
        pass
    return outcome("UNCONFIRMED", message, 1)


def _client_token():
    """只读复用 MiniMax Code 客户端的登录态；过期或读不到就当没有。"""
    for path, _build, region in _credential_files():
        if region not in REGIONS:
            continue
        try:
            grant = _read_client_grant(path)
        except AuthError:
            continue
        if _expired(grant):
            continue
        return grant["accessToken"], region, "MiniMax Code 客户端"
    return None


def _resolve_token():
    """返回 (令牌, 区域, 来源说明)。"""
    session = _read_session()
    if session:
        if not _expired(session):
            return session["accessToken"], session["region"], "插件会话"
        try:
            refreshed = _refresh_session(session)
            return refreshed["accessToken"], refreshed["region"], "插件会话（已续期）"
        except (AuthError, ApiError) as exc:
            # 插件会话续不上时，先看客户端还有没有能用的令牌。
            client = _client_token()
            if client:
                return client
            raise AuthError(f"插件会话续期失败（{exc}）") from exc
    client = _client_token()
    if client:
        return client
    raise AuthError("没有找到可用的 MiniMax 登录态")


def run(action):
    try:
        token, region, source = _resolve_token()
    except AuthError as exc:
        return outcome("NO_AUTH", f"{exc}。可执行 agent_signin.py login minimax 授权一次，"
                                   "或在 MiniMax Code 里登录后重试", 2)
    if action == "doctor":
        code, result = _check(token, region, "status")
        if result["result"] in ("DRY_RUN", "ALREADY", "PENDING", "INACTIVE"):
            result["report"] = f"{result['report']}（登录态来源：{source}）"
        return code, result
    try:
        return _check(token, region, action)
    except ApiError as exc:
        return outcome("ERROR", str(exc), 1)
