"""Loomy 每日签到领取积分。

Loomy 桌面端把网页登录会话明文保存在 ``auth-session.json`` 的 ``session`` 字段，
网站工作区接口用请求头 ``token`` 鉴权。本适配器只读这份会话，不写入、不续期，
也不依赖 Loomy 进程是否在运行。

接口与客户端一致：

- ``GET  /api/workspace/auth/points-summary`` 返回余额和今日签到状态
- ``POST /api/workspace/points/daily-check-in`` body ``{"businessDate": "YYYY-MM-DD"}``

每日签到给 5000 积分（以服务端返回的 amount 为准），北京时间 0 点重置。
领取属于免费奖励：部分账号会被风控要求安全验证（GT4），脚本无法代替，
此时返回 ``VERIFICATION_REQUIRED``，提示回 Loomy 主窗口点一次签到。
"""

import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

from results import outcome

APP_DIR = "loomy"
DEFAULT_ORIGIN = "https://loomy.xunfei.cn"
SUMMARY_PATH = "/api/workspace/auth/points-summary"
CLAIM_PATH = "/api/workspace/points/daily-check-in"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)
CHECKIN_STATES = {"available", "claimed", "inactive"}
VERIFICATION_REQUIRED = "FREE_REWARD_VERIFICATION_REQUIRED"
REWARD_REJECTED = "FREE_REWARD_REJECTED"
BUSINESS_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class AuthError(Exception):
    """本地没有可用登录态，或会话已失效。"""


class ApiError(Exception):
    """接口没有给出可确认的结果。"""

    def __init__(self, message, code=""):
        super().__init__(message)
        self.code = code


def _origin():
    return (os.environ.get("LOOMY_ORIGIN") or DEFAULT_ORIGIN).rstrip("/")


def _data_dirs():
    override = os.environ.get("LOOMY_DATA_DIR")
    if override:
        return [Path(override).expanduser()]
    home = Path.home()
    if sys.platform == "darwin":
        return [home / "Library/Application Support" / APP_DIR]
    if sys.platform == "win32":
        return [Path(os.environ.get("APPDATA") or home / "AppData/Roaming") / APP_DIR]
    return [Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / APP_DIR]


def _session_path():
    for root in _data_dirs():
        path = root / "auth-session.json"
        if path.is_file():
            return path
    raise AuthError("未找到 Loomy 登录态；请先在 Loomy 桌面端登录一次")


def _session():
    path = _session_path()
    try:
        payload = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        raise AuthError("Loomy 登录文件无法读取；请重新登录桌面端") from None
    session = payload.get("session") if isinstance(payload, dict) else None
    if not isinstance(session, str) or not session or len(session) > 16384 or "\r" in session or "\n" in session:
        raise AuthError("Loomy 登录文件不包含可用会话；请重新登录桌面端")
    return session


def _request(method, path, body=None):
    token = _session()
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "User-Agent": UA,
        "token": token,
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    if method != "GET":
        headers["Origin"] = _origin()
    request = urllib.request.Request(_origin() + path, data=data, method=method, headers=headers)
    for attempt in range(2 if method == "GET" else 1):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                status = response.status
                raw = response.read(65536)
            break
        except urllib.error.HTTPError as exc:
            status = exc.code
            raw = exc.read(65536)
            break
        except (OSError, urllib.error.URLError) as exc:
            if attempt == 0 and method == "GET":
                time.sleep(0.6)
                continue
            raise ApiError(f"无法连接 Loomy 积分接口（{type(exc).__name__}）") from None
    try:
        payload = json.loads(raw)
    except ValueError:
        if status == 401:
            raise AuthError("Loomy 登录态已失效；请重新登录桌面端") from None
        raise ApiError("Loomy 积分接口返回了非 JSON 内容") from None
    if not isinstance(payload, dict):
        raise ApiError("Loomy 积分接口返回格式异常")
    if payload.get("success") is not True:
        code = payload.get("code") if isinstance(payload.get("code"), str) else ""
        message = payload.get("error") or payload.get("message") or ""
        if status == 401 or code in ("UNAUTHORIZED", "AUTH_REQUIRED"):
            raise AuthError("Loomy 登录态已失效；请重新登录桌面端")
        if code == VERIFICATION_REQUIRED:
            raise ApiError("Loomy 签到需要安全验证", code)
        raise ApiError(
            message if isinstance(message, str) and message else f"Loomy 积分接口错误（code={code or status}）",
            code,
        )
    data_ = payload.get("data")
    if data_ is None:
        return {}
    if not isinstance(data_, dict):
        raise ApiError("Loomy 积分接口缺少数据")
    return data_


def _daily(data):
    state = data.get("dailyCheckIn") if isinstance(data, dict) else None
    if state is None:
        return None
    if not isinstance(state, dict):
        raise ApiError("Loomy 签到状态格式异常")
    status = state.get("status")
    if status not in CHECKIN_STATES:
        raise ApiError("Loomy 签到状态无法识别")
    amount = state.get("amount")
    if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0:
        amount = None
    business_date = state.get("businessDate")
    if not isinstance(business_date, str) or not BUSINESS_DATE.match(business_date):
        business_date = None
    return {"status": status, "amount": amount, "businessDate": business_date}


def _label(state):
    amount = state.get("amount")
    return f"（{amount} 积分）" if amount else ""


def _points(state):
    """结构化积分信息，供工作台积分台账消费。"""
    amount = state.get("amount")
    if isinstance(amount, int) and not isinstance(amount, bool) and amount > 0:
        return {"amount": amount, "unit": "积分"}
    return None


def _confirmed(business_date):
    try:
        after = _daily(_request("GET", SUMMARY_PATH))
    except ApiError:
        return None
    if after and after["status"] == "claimed" and after["businessDate"] == business_date:
        return after
    return None


def _check(action):
    state = _daily(_request("GET", SUMMARY_PATH))
    if state is None:
        return outcome("INACTIVE", "Loomy 当前账号没有每日签到入口")
    if state["status"] == "claimed":
        return outcome("ALREADY", f"Loomy 今日已签到{_label(state)}", points=_points(state))
    if state["status"] == "inactive":
        return outcome("INACTIVE", "Loomy 每日签到当前未开放")
    if not state["businessDate"]:
        raise ApiError("Loomy 签到接口没有返回今日日期")
    if action == "status":
        return outcome("DRY_RUN", f"Loomy 今日可签到{_label(state)}，本次未领取")

    try:
        result = _daily(_request("POST", CLAIM_PATH, {"businessDate": state["businessDate"]}))
    except ApiError as exc:
        if exc.code == VERIFICATION_REQUIRED:
            return outcome(
                "VERIFICATION_REQUIRED",
                "Loomy 签到需要安全验证；请打开 Loomy 主窗口点一次签到，本次未领取",
                1,
            )
        if exc.code == REWARD_REJECTED:
            return outcome("ACTIVITY_REQUIRED", "Loomy 当前账号暂不满足签到领取条件")
        # 响应可能在中途丢失：只复查，不重放领取请求。
        after = _confirmed(state["businessDate"])
        if after:
            return outcome("CLAIMED", f"Loomy 签到成功，获得{_label(after)}", points=_points(after))
        raise

    if result and result["status"] == "claimed" and result["businessDate"] == state["businessDate"]:
        return outcome("CLAIMED", f"Loomy 签到成功，获得{_label(result)}", points=_points(result))
    after = _confirmed(state["businessDate"])
    if after:
        return outcome("CLAIMED", f"Loomy 签到成功，获得{_label(after)}", points=_points(after))
    return outcome("UNCONFIRMED", "已提交 Loomy 签到，暂未确认到账；未重复领取", 1)


def run(action):
    try:
        if action == "doctor":
            _session()
            data = _request("GET", SUMMARY_PATH)
            permanent = data.get("permanent")
            daily = data.get("daily")
            detail = "、".join(
                f"{name} {value}" for name, value in (("永久积分", permanent), ("每日积分", daily))
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0
            )
            suffix = f"，当前{detail}" if detail else ""
            return outcome("OK", f"Loomy 登录态可读取（无需打开客户端）{suffix}")
        return _check(action)
    except AuthError as exc:
        return outcome("NO_AUTH", str(exc), 2)
    except ApiError as exc:
        return outcome("ERROR", str(exc), 1)
    except Exception as exc:
        return outcome("ERROR", f"Loomy 运行失败（{type(exc).__name__}）", 1)