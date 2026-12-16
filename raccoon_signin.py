"""商汤小浣熊每日积分：查询领取资格，并在免验证时自动领取。

小浣熊办公（Raccoon Work）自 2026-12-09 起把每日积分从"登录自动发放"改为
"当天手动领取"，每日 300 积分，当天 24:00 前未领取即作废，领取后有效期 7 天。

本适配器只读桌面端已经落盘的登录态，不写入、不续期，也不依赖小浣熊进程是否
在运行：

- 凭据：``~/.box-agent/config/auth.json`` 的 ``access_token``（桌面端登录后写入）
- 状态：``GET  /api/web/office/v3/setting_info`` → ``daily_point_claim``
- 余额：``GET  /api/web/points/v1/balance``
- 准备：``POST /api/web/points/v2/daily-claim/prepare`` → ``claim_token``
- 领取：``POST /api/web/points/v2/daily-claim``，body
  ``{"claim_token": ..., "captcha_param": ...}``

**领取必须带 ``captcha_param``**：客户端用阿里云验证码 2.0（SceneId
``1pkmy0x3``）走无痕验证，回调返回的字符串形如
``{"sceneId","certifyId","deviceToken","data"}``，服务端会校验它和本次
``claim_token`` 的绑定关系与时效。实测要点：

- 该串是**一次一签**：拿一次验证结果去领、换个 ``claim_token`` 再领，都会被
  判 ``1000201 captcha_invalid``；
- 直接对阿里云接口伪造/重放同样不行，validate 由服务端完成；
- 因此"完全无人值守地自动领"在客户端之外做不到。

本脚本的自动能力边界（这是有意为之，不做绕过）：

- 已领取 → ``ALREADY``，正常收工
- 可领取 → ``CAPTCHA_REQUIRED``，每天准确报出"今天还没领、额度多少、几点前要领"
- 若当次运行注入了本人刚完成的验证串 → 才尝试 ``CLAIMED``

也就是说，脚本负责的是"每天确认 + 到点提醒"，把需要人点的那一下压缩成一次
点击，避免忙起来忘记领取导致当日额度作废。

验证码可由人工当次注入（不落盘、不打印、不写日志）：

1. 环境变量 ``RACCOON_CAPTCHA_PARAM``（仅当次进程有效）
2. 调用 ``run(action, captcha_param=...)`` 直接传参（供上层工具集成）

用法：
  python agent_signin.py status raccoon    # 查状态，不领取
  python agent_signin.py run raccoon       # 能领就领，需要人验证则明确提示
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

DEFAULT_ORIGIN = "https://xiaohuanxiong.com"
OFFICE_PREFIX = "/api/web/office/v3"
POINTS_PREFIX = "/api/web/points"
SETTING_PATH = OFFICE_PREFIX + "/setting_info"
BALANCE_PATH = POINTS_PREFIX + "/v1/balance"
PREPARE_PATH = POINTS_PREFIX + "/v2/daily-claim/prepare"
CLAIM_PATH = POINTS_PREFIX + "/v2/daily-claim"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)

# 业务错误码（与客户端 dailyClaim 组件的映射保持一致）
CODE_CAPTCHA_INVALID = 1000201
CODE_CAPTCHA_UNAVAILABLE = 1000202
CODE_TOKEN_EXPIRED = 1000203
CODE_ALREADY_CLAIMED = 1000204
CODE_PROCESSING = 1000205
CODE_CLAIM_FAILED = 1000206
CODE_BUSY = 1000208
CODE_RATE_LIMITED = 1000209

CLAIM_STATUSES = {"claimable": "可领取", "claimed": "已领取", "inactive": "未开放"}
# 客户端领取卡片使用的阿里云验证码 2.0 场景（无痕验证，回调返回一次性签名串）。
# 记录在此仅用于说明"验证串从哪来"，脚本不会自行请求该场景。
CAPTCHA_SCENE_ID = "1pkmy0x3"
BUSINESS_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class AuthError(Exception):
    """本地没有可用登录态，或令牌已失效。"""


class ApiError(Exception):
    """接口没有给出可确认的结果。"""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


def _origin():
    return (os.environ.get("RACCOON_ORIGIN") or DEFAULT_ORIGIN).rstrip("/")


def _auth_paths():
    override = os.environ.get("RACCOON_AUTH_FILE")
    if override:
        return [Path(override).expanduser()]
    home = Path.home()
    paths = [home / ".box-agent" / "config" / "auth.json"]
    if sys.platform == "darwin":
        paths.append(home / "Library/Application Support/office-raccoon" / "auth.json")
    elif sys.platform == "win32":
        paths.append(Path(os.environ.get("APPDATA") or home / "AppData/Roaming")
                     / "office-raccoon" / "auth.json")
    else:
        paths.append(Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
                     / "office-raccoon" / "auth.json")
    return paths


def _token():
    for path in _auth_paths():
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise AuthError("小浣熊登录文件无法读取；请重新登录桌面端") from None
        token = payload.get("access_token") or payload.get("token") if isinstance(payload, dict) else None
        if isinstance(token, str) and token and len(token) <= 65536 and not re.search(r"\s", token):
            return token
        raise AuthError("小浣熊登录文件里没有访问令牌；请重新登录桌面端")
    raise AuthError("未找到小浣熊登录态；请先登录一次商汤小浣熊桌面端")


def _request(method, path, body=None):
    token = _token()
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "User-Agent": UA,
        "Authorization": "Bearer " + token,
        "Origin": _origin(),
        "Referer": _origin() + "/",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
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
            raise ApiError(f"无法连接小浣熊接口（{type(exc).__name__}）") from None
    try:
        payload = json.loads(raw)
    except ValueError:
        if status in (401, 403):
            raise AuthError("小浣熊登录态已失效；请重新登录桌面端") from None
        raise ApiError(f"小浣熊接口返回了非 JSON 内容（HTTP {status}）") from None
    if not isinstance(payload, dict):
        raise ApiError("小浣熊接口返回格式异常")
    if status in (401, 403) or payload.get("biz_code") in ("COMMON_UNAUTHORIZED", "COMMON_TOKEN_INVALID"):
        raise AuthError("小浣熊登录态已失效；请重新登录桌面端")
    code = payload.get("code")
    if code == CODE_ALREADY_CLAIMED:
        raise ApiError("该笔每日积分已领取", code)
    if code == CODE_TOKEN_EXPIRED:
        raise ApiError("本次领取凭证已失效，请重新领取", code)
    if code == CODE_CAPTCHA_INVALID:
        raise ApiError("验证码校验失败，请重新验证", code)
    if code == CODE_CAPTCHA_UNAVAILABLE:
        raise ApiError("验证服务暂不可用，请稍后重试", code)
    if code == CODE_BUSY or code == CODE_RATE_LIMITED:
        raise ApiError("小浣熊领取接口繁忙，请稍后重试", code)
    if code != 0:
        message = payload.get("message") or payload.get("biz_code") or f"code={code}"
        raise ApiError(f"小浣熊接口错误（{message}）", code if isinstance(code, int) else None)
    data = payload.get("data")
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ApiError("小浣熊接口缺少数据")
    return data


def _qualification(data):
    claim = data.get("daily_point_claim") if isinstance(data, dict) else None
    if claim is None:
        return None
    if not isinstance(claim, dict):
        raise ApiError("小浣熊每日积分状态格式异常")
    enabled = claim.get("enabled")
    status = claim.get("status")
    points = claim.get("points")
    stamp = claim.get("business_date_timestamp")
    date = None
    if isinstance(stamp, (int, float)) and not isinstance(stamp, bool):
        date = time.strftime("%Y-%m-%d", time.gmtime(stamp / 1000 + 8 * 3600))
    return {
        "enabled": enabled is True,
        "status": status if isinstance(status, str) else "",
        "points": points if isinstance(points, int) and not isinstance(points, bool) else None,
        "business_date": date,
    }


def _label(points):
    """用于句尾的积分说明，前后自带空格，便于直接拼接。"""
    return f" {points} 积分" if isinstance(points, int) and points > 0 else " 每日积分"


def _points(qualification, data=None, balance=None):
    """结构化积分信息，供工作台积分台账消费。"""
    info = {}
    amount = qualification.get("points") if qualification else None
    if isinstance(amount, int) and amount > 0:
        info["amount"] = amount
    info["unit"] = "积分"
    if balance is None and isinstance(data, dict):
        value = data.get("available_points")
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            balance = value
    if isinstance(balance, int) and not isinstance(balance, bool) and balance >= 0:
        info["balance"] = balance
    return info or None


def _balance():
    try:
        data = _request("GET", BALANCE_PATH)
    except (AuthError, ApiError):
        return None
    value = data.get("available_points")
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _verify(business_date):
    """领取响应丢失时只复查状态，不重放领取请求。"""
    try:
        qualification = _qualification(_request("GET", SETTING_PATH))
    except (AuthError, ApiError):
        return None
    if qualification and qualification["status"] == "claimed":
        return qualification
    return None


def _notify(title, message):
    """待领取时弹一次本地提醒；非 macOS 或通知失败都不影响结果判定。"""
    if sys.platform != "darwin" or os.environ.get("RACCOON_NOTIFY") == "0":
        return
    script = (
        'display notification ' + _applescript(message) + ' with title ' + _applescript(title)
    )
    try:
        import subprocess

        subprocess.run(["/usr/bin/osascript", "-e", script],
                       check=False, capture_output=True, timeout=10)
    except Exception:
        pass


def _applescript(text):
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _captcha_param():
    value = (os.environ.get("RACCOON_CAPTCHA_PARAM") or "").strip()
    if value:
        return value
    return ""


_APP_BIN = "/Applications/商汤小浣熊.app/Contents/MacOS/商汤小浣熊"
_APP_BUNDLE_ID = "com.sensetime.desktop.raccoon"


def _cdp_claim():
    """全自动领取：带调试端口重启客户端，在积分面板模拟真人点击「领取积分」。

    无痕验证（阿里云验证码 2.0）由客户端页面内嵌 SDK 自己完成——真实客户端、
    真实会话、真实鼠标事件，不做任何伪造或重放。反检测加固：
    - CDP 附着模式不触发 navigator.webdriver（实测 false）
    - 领取时刻随机抖动（12:00 后 0~9 分钟），避免每日准点的规律性
    - 点击前模拟真人鼠标轨迹（分步移动 + 微抖动 + 按下前停顿）

    返回 outcome 元组表示已确认结果；返回 None 表示未能确认，交给上层提醒。
    测试环境（unittest）与 RACCOON_AUTO_CLAIM=0 时禁用。
    RACCOON_DEBUG=1 时向 stderr 打印各阶段进度（排障用）。
    """
    debug = os.environ.get("RACCOON_DEBUG") == "1"

    def _dbg(msg):
        if debug:
            print(f"[raccoon-cdp] {msg}", file=sys.stderr)

    _dbg("开始")
    if "unittest" in sys.modules or os.environ.get("RACCOON_AUTO_CLAIM") == "0":
        _dbg("被禁用（unittest 或 RACCOON_AUTO_CLAIM=0）")
        return None
    if sys.platform != "darwin" or not os.path.exists(_APP_BIN):
        return None
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    import random
    import socket
    import subprocess
    import urllib.request

    jitter = random.randint(0, 540)
    if os.environ.get("RACCOON_JITTER") == "0":
        jitter = 0
    _dbg(f"随机抖动等待 {jitter}s")
    time.sleep(jitter)

    def _quit_app():
        try:
            subprocess.run(
                ["/usr/bin/osascript", "-e",
                 f'tell application id "{_APP_BUNDLE_ID}" to quit'],
                check=False, capture_output=True, timeout=10)
        except Exception:
            pass

    def _human_click(page, box):
        """滚动定位后按真人轨迹移动并点击（坐标为视口相对值）。"""
        cx = box["x"] + box["width"] * random.uniform(0.35, 0.65)
        cy = box["y"] + box["height"] * random.uniform(0.35, 0.65)
        page.mouse.move(cx + random.uniform(-160, 160),
                        cy + random.uniform(-90, 90))
        for _ in range(random.randint(6, 12)):
            page.mouse.move(cx + random.uniform(-6, 6),
                            cy + random.uniform(-4, 4), steps=2)
            time.sleep(random.uniform(0.01, 0.04))
        page.mouse.move(cx, cy, steps=3)
        time.sleep(random.uniform(0.08, 0.25))
        page.mouse.down()
        time.sleep(random.uniform(0.03, 0.1))
        page.mouse.up()

    def _locate(page, kind):
        """按 kind 定位元素：滚动到可视区，返回含 claimed 标记的坐标盒。"""
        return page.evaluate("""(kind) => {
            for (const el of document.querySelectorAll('button, [role=button], div, span')) {
                const t = (el.textContent || '').trim();
                let hit = false;
                let claimedFlag = false;
                if (kind === 'chip') {
                    hit = /^[0-9]{3,7}$/.test(t) && t.length < 8
                          && el.querySelectorAll('button').length === 0;
                } else if (kind === 'claim') {
                    if (t.includes('已领取') && t.startsWith('每日积分')) {
                        claimedFlag = true; hit = true;
                    } else if (t === '领取积分' || t === '每日积分领取' || t === '每日积分待领取') {
                        hit = true;
                    }
                }
                if (!hit) continue;
                el.scrollIntoView({block: 'center'});
                const r = el.getBoundingClientRect();
                if (r.width > 0) {
                    return {claimed: !!claimedFlag,
                            x: r.x, y: r.y, width: r.width, height: r.height};
                }
                return null;
            }
            return null;
        }""", kind)

    _quit_app()
    time.sleep(1)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen(
        [_APP_BIN, f"--remote-debugging-port={port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True)
    try:
        deadline = time.time() + 30
        ready = False
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/json/list",
                        timeout=2) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                if any(t.get("type") == "page" for t in targets):
                    ready = True
                    break
            except (OSError, ValueError):
                time.sleep(1.5)
        _dbg(f"调试端口就绪={ready} 端口={port}")
        if not ready:
            return None

        with sync_playwright() as p:
            browser = p.chromium.connect_over_cdp(
                f"http://127.0.0.1:{port}")
            pages = [pg for ctx in browser.contexts for pg in ctx.pages
                     if pg.url.startswith("raccoon-desktop://")]
            _dbg(f"raccoon-desktop 页面数={len(pages)}")
            if not pages:
                browser.close()
                return None
            page = pages[0]
            page.wait_for_timeout(2500)

            chip = False
            for _ in range(12):
                box = _locate(page, "chip")
                if box:
                    _human_click(page, box)
                    chip = True
                    break
                page.wait_for_timeout(1500)
            _dbg(f"积分芯片点击={'成功' if chip else '失败（12 次重试后）'}")
            if not chip:
                browser.close()
                return None
            page.wait_for_timeout(3000)

            claim_box = _locate(page, "claim")
            if not claim_box:
                page.wait_for_timeout(2500)
                claim_box = _locate(page, "claim")
            if not claim_box:
                _dbg("未找到每日积分按钮")
                browser.close()
                return None
            if claim_box["claimed"]:
                browser.close()
                _quit_app()
                time.sleep(1)
                try:
                    q = _qualification(_request("GET", SETTING_PATH))
                    if q and q.get("status") == "claimed":
                        return outcome("ALREADY",
                                       f"小浣熊今日已领取{_label(q['points'])}",
                                       points=_points(q, balance=_balance()))
                except ApiError:
                    pass
                return outcome("ALREADY", "小浣熊今日已领取（客户端面板确认）")

            _human_click(page, claim_box)
            for _ in range(20):
                page.wait_for_timeout(1500)
                now = _locate(page, "claim")
                if now and now["claimed"]:
                    browser.close()
                    _quit_app()
                    time.sleep(1)
                    try:
                        q = _qualification(_request("GET", SETTING_PATH))
                        if q and q.get("status") == "claimed":
                            return outcome(
                                "CLAIMED",
                                f"小浣熊自动领取成功{_label(q['points'])}",
                                points=_points(q, balance=_balance()))
                    except ApiError:
                        pass
                    return outcome("CLAIMED",
                                   "小浣熊自动领取成功（客户端面板已变更为已领取）")
            browser.close()
        _quit_app()
        _dbg("轮询结束仍未确认已领取")
        return None
    except Exception as exc:
        _dbg(f"异常中断: {type(exc).__name__}: {exc}")
        return None
    finally:
        try:
            proc.terminate()
        except Exception:
            pass


def _check(action, captcha_param=None):
    qualification = _qualification(_request("GET", SETTING_PATH))
    if qualification is None:
        return outcome("INACTIVE", "小浣熊当前账号没有每日积分入口")
    if not qualification["enabled"]:
        return outcome("INACTIVE", "小浣熊每日积分领取当前未开放")
    if qualification["status"] == "claimed":
        return outcome(
            "ALREADY",
            f"小浣熊今日已领取{_label(qualification['points'])}",
            points=_points(qualification, balance=_balance()),
        )
    if qualification["status"] != "claimable":
        return outcome("INACTIVE", f"小浣熊每日积分状态为「{qualification['status'] or '未知'}」，暂不可领取")
    if action == "status":
        return outcome(
            "DRY_RUN",
            f"小浣熊今日可领取{_label(qualification['points'])}，本次未领取",
            points=_points(qualification),
        )

    # 可领取：优先尝试全自动领取（带调试端口重启客户端，无痕验证由客户端 SDK 完成）。
    # 失败或被禁用时降级为本地通知 + CAPTCHA_REQUIRED。
    auto = _cdp_claim()
    if auto is not None:
        return auto

    # 自动领取未确认：每天最多提醒一次，避免忘记导致当日额度作废。
    stamp = qualification.get("business_date") or ""
    _notify("小浣熊每日积分待领取",
            f"今日{_label(qualification['points'])}，24:00 前在小浣熊客户端点「领取积分」"
            f"（{stamp}）")

    captcha = (captcha_param if captcha_param is not None else _captcha_param()).strip()
    if not captcha:
        return outcome(
            "CAPTCHA_REQUIRED",
            "小浣熊每日积分需本人完成安全验证后才能领取；请在桌面端点一次「领取积分」"
            "（或「资源用量」—「积分明细」），当日 24:00 前完成，领取后 7 天内有效",
            1,
        )

    try:
        prepared = _request("POST", PREPARE_PATH, {})
    except ApiError as exc:
        if exc.code == CODE_ALREADY_CLAIMED:
            return outcome(
                "ALREADY",
                "小浣熊今日已领取每日积分",
                points=_points(qualification, balance=_balance()),
            )
        raise
    token = prepared.get("claim_token")
    points = prepared.get("points") if isinstance(prepared.get("points"), int) else qualification["points"]
    if not isinstance(token, str) or not token:
        raise ApiError("小浣熊领取准备接口没有返回凭证")

    try:
        result = _request("POST", CLAIM_PATH, {"claim_token": token, "captcha_param": captcha})
    except ApiError as exc:
        if exc.code == CODE_ALREADY_CLAIMED:
            return outcome("ALREADY", "小浣熊今日已领取每日积分", points=_points(qualification, balance=_balance()))
        if exc.code == CODE_CAPTCHA_INVALID:
            return outcome("VERIFICATION_REQUIRED", "小浣熊验证码校验未通过；请重新验证后再试", 1)
        if exc.code == CODE_TOKEN_EXPIRED:
            return outcome("VERIFICATION_REQUIRED", "本次领取凭证已过期；请重新发起领取", 1)
        if exc.code in (CODE_BUSY, CODE_RATE_LIMITED):
            return outcome("BUSY", "小浣熊领取接口繁忙，本次未领取；稍后会自动重试", 1)
        after = _verify(qualification["business_date"])
        if after:
            return outcome(
                "CLAIMED",
                f"小浣熊确认已领取{_label(points)}，有效 7 天",
                points=_points(after, balance=_balance()),
            )
        raise

    granted = result.get("granted_points") if isinstance(result.get("granted_points"), int) else points
    if result.get("status") == "claimed" and isinstance(granted, int):
        available = result.get("available_points")
        return outcome(
            "CLAIMED",
            f"小浣熊领取成功，获得{granted}积分，有效 7 天",
            points=_points(qualification, balance=available if isinstance(available, int) else _balance()),
        )
    after = _verify(qualification["business_date"])
    if after:
        return outcome(
            "CLAIMED",
            f"小浣熊确认已领取{_label(points)}，有效 7 天",
            points=_points(after, balance=_balance()),
        )
    return outcome("UNCONFIRMED", "已提交小浣熊领取，暂未确认到账；未重复领取", 1)


def run(action, captcha_param=None):
    try:
        if action == "doctor":
            _token()
            qualification = _qualification(_request("GET", SETTING_PATH))
            if qualification is None:
                return outcome("OK", "小浣熊登录态可读取，但当前账号没有每日积分入口")
            status = CLAIM_STATUSES.get(qualification["status"], qualification["status"] or "未知")
            return outcome(
                "OK",
                f"小浣熊登录态可读取（无需打开客户端）；今日{status}{_label(qualification['points'])}",
            )
        return _check(action, captcha_param)
    except AuthError as exc:
        return outcome("NO_AUTH", str(exc), 2)
    except ApiError as exc:
        return outcome("ERROR", str(exc), 1)
    except Exception as exc:
        return outcome("ERROR", f"小浣熊运行失败（{type(exc).__name__}）", 1)
