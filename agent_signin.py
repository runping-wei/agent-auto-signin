"""统一运行各平台的每日签到。"""
import argparse
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import json
import sys


PLATFORMS = ("workbuddy", "doubao", "qoder-cn", "dumate", "qwenwork",
             "wps-lingxi", "trae-cn", "qoder-global", "workbuddy-global",
             "minimax", "autoclaw", "loomy", "raccoon")
LOGIN_PLATFORMS = ("qwenwork", "minimax")


def supported_platforms(host=None):
    host = sys.platform if host is None else host
    if host == "darwin":
        return PLATFORMS
    if host == "win32":
        return ("workbuddy", "doubao", "qoder-cn", "qwenwork", "qoder-global",
                "minimax", "loomy", "raccoon")
    if host.startswith("linux"):
        return ("workbuddy", "qwenwork", "minimax", "raccoon")
    return ()


def platform_supported(platform):
    return platform in supported_platforms() or (
        sys.platform.startswith("linux") and platform == "qoder-cn"
    )


def _invoke(platform, action):
    if platform == "workbuddy":
        import signin

        return signin._run({"run": "daily", "status": "preview", "doctor": "doctor"}[action])
    if platform == "qoder-cn":
        import qoder_signin

        return qoder_signin.main({"run": ["auto"], "status": ["auto", "--dry-run"],
                                 "doctor": ["doctor"]}[action])

    if platform == "doubao":
        import doubao_signin

        return doubao_signin.main(action)
    from results import outcome

    if platform == "dumate":
        import dumate_signin

        code, result = dumate_signin.run(action)
    elif platform == "wps-lingxi":
        import wps_lingxi_signin

        code, result = wps_lingxi_signin.run(action)
    elif platform == "trae-cn":
        import trae_cn_signin

        code, result = trae_cn_signin.run(action)
    elif platform == "qoder-global":
        import qoder_global_signin

        code, result = qoder_global_signin.run(action)
    elif platform == "qwenwork":
        import qwenwork_signin

        code, result = qwenwork_signin.run(action)
    elif platform == "workbuddy-global":
        roots = (Path("/Applications"), Path.home() / "Applications")
        installed = any((root / name).is_dir() for root in roots
                        for name in ("WorkBuddy Global.app", "WorkBuddy AI.app"))
        if installed:
            code, result = outcome("ACTIVITY_REQUIRED",
                                   "当天需在国际版客户端发起至少一条对话，奖励次日发放")
        else:
            code, result = outcome("NOT_INSTALLED", "未找到 WorkBuddy 国际版客户端", 2)
    elif platform == "minimax":
        import minimax_signin

        code, result = minimax_signin.run(action)
    elif platform == "autoclaw":
        import autoclaw_signin

        code, result = autoclaw_signin.run(action)
    elif platform == "loomy":
        import loomy_signin

        code, result = loomy_signin.run(action)
    elif platform == "raccoon":
        import raccoon_signin

        code, result = raccoon_signin.run(action)
    else:
        code, result = outcome("UNSUPPORTED", "此平台尚未适配当前系统", 2)
    print(json.dumps(result, ensure_ascii=False))
    return code


def _run_one(platform, action):
    captured = StringIO()
    try:
        with redirect_stdout(captured):
            code = _invoke(platform, action)
        result = json.loads(captured.getvalue())
        if not isinstance(result, dict) or not isinstance(result.get("result"), str):
            raise ValueError("missing result")
    except Exception as exc:
        code, result = 2, {"result": "ERROR", "report": f"运行失败（{type(exc).__name__}）"}

    normalized = {
        "platform": platform,
        "result": result["result"],
        "report": result.get("report", ""),
        "needs_attention": bool(code or result.get("needs_attention")),
    }
    if isinstance(result.get("points"), dict):
        normalized["points"] = result["points"]
    return code, normalized


def main(argv=None):
    parser = argparse.ArgumentParser(description="在本机查询或领取 Agent 每日签到奖励")
    parser.add_argument("action", choices=("status", "run", "doctor", "login"),
                        help="status 查状态；run 执行领取；doctor 检查环境；login 配置网页登录")
    parser.add_argument("platforms", nargs="+", choices=(*PLATFORMS, "all"))
    args = parser.parse_args(argv)
    if "all" in args.platforms and args.platforms != ["all"]:
        parser.error("all 不能和单个平台一起使用")

    if args.action == "login":
        if len(args.platforms) != 1 or args.platforms[0] not in LOGIN_PLATFORMS:
            parser.error(f"login 仅适用于 {'、'.join(LOGIN_PLATFORMS)}")
        if args.platforms[0] == "qwenwork":
            import qwenwork_signin

            code, result = qwenwork_signin.run("login")
        else:
            import minimax_signin

            try:
                minimax_signin.login()
            except minimax_signin.AuthError as exc:
                code, result = minimax_signin.outcome("NO_AUTH", str(exc), 2)
            except minimax_signin.ApiError as exc:
                code, result = minimax_signin.outcome("ERROR", str(exc), 1)
            else:
                code, result = minimax_signin.outcome("OK", "MiniMax 登录态已保存")
        print(json.dumps({"platform": args.platforms[0], **result}, ensure_ascii=False))
        return code

    platforms = supported_platforms() if args.platforms == ["all"] else dict.fromkeys(args.platforms)
    if not platforms:
        parser.error("当前系统没有可运行的平台")
    codes = []
    for platform in platforms:
        if not platform_supported(platform):
            code, result = 2, {"platform": platform, "result": "UNSUPPORTED",
                               "report": "此平台的自动领取尚未适配当前系统",
                               "needs_attention": True}
        else:
            code, result = _run_one(platform, args.action)
        print(json.dumps(result, ensure_ascii=False), flush=True)
        codes.append(code or int(result["needs_attention"]))
    return max(codes)


if __name__ == "__main__":
    raise SystemExit(main())
