"""Shared result envelope for platform runners."""


def outcome(status, report, code=0, points=None):
    """points：结构化积分信息（amount/unit/expires_at/balance），供工作台积分台账消费。"""
    result = {"result": status, "report": report, "needs_attention": code != 0}
    if isinstance(points, dict):
        result["points"] = points
    return code, result
