"""套餐、模型默认权益和动态权重策略。

数据库是运行时权威来源；这里的常量只用于首次建库/迁移种子和配置校验。
"""

PLAN_ORDER = ("free", "plus", "pro", "ultra")
PLAN_AVERAGE_WEIGHT = {"free": 0.003186, "plus": 0.003186, "pro": 0.003186, "ultra": 0.003186}

# 对外计费单位为「积分」；数据库内部 standard_tokens 以千分之一积分为单位。
CREDIT_SCALE = 1000


def credits_from_units(value):
    """内部计量单位 → 对外积分；整数积分返回 int，小数最多保留 3 位。"""
    try:
        units = int(value or 0)
    except (TypeError, ValueError):
        return 0
    if units % CREDIT_SCALE == 0:
        return units // CREDIT_SCALE
    return round(units / CREDIT_SCALE, 3)


def units_from_credits(value):
    """对外积分 → 内部计量单位（四舍五入到 0.001 积分）。"""
    try:
        return int(round(float(value) * CREDIT_SCALE))
    except (TypeError, ValueError):
        return 0


PLAN_DEFAULTS = {
    "free": {
        "name": "Free",
        "monthly_tokens": 500 * CREDIT_SCALE,
        "daily_tokens": 0,
        "concurrency_limit": 1,
        "enabled": 1,
        "sort": 0,
    },
    "plus": {
        "name": "Plus",
        "monthly_tokens": 4500 * CREDIT_SCALE,
        "daily_tokens": 0,
        "concurrency_limit": 2,
        "enabled": 1,
        "sort": 1,
    },
    "pro": {
        "name": "Pro",
        "monthly_tokens": 10000 * CREDIT_SCALE,
        "daily_tokens": 0,
        "concurrency_limit": 4,
        "enabled": 1,
        "sort": 2,
    },
    "ultra": {
        "name": "Ultra",
        "monthly_tokens": 50000 * CREDIT_SCALE,
        "daily_tokens": 0,
        "concurrency_limit": 8,
        "enabled": 1,
        "sort": 3,
    },
}

MODEL_DEFAULTS = {
    # 生产模型 ID；weight 为回退权重（每千原始 Token 折算积分），
    # 实际计费优先使用 credit_rates.MODEL_RATES 的输入/缓存/输出单价。
    "hy4.1-flash": {
        "tier": "free", "weight": 0.0, "peak_multiplier": 1.0,
    },
    "hy4flash-free": {
        "tier": "free", "weight": 1.0, "peak_multiplier": 1.0,
    },
    "deepseek-v4.1-flash": {
        "tier": "plus", "weight": 0.003186, "peak_multiplier": 2.0,
    },
    "glm-5.3-flash": {
        "tier": "plus", "weight": 0.006394, "peak_multiplier": 1.0,
    },
    "hy4.1-flash-paid": {
        "tier": "plus", "weight": 0.008908, "peak_multiplier": 1.0,
    },
    "hy4std": {
        "tier": "plus", "weight": 0.026782, "peak_multiplier": 1.0,
    },
    "minimax-m3.1-flash": {
        "tier": "plus", "weight": 0.006394, "peak_multiplier": 1.0,
    },
    "mimo-v2.6-pro": {
        "tier": "plus", "weight": 0.003764, "peak_multiplier": 1.0,
    },
    "space-bunny": {
        "tier": "plus", "weight": 0.006394, "peak_multiplier": 1.0,
    },
    "step-5": {
        "tier": "plus", "weight": 0.028357, "peak_multiplier": 1.0,
    },
    "deepseek-v4-pro": {
        "tier": "pro", "weight": 0.015670, "peak_multiplier": 2.0,
    },
    "kimi-k3.1-pro": {
        "tier": "pro", "weight": 0.067931, "peak_multiplier": 1.0,
    },
    "kimi-k2.8-preview": {
        "tier": "pro", "weight": 0.033316, "peak_multiplier": 1.0,
    },
    "glm-5.2": {
        "tier": "pro", "weight": 0.004664, "peak_multiplier": 1.0,
    },
    "glm-5.3": {
        "tier": "pro", "weight": 0.041161, "peak_multiplier": 1.0,
    },
    "minimax-m4": {
        "tier": "ultra", "weight": 0.022796, "peak_multiplier": 1.0,
    },
    "qwen4-max": {
        "tier": "ultra", "weight": 0.032440, "peak_multiplier": 1.0,
    },
    "glm-5.4": {
        "tier": "ultra", "weight": 0.041161, "peak_multiplier": 1.0,
    },
    "minimax-m4-highspeed": {
        "tier": "ultra", "weight": 0.045599, "peak_multiplier": 1.0,
    },
    "kimi-k3.2-flash": {
        "tier": "ultra", "weight": 0.005744, "peak_multiplier": 1.0,
    },
    "kimi-k3-1": {
        "tier": "ultra", "weight": 0.099870, "peak_multiplier": 1.0,
    },
}

DEFAULT_WEIGHT_POLICY = {
    "peak_weekdays": [1, 2, 3, 4, 5],
    "peak_hours": [9, 10, 11, 14, 15, 16, 17],
    "pressure_multiplier": 1.0,
    "default_peak_multiplier": 1.0,
}


def normalize_plan_id(value):
    """内部统一使用 ultra，同时兼容历史输入 ultimate。"""
    plan = str(value or "free").strip().lower()
    return "ultra" if plan == "ultimate" else plan


def plan_rank(plan):
    try:
        return PLAN_ORDER.index(normalize_plan_id(plan))
    except ValueError:
        return 0


def is_peak(at, policy=None):
    policy = policy or DEFAULT_WEIGHT_POLICY
    local = time_gm8(at)
    weekdays = {int(day) - 1 for day in (policy.get("peak_weekdays") or [])}
    return int(local.tm_wday) in weekdays and \
        int(local.tm_hour) in set(policy.get("peak_hours") or [])


def time_gm8(at):
    import time
    return time.gmtime(float(at) + 8 * 3600)


def normalize_policy(raw):
    policy = dict(DEFAULT_WEIGHT_POLICY)
    if isinstance(raw, dict):
        for key in policy:
            if key in raw:
                policy[key] = raw[key]
    weekdays = set()
    for value in policy.get("peak_weekdays") or []:
        try:
            day = int(value)
        except (TypeError, ValueError):
            continue
        if not isinstance(value, bool) and 1 <= day <= 7:
            weekdays.add(day)
    policy["peak_weekdays"] = sorted(weekdays)
    hours = set()
    for value in policy.get("peak_hours") or []:
        try:
            hour = int(value)
        except (TypeError, ValueError):
            continue
        if not isinstance(value, bool) and 0 <= hour <= 23:
            hours.add(hour)
    policy["peak_hours"] = sorted(hours)
    for key, minimum, maximum in (("pressure_multiplier", 1.0, 5.0),
                                  ("default_peak_multiplier", 1.0, 5.0)):
        try:
            value = float(policy.get(key))
        except (TypeError, ValueError):
            value = DEFAULT_WEIGHT_POLICY[key]
        policy[key] = min(maximum, max(minimum, value))
    return policy
