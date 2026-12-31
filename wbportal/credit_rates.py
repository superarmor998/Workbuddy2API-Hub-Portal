"""官方积分单价与门户内部计量换算。

门户内部 ``standard_tokens`` 以千分之一积分为单位（1 积分 = 1000 内部单位），
用于保留小请求的小数积分精度；对外展示时统一除以 ``CREDIT_SCALE``。

模型单价为每 1,000,000 Token 消耗的官方积分（credits/M）：
- ``input``：未命中缓存的输入 Token
- ``cache``：命中缓存的输入 Token
- ``output``：输出 Token

高峰倍率按官方规则单独作用于上述三项；未收录模型回退到 models.weight
（每千原始 Token 折算积分）。
"""

CREDIT_SCALE = 1000

# 生产参考流量结构（缓存命中占输入约 94.45%），仅用于模型默认权重回退。
REFERENCE_MIX = (0.0510, 0.9445, 0.0045)

MODEL_RATES = {
    "deepseek-v4.1-flash": {
        "input": 36.29, "cache": 0.72, "output": 145.60, "peak_multiplier": 2.0,
    },
    "kimi-k3.1-pro": {
        "input": 400.96, "cache": 40.28, "output": 2097.17, "peak_multiplier": 1.0,
    },
    "deepseek-v4-pro": {
        "input": 163.27, "cache": 5.44, "output": 490.05, "peak_multiplier": 2.0,
    },
    "minimax-m4-highspeed": {
        "input": 362.86, "cache": 21.77, "output": 1451.49, "peak_multiplier": 1.0,
    },
    "kimi-k3.2-flash": {
        "input": 65.31, "cache": 1.31, "output": 261.28, "peak_multiplier": 1.0,
    },
    "glm-5.3-flash": {
        "input": 18.94, "cache": 5.44, "output": 64.39, "peak_multiplier": 1.0,
    },
    "qwen4-max": {
        "input": 290.29, "cache": 14.52, "output": 871.39, "peak_multiplier": 1.0,
    },
    "minimax-m4": {
        "input": 181.43, "cache": 10.89, "output": 723.91, "peak_multiplier": 1.0,
    },
    "glm-5.3": {
        "input": 261.10, "cache": 26.11, "output": 707.46, "peak_multiplier": 1.0,
    },
    "glm-5.4": {
        "input": 261.10, "cache": 26.11, "output": 707.46, "peak_multiplier": 1.0,
    },
    "step-5": {
        "input": 180.37, "cache": 18.04, "output": 470.98, "peak_multiplier": 1.0,
    },
    "hy4std": {
        "input": 172.66, "cache": 17.27, "output": 370.01, "peak_multiplier": 1.0,
    },
    "kimi-k2.8-preview": {
        "input": 202.91, "cache": 20.29, "output": 845.18, "peak_multiplier": 1.0,
    },
    "hy4.1-flash-paid": {
        "input": 59.18, "cache": 5.92, "output": 66.28, "peak_multiplier": 1.0,
    },
    "glm-5.2": {
        "input": 15.74, "cache": 1.57, "output": 528.59, "peak_multiplier": 1.0,
    },
    "mimo-v2.6-pro": {
        "input": 42.89, "cache": 0.85, "output": 172.05, "peak_multiplier": 1.0,
    },
    "minimax-m3.1-flash": {
        "input": 18.94, "cache": 5.44, "output": 64.39, "peak_multiplier": 1.0,
    },
    "space-bunny": {
        "input": 18.94, "cache": 5.44, "output": 64.39, "peak_multiplier": 1.0,
    },
    "kimi-k3-1": {
        "input": 591.0, "cache": 59.1, "output": 3091.0, "peak_multiplier": 1.0,
    },
    "hy4.1-flash": {
        "input": 0.0, "cache": 0.0, "output": 0.0, "peak_multiplier": 1.0,
    },
}


def rates_for(model_id):
    rates = MODEL_RATES.get(str(model_id or ""))
    return dict(rates) if rates is not None else None


def reference_credits_per_million(model_id):
    """按生产参考流量结构折算每百万原始 Token 的积分。"""
    rates = MODEL_RATES.get(str(model_id or ""))
    if rates is None:
        return None
    uncached, cached, output = REFERENCE_MIX
    return (float(rates["input"]) * uncached +
            float(rates["cache"]) * cached +
            float(rates["output"]) * output)


def reference_weight(model_id):
    """回退权重：每 1 原始 Token 折算的内部单位（千分之一积分）。"""
    rate = reference_credits_per_million(model_id)
    if rate is None:
        return None
    return rate / CREDIT_SCALE


def compute_standard_tokens(model_id, prompt_tokens, completion_tokens,
                            cache_read_tokens, multiplier=1.0):
    """按官方积分单价计算内部计量单位；未知模型返回 None 由调用方回退。"""
    rates = MODEL_RATES.get(str(model_id or ""))
    if rates is None:
        return None
    prompt = max(0, int(prompt_tokens or 0))
    completion = max(0, int(completion_tokens or 0))
    cache_read = max(0, int(cache_read_tokens or 0))
    cached = min(cache_read, prompt)
    uncached = max(0, prompt - cached)
    credits = (uncached * float(rates["input"]) +
               cached * float(rates["cache"]) +
               completion * float(rates["output"])) / 1_000_000.0
    try:
        multiplier = float(multiplier)
    except (TypeError, ValueError):
        multiplier = 1.0
    if not multiplier >= 0:
        multiplier = 1.0
    return int(round(credits * multiplier * CREDIT_SCALE))
