"""门户代理入口分档限速（v1，进程内实现）。

按「Key 摘要 + 套餐档位」限制 RPM / TPM / TPD。滑动窗口与日计数器全部保存在
进程内数据结构，进程重启即清零——单机 v1 可接受，多副本 / 跨机部署请改用共享存储。

* RPM：一分钟内的请求数（入口即可判定，先到先得）。
* TPM：一分钟内累计 Token（输入 + 输出）。Token 在响应完成后才可知，因此采用
  「已累计用量达到上限即拒绝新请求」的硬顶语义：单个大请求可能越过上限，但
  紧接着的请求会被 429 拦截。
* TPD：UTC+8 自然日累计 Token，语义同 TPM（日界由 timeutil 统一换算）。
* 并发限制继续沿用网关现有字段，不在此重复实现。
"""

import collections
import threading
import time

from wbportal import plans, timeutil

WINDOW_SECONDS = 60.0

# 默认档位（严格、接近官方）；后台「限速与订阅」可整体开关并按档覆盖。
DEFAULT_TIERS = {
    "free": {"rpm": 3, "tpm": 50000, "tpd": 500000},
    "plus": {"rpm": 15, "tpm": 250000, "tpd": 5000000},
    "pro": {"rpm": 30, "tpm": 500000, "tpd": 15000000},
    "ultra": {"rpm": 80, "tpm": 1500000, "tpd": 60000000},
}


def _non_negative_int(value, fallback):
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        number = int(fallback)
    return max(0, number)


def enabled(cfg):
    """运行时总开关；缺省视为开启。"""
    section = (cfg or {}).get("rate_limit")
    if not isinstance(section, dict):
        return True
    value = section.get("enabled", True)
    if isinstance(value, str):
        return value.strip().lower() not in ("0", "false", "no", "off", "")
    return bool(value)


def limits_for(cfg, tier):
    """返回某档位当前生效的三档指标；未配置项回退 DEFAULT_TIERS。"""
    section = (cfg or {}).get("rate_limit")
    section = section if isinstance(section, dict) else {}
    tier = plans.normalize_plan_id(tier)
    sub = section.get(tier) if isinstance(section.get(tier), dict) else {}
    defaults = DEFAULT_TIERS.get(tier, DEFAULT_TIERS["free"])
    return {
        "rpm": _non_negative_int(sub.get("rpm"), defaults["rpm"]),
        "tpm": _non_negative_int(sub.get("tpm"), defaults["tpm"]),
        "tpd": _non_negative_int(sub.get("tpd"), defaults["tpd"]),
    }


def _seconds_until_utc8_midnight():
    _start, end = timeutil.day_bounds(timeutil.day_key())
    return max(1, int(end - time.time()) + 1)


class TierRateLimiter(object):
    """按 Key 摘要的三类滑动窗口 / 日计数器；全部在单把锁内原地更新。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._rpm = {}   # key -> deque[monotonic 时间戳]
        self._tpm = {}   # key -> deque[(monotonic 时间戳, token 数)]
        self._tpd = {}   # key -> {"day": 业务日, "tokens": 累计 token}

    def allow_rpm(self, key, limit):
        """请求入口计数；窗口内已满返回 (False, retry_after)。"""
        limit = _non_negative_int(limit, 0)
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        with self._lock:
            window = self._rpm.setdefault(key, collections.deque())
            while window and now - window[0] >= WINDOW_SECONDS:
                window.popleft()
            if len(window) >= limit:
                return False, max(1, int(WINDOW_SECONDS - (now - window[0])) + 1)
            window.append(now)
            return True, 0

    def allow_tokens(self, key, tpm, tpd):
        """入口校验已累计 TPM / TPD；任一超限返回 (False, retry_after)。"""
        tpm = _non_negative_int(tpm, 0)
        tpd = _non_negative_int(tpd, 0)
        if tpm <= 0 and tpd <= 0:
            return True, 0
        now = time.monotonic()
        today = timeutil.day_key()
        with self._lock:
            if tpm > 0:
                window = self._tpm.setdefault(key, collections.deque())
                while window and now - window[0][0] >= WINDOW_SECONDS:
                    window.popleft()
                total = sum(tokens for _stamp, tokens in window)
                if total >= tpm:
                    return False, max(1, int(WINDOW_SECONDS - (now - window[0][0])) + 1)
            if tpd > 0:
                day = self._tpd.setdefault(key, {"day": today, "tokens": 0})
                if day["day"] != today:
                    day["day"] = today
                    day["tokens"] = 0
                if day["tokens"] >= tpd:
                    return False, _seconds_until_utc8_midnight()
        return True, 0

    def record_tokens(self, key, tokens):
        """响应完成后把输入 + 输出 Token 记入 TPM 窗口与 TPD 日计数器。"""
        tokens = _non_negative_int(tokens, 0)
        if tokens <= 0:
            return
        now = time.monotonic()
        today = timeutil.day_key()
        with self._lock:
            window = self._tpm.setdefault(key, collections.deque())
            window.append((now, tokens))
            day = self._tpd.setdefault(key, {"day": today, "tokens": 0})
            if day["day"] != today:
                day["day"] = today
                day["tokens"] = 0
            day["tokens"] += tokens


_LIMITER = TierRateLimiter()


def check_entry(key, tier, limits):
    """代理入口三档检查；返回 (allowed, retry_after)。"""
    allowed, retry = _LIMITER.allow_rpm(key, limits.get("rpm", 0))
    if not allowed:
        return False, retry
    allowed, retry = _LIMITER.allow_tokens(key, limits.get("tpm", 0),
                                           limits.get("tpd", 0))
    if not allowed:
        return False, retry
    return True, 0


def record_tokens(key, tokens):
    """响应完成后记账；供 proxy.py 在最终成功响应后调用。"""
    _LIMITER.record_tokens(key, tokens)
