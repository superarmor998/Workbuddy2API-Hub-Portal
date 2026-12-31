"""统一业务时间基准：固定 UTC+8，与部署容器 TZ 或宿主机时区无关。"""

import calendar
import time

UTC8_OFFSET_SECONDS = 8 * 3600


def _shifted_gmtime(when=None):
    stamp = time.time() if when is None else float(when)
    return time.gmtime(stamp + UTC8_OFFSET_SECONDS)


def day_key(when=None):
    """Unix 时间戳 => UTC+8 业务日 YYYY-MM-DD。"""
    return time.strftime("%Y-%m-%d", _shifted_gmtime(when))


def month_key(when=None):
    """Unix 时间戳 => UTC+8 业务月 YYYY-MM。"""
    return time.strftime("%Y-%m", _shifted_gmtime(when))


def month_bounds(when=None):
    """返回当前 UTC+8 业务月的 (月初 YYYY-MM-DD, 当日 YYYY-MM-DD)。"""
    tm = _shifted_gmtime(when)
    first = "%04d-%02d-01" % (tm.tm_year, tm.tm_mon)
    return first, time.strftime("%Y-%m-%d", tm)


def day_bounds(day):
    """业务日字符串 YYYY-MM-DD => (start_at, end_at) Unix 时间戳（UTC+8 日界）。"""
    tm = time.strptime(str(day), "%Y-%m-%d")
    start = calendar.timegm(tm) - UTC8_OFFSET_SECONDS
    return start, start + 86400


def days_ago_day_key(days, when=None):
    """UTC+8 当前业务日往前 days 天（0 = 今天）的 YYYY-MM-DD。"""
    base = time.time() if when is None else float(when)
    return day_key(base - int(days) * 86400)
