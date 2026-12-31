"""统一周期归属：付费优先，Free 按 UTC+8 自然月填补空隙。

所有区间均为半开区间 ``[start_at, end_at)``。同一 UTC+8 月份被付费周期
分割时可能产生多个 Free ``PeriodSpan``，但它们共享同一个月份周期键。
"""

import calendar
import dataclasses
import json
import logging
import re
import time
from datetime import date
from typing import Optional


logger = logging.getLogger(__name__)


UTC8_SECONDS = 8 * 3600
DEFAULT_FREE_QUOTA = 50000000


@dataclasses.dataclass(frozen=True)
class PeriodSpan:
    key: str
    kind: str
    start_at: float
    end_at: float
    quota_tokens: int
    source_id: Optional[int]
    status: str


def effective_paid_end(period):
    """返回付费周期有效半开结束边界，取消不得延长原到期时间。"""
    end_at = float(period["end_at"])
    if period["status"] == "cancelled":
        updated_at = period["updated_at"] if "updated_at" in period.keys() else end_at
        end_at = min(end_at, float(updated_at))
    return end_at


def _month_bounds(at):
    local = time.gmtime(float(at) + UTC8_SECONDS)
    start = calendar.timegm((local.tm_year, local.tm_mon, 1, 0, 0, 0)) - UTC8_SECONDS
    return start, _next_month(start)


def _next_month(start):
    local = time.gmtime(start + UTC8_SECONDS)
    if local.tm_mon == 12:
        end = calendar.timegm((local.tm_year + 1, 1, 1, 0, 0, 0)) - UTC8_SECONDS
    else:
        end = calendar.timegm((local.tm_year, local.tm_mon + 1, 1, 0, 0, 0)) - UTC8_SECONDS
    return end


def _month_key(at):
    local = time.gmtime(float(at) + UTC8_SECONDS)
    return "free:%04d-%02d" % (local.tm_year, local.tm_mon)


def _default_free_quota(store):
    """Free 默认额度优先读取数据库套餐配置，缺失时回退内置常量。"""
    row = store.one("SELECT monthly_tokens FROM plans WHERE id='free'")
    if row is not None:
        try:
            return max(0, int(row["monthly_tokens"] or 0))
        except (TypeError, ValueError):
            pass
    return DEFAULT_FREE_QUOTA


def _day_bounds(day):
    if isinstance(day, date):
        text = day.isoformat()
    else:
        text = str(day).strip()
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        raise ValueError("无效的日期：%s" % text[:32])
    try:
        start = calendar.timegm(time.strptime(text, "%Y-%m-%d")) - UTC8_SECONDS
    except (ValueError, OverflowError) as exc:
        raise ValueError("无效的日期：%s" % text[:32]) from exc
    return start, start + 86400


def _usage_bounds(store, user_id):
    """用量日期也参与解析范围，确保取消后的精确事件能归入 Free。"""
    values = []
    row = store.one(
        """SELECT MIN(at) AS first_at, MAX(at) AS last_at
           FROM usage_events WHERE user_id=?""", (user_id,))
    if row is not None:
        values.extend(value for value in (row["first_at"], row["last_at"])
                      if value is not None)
    for table in ("usage_daily", "usage_legacy_only"):
        row = store.one(
            "SELECT MIN(day) AS first_day, MAX(day) AS last_day FROM %s WHERE user_id=?" % table,
            (user_id,))
        if row is not None:
            for column in ("first_day", "last_day"):
                if row[column]:
                    try:
                        values.append(_day_bounds(row[column])[0])
                    except ValueError:
                        logger.warning("period_resolver_invalid_day table=%s value=%r",
                                       table, str(row[column])[:32])
    return values


def _paid_spans(store, user_id):
    rows = store.query(
        "SELECT * FROM user_plan_periods WHERE user_id=? ORDER BY start_at, id",
        (user_id,))
    candidates = []
    for row in rows:
        start_at = float(row["start_at"])
        end_at = effective_paid_end(row)
        if end_at > start_at:
            candidates.append((row, start_at, end_at))
    spans = []
    for index, (row, start_at, end_at) in enumerate(candidates):
        next_start = candidates[index + 1][1] if index + 1 < len(candidates) else None
        if next_start is not None and end_at > next_start:
            target = "paid:%s" % row["id"]
            detail = json.dumps({
                "user_id": int(user_id),
                "period_id": int(row["id"]),
                "original_start_at": start_at,
                "original_end_at": end_at,
                "effective_end_at": next_start,
            }, ensure_ascii=False, sort_keys=True)
            # 单条 INSERT ... SELECT 在同一 SQLite 写语句内完成存在性检查与写入，
            # 避免重复解析和普通配额读取不断扩大审计表。
            store.execute(
                """INSERT INTO audit(
                       at, actor_id, actor_email, action, target, ip, detail)
                   SELECT ?, NULL, '', 'period_span_overlap_truncated', ?, '', ?
                   WHERE NOT EXISTS (
                       SELECT 1 FROM audit
                       WHERE action='period_span_overlap_truncated'
                         AND target=? AND detail=?)""",
                (time.time(), target, detail, target, detail))
            end_at = next_start
        if end_at <= start_at:
            continue
        spans.append(PeriodSpan(
            key="paid:%s" % row["id"], kind="paid",
            start_at=start_at, end_at=end_at,
            quota_tokens=int(row["quota_tokens"]), source_id=int(row["id"]),
            status=str(row["status"])))
    return spans


def _free_spans(store, user_id, paid_spans, lower_at, upper_at):
    snapshots = {
        row["period_key"]: int(row["quota_tokens"])
        for row in store.query(
            "SELECT period_key, quota_tokens FROM entitlement_quota_periods WHERE user_id=?",
            (user_id,))
    }
    default_quota = _default_free_quota(store)
    spans = []
    month_start, month_end = _month_bounds(lower_at)
    while month_start <= upper_at:
        cursor = month_start
        for paid in paid_spans:
            if paid.end_at <= cursor:
                continue
            if paid.start_at >= month_end:
                break
            if paid.start_at > cursor:
                spans.append(PeriodSpan(
                    key=_month_key(cursor),
                    kind="free", start_at=cursor,
                    end_at=min(paid.start_at, month_end),
                    quota_tokens=snapshots.get(
                        _month_key(cursor), default_quota),
                    source_id=None, status="free"))
            cursor = max(cursor, min(paid.end_at, month_end))
            if cursor >= month_end:
                break
        if cursor < month_end:
            key = _month_key(cursor)
            spans.append(PeriodSpan(
                key=key, kind="free", start_at=cursor, end_at=month_end,
                quota_tokens=snapshots.get(key, default_quota),
                source_id=None, status="free"))
        month_start, month_end = month_end, _next_month(month_end)
    return spans


def resolve_spans(store, user_id):
    """解析用户不重叠的付费/Free 区间，并截断异常重叠付费周期。"""
    paid_spans = _paid_spans(store, user_id)
    now = time.time()
    bounds = _usage_bounds(store, user_id) + [now]
    bounds.extend(span.start_at for span in paid_spans)
    bounds.extend(span.end_at for span in paid_spans)
    lower_at, upper_at = min(bounds), max(bounds)
    free_spans = _free_spans(store, user_id, paid_spans, lower_at, upper_at)
    return sorted(paid_spans + free_spans,
                  key=lambda span: (span.start_at, span.kind != "paid", span.end_at))


def span_for_time(spans, at):
    """返回包含 ``at`` 的唯一周期；不覆盖时抛出 ``ValueError``。"""
    at = float(at)
    for span in spans:
        if span.start_at <= at < span.end_at:
            return span
    raise ValueError("时间 %s 不属于任何周期" % at)


def span_for_legacy_day(spans, day):
    """仅当 UTC+8 完整自然日被某一周期完整包含时返回该周期。"""
    try:
        day_start, day_end = _day_bounds(day)
    except ValueError:
        logger.warning("period_resolver_invalid_legacy_day value=%r", str(day)[:32])
        return None
    for span in spans:
        if span.start_at <= day_start and day_end <= span.end_at:
            return span
    return None


def period_key_for_at(spans, at):
    return span_for_time(spans, at).key
