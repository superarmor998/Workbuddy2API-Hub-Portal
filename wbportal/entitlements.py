"""付费周期、升降级折算与三类余额账本。

金额恒为整数分，时间为 Unix 秒。``period_key`` 使用 ``paid:<period_id>``
或 Free 自然月 ``free:<YYYY-MM>``（UTC+8），供 Task 7 的配额同步直接调用。
所有状态变更都在 ``BEGIN IMMEDIATE`` 事务内重读并提交。
"""

import calendar
import json
import re
import time

import wbportal.entitlement_events as entitlement_events
import wbportal.entitlement_reducer as entitlement_reducer
import wbportal.payment_catalog as catalog
import wbportal.period_resolver as period_resolver
import wbportal.plans as plans


def _now(at):
    return int(time.time() if at is None else float(at))


def _plan(store, plan_id):
    row = store.one("SELECT * FROM plans WHERE id=?", (plan_id,))
    if row is not None:
        return dict(row)
    if plan_id in plans.PLAN_DEFAULTS:
        return dict(plans.PLAN_DEFAULTS[plan_id], id=plan_id)
    raise ValueError("无效的套餐标识")


def _free_plan(store):
    """Free 套餐默认额度/并发统一读取数据库配置。"""
    return catalog.free_plan(store)


def _free_quota(store):
    return int(_free_plan(store).get("monthly_tokens") or 0)


def _month(at):
    return time.strftime("%Y-%m", time.gmtime(_now(at) + 8 * 3600))


def _free_period_key(at):
    return "free:" + _month(at)


SUB_PERIOD_SECONDS = 30 * 86400


def _sub_count(period_row):
    """月度账期数量 = floor(总秒数/30天)，至少 1；365 天为 12 个账期，末账期覆盖余下天数。"""
    total = max(0.0, float(period_row["end_at"]) - float(period_row["start_at"]))
    return max(1, int(total // SUB_PERIOD_SECONDS))


def _sub_span(period_row, k):
    k = int(k)
    count = _sub_count(period_row)
    if k < 0 or k >= count:
        raise ValueError("无效的用量周期")
    start = float(period_row["start_at"]) + k * SUB_PERIOD_SECONDS
    end = float(period_row["end_at"]) if k == count - 1 else min(
        float(period_row["end_at"]), start + SUB_PERIOD_SECONDS)
    key = "paid:%s:sub:%d" % (period_row["id"], k)
    return period_resolver.PeriodSpan(
        key=key, kind="paid", start_at=start, end_at=end,
        quota_tokens=int(period_row["quota_tokens"]), source_id=int(period_row["id"]),
        status=str(period_row["status"]))


def _sub_key_for_time(period_row, at):
    k = max(0, int((float(at) - float(period_row["start_at"])) // SUB_PERIOD_SECONDS))
    k = min(k, _sub_count(period_row) - 1)
    return "paid:%s:sub:%d" % (period_row["id"], k)


def _span_for_key(store, user_id, period_key):
    """返回目标周期；支持 paid:<id>、30 天子键 paid:<id>:sub:<k> 与 Free 月键。"""
    period_key = str(period_key or "")
    sub_match = re.fullmatch(r"paid:([1-9][0-9]*):sub:([0-9]+)", period_key)
    if sub_match:
        row = store.one("SELECT * FROM user_plan_periods WHERE id=? AND user_id=?",
                        (int(sub_match.group(1)), int(user_id)))
        if row is None:
            raise ValueError("无效的用量周期")
        span = _sub_span(row, int(sub_match.group(2)))
        if span.end_at <= span.start_at:
            raise ValueError("无效的用量周期")
        return span
    spans = period_resolver.resolve_spans(store, user_id)
    if period_key.startswith("paid:"):
        for span in spans:
            if span.key == period_key:
                return span
        raise ValueError("无效的用量周期")
    if not re.fullmatch(r"free:[0-9]{4}-(0[1-9]|1[0-2])", period_key):
        raise ValueError("无效的用量周期")
    year, month = (int(part) for part in period_key[5:].split("-"))
    month_start = calendar.timegm((year, month, 1, 0, 0, 0)) - 8 * 3600
    start_at, end_at = period_resolver._month_bounds(month_start)
    quota = int(store.value(
        "SELECT quota_tokens FROM entitlement_quota_periods WHERE user_id=? AND period_key=?",
        (user_id, period_key), default=_free_quota(store)))
    return period_resolver.PeriodSpan(
        key=period_key, kind="free", start_at=start_at, end_at=end_at,
        quota_tokens=quota, source_id=None, status="free")


def _set_user_plan(store, user_id, plan_id, quota, concurrency, at):
    store.execute(
        """UPDATE users SET plan=?, quota_monthly_tokens=?, concurrency_limit=?,
                              updated_at=? WHERE id=?""",
        (plan_id, quota, concurrency, at, user_id))


def _grant(store, user_id, period_id, quota, at, event_key=None):
    key = event_key or ("period:%s" % period_id)
    existing = store.one(
        """SELECT 1 FROM entitlement_usage
           WHERE user_id=? AND bucket='plan' AND source='plan_grant' AND source_event_key=?""",
        (user_id, key))
    if existing is not None:
        return
    store.execute(
        """INSERT INTO entitlement_usage(user_id, period_id, usage_month, bucket,
                                          tokens, source, source_event_key, created_at)
           VALUES(?, NULL, '', 'plan', ?, 'plan_grant', ?, ?)""",
        (user_id, quota, key, at))


def _active_period(store, user_id):
    return store.one(
        "SELECT * FROM user_plan_periods WHERE user_id=? AND status='active' ORDER BY id DESC LIMIT 1",
        (user_id,))


def _period_by_id(store, user_id, period_id):
    return store.one(
        "SELECT * FROM user_plan_periods WHERE id=? AND user_id=?", (period_id, user_id))


def ensure_free_quota_period(store, user_id, quota, at=None):
    """首次使用当前 Free 月时冻结用户额度；历史月份不凭空创建快照。"""
    span = _span_for_key(store, user_id, _free_period_key(at))
    now = _now(at)
    store.execute(
        """INSERT OR IGNORE INTO entitlement_quota_periods(
               user_id, period_key, quota_tokens, start_at, end_at, created_at, updated_at)
           VALUES(?,?,?,?,?,?,?)""",
        (user_id, span.key, int(quota), span.start_at, span.end_at, now, now))
    return dict(store.one(
        "SELECT * FROM entitlement_quota_periods WHERE user_id=? AND period_key=?",
        (user_id, span.key)))


def update_free_quota_period(store, user_id, quota, at=None):
    """管理员改额度或到期回 Free 时，显式更新当前自然月快照。"""
    span = _span_for_key(store, user_id, _free_period_key(at))
    now = _now(at)
    store.execute(
        """INSERT INTO entitlement_quota_periods(
               user_id, period_key, quota_tokens, start_at, end_at, created_at, updated_at)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(user_id, period_key) DO UPDATE SET
               quota_tokens=excluded.quota_tokens, start_at=excluded.start_at,
               end_at=excluded.end_at, updated_at=excluded.updated_at""",
        (user_id, span.key, int(quota), span.start_at, span.end_at, now, now))
    return dict(store.one(
        "SELECT * FROM entitlement_quota_periods WHERE user_id=? AND period_key=?",
        (user_id, span.key)))


def _ensure_bonus_replay_state(store, user_id):
    # started_at 取当前最小事件时间之前的下界，避免把 started_at 之前刚写入但尚未纳入 opening 的
    # bonus_ledger 正数记录过滤掉；首次冻结 opening 取 0，让全部 bonus_ledger 都作为 lot 参与重放。
    earliest = store.value(
        "SELECT MIN(created_at) FROM bonus_ledger WHERE user_id=?", (user_id,), None)
    started = (float(earliest) - 1) if earliest is not None else _now(None)
    store.execute(
        """INSERT OR IGNORE INTO bonus_replay_state(user_id, opening_tokens, started_at)
           VALUES(?, 0, ?)""",
        (user_id, started))
    store.execute(
        """UPDATE bonus_replay_state SET opening_expires_at = (
               SELECT bl.expires_at FROM bonus_ledger bl
               WHERE bl.user_id=bonus_replay_state.user_id AND bl.amount>0
                 AND bl.expires_at IS NOT NULL AND bl.created_at<=bonus_replay_state.started_at
               ORDER BY bl.id DESC LIMIT 1)
           WHERE user_id=? AND opening_tokens>0 AND opening_expires_at IS NULL""",
        (user_id,))


def _context(store, user_id, period_key, at=None):
    """解析用量所属周期；支持 30 天子账期键与 paid:<id> 主键兼容。"""
    period_key = str(period_key or "")
    match = re.fullmatch(r"paid:([1-9][0-9]*)(?::sub:([0-9]+))?", period_key)
    if match:
        span = _span_for_key(store, user_id, period_key)
        period = _period_by_id(store, user_id, int(match.group(1)))
        if period is None:
            raise ValueError("无效的用量周期")
        key = span.key if match.group(2) is not None else period_key
        return key, dict(period), int(span.quota_tokens), int(period["id"])
    if re.fullmatch(r"free:[0-9]{4}-(0[1-9]|1[0-2])", period_key):
        if period_key == _free_period_key(at):
            user = store.user_by_id(user_id)
            if user is not None and str(user.get("plan") or "free") == "free":
                ensure_free_quota_period(
                    store, user_id, int(user["quota_monthly_tokens"] or 0), at=at)
        span = _span_for_key(store, user_id, period_key)
        return period_key, None, int(span.quota_tokens), None
    raise ValueError("无效的用量周期")


def current_period(store, user_id, at=None):
    """返回半开区间 [start_at, end_at) 内 active 的付费周期字典。"""
    row = store.one(
        """SELECT * FROM user_plan_periods
           WHERE user_id=? AND status='active' AND start_at<=? AND end_at>?
           ORDER BY id DESC LIMIT 1""", (user_id, _now(at), _now(at)))
    return dict(row) if row is not None else None


def remaining_value_cents(store, user_id, at=None):
    """剩余价值 = (实付 + 带入抵扣) * 剩余秒数 // 周期总秒数。"""
    period = current_period(store, user_id, at=at)
    if period is None:
        return 0
    now = _now(at)
    total_seconds = int(period["end_at"]) - int(period["start_at"])
    remaining_seconds = min(total_seconds, max(0, int(period["end_at"]) - now)) if total_seconds > 0 else 0
    if total_seconds <= 0 or remaining_seconds == 0:
        return 0
    total_value = int(period["paid_amount_cents"]) + int(period["credited_amount_cents"])
    return total_value * remaining_seconds // total_seconds


def _delivery_result(store, order):
    period = store.one("SELECT * FROM user_plan_periods WHERE source_order_id=? ORDER BY id LIMIT 1",
                       (order["id"],))
    return {
        "order": store.one("SELECT * FROM payment_orders WHERE id=?", (order["id"],)),
        "period": dict(period) if period is not None else None,
        "addon": store.one("SELECT * FROM addon_purchases WHERE order_id=?", (order["id"],)),
        "already_delivered": True,
    }


def deliver_order(store, order, at=None):
    """原子、幂等交付订单；零元 pending 订单可直接交付，其余须已支付。"""
    now = _now(at)
    with store.transaction():
        order = store.one("SELECT * FROM payment_orders WHERE id=?", (order["id"],))
        if order is None:
            raise ValueError("订单不存在")
        if order["delivered_at"] is not None or order["status"] == "delivered":
            return _delivery_result(store, order)
        if order["status"] not in ("pending", "paid") or (
                order["status"] != "paid" and int(order["amount_cents"]) != 0):
            raise ValueError("订单尚未支付或状态不可交付")
        user = store.user_by_id(order["user_id"])
        if user is None:
            raise ValueError("用户不存在")
        snapshot = json.loads(order["snapshot_json"] or "{}")
        if order["product_type"] == "addon":
            tokens = int(snapshot["tokens"])
            active = current_period(store, user["id"], at=now)
            purchase_period = "paid:%s" % active["id"] if active is not None else "free:%s" % _month(now)
            purchase_snapshots = _usage_snapshots(store, user["id"])
            snapshot["usage_at_purchase"] = sum(row["total"] for row in purchase_snapshots.values())
            snapshot["usage_period_key_at_purchase"] = purchase_period
            snapshot["purchase_period_usage"] = int(purchase_snapshots.get(purchase_period, {}).get("total", 0))
            store.execute("UPDATE payment_orders SET snapshot_json=? WHERE id=?",
                          (json.dumps(snapshot, ensure_ascii=False), order["id"]))
            balance = store.one("SELECT * FROM addon_balances WHERE user_id=?", (user["id"],))
            month = _month(now)
            purchased = int(balance["month_purchased_tokens"]) if balance and balance["purchase_month"] == month else 0
            pending = catalog.month_addon_pending(
                store, user, at=now, exclude_order_id=order["id"], before_order=order)
            quota_limit = catalog.addon_cap_quota(store, user, at=now)
            if quota_limit > 0 and purchased + pending + tokens > quota_limit:
                raise ValueError("超出当前套餐月积分购买上限（免费版每月最高 2000 积分，付费版不超过当前套餐月积分）")
            cursor = store.execute(
                """INSERT INTO addon_purchases(purchase_no, order_id, user_id, tokens,
                                                amount_cents, remaining_tokens, created_at, updated_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
                ("ADDON-%s" % order["id"], order["id"], user["id"], tokens,
                 order["amount_cents"], tokens, now, now))
            purchase_id = cursor.lastrowid
            if balance is None:
                store.execute(
                    """INSERT INTO addon_balances(user_id, balance_tokens, purchase_month,
                                                   month_purchased_tokens, version, created_at, updated_at)
                       VALUES(?, ?, ?, ?, 1, ?, ?)""",
                    (user["id"], tokens, month, tokens, now, now))
            else:
                store.execute(
                    """UPDATE addon_balances SET balance_tokens=balance_tokens+?,
                           purchase_month=?, month_purchased_tokens=?, version=version+1,
                           updated_at=? WHERE user_id=?""",
                    (tokens, month, purchased + tokens, now, user["id"]))
            store.execute(
                """INSERT INTO addon_ledger(event_key, user_id, purchase_id, order_id,
                                             event_type, tokens, balance_after, created_at)
                   VALUES(?, ?, ?, ?, 'purchase', ?, ?, ?)""",
                ("purchase:%s" % order["id"], user["id"], purchase_id, order["id"],
                 tokens, int(store.value("SELECT balance_tokens FROM addon_balances WHERE user_id=?",
                                         (user["id"],))), now))
            period = None
        else:
            if order["plan_id"] not in catalog.PLAN_PRICES_CENTS or order["billing_cycle"] not in catalog.CYCLE_DAYS:
                raise ValueError("无效的套餐订单")
            plan = _plan(store, order["plan_id"])
            quota = int(snapshot.get("monthly_tokens", plan["monthly_tokens"]))
            concurrency = int(snapshot.get("concurrency_limit", plan["concurrency_limit"]))
            credited = min(max(0, int(order["credit_cents"] or 0)),
                           max(0, int(order["original_amount_cents"] or 0)))
            cycle_seconds = catalog.CYCLE_DAYS[order["billing_cycle"]] * 86400
            active = current_period(store, user["id"], at=now)
            if active is not None and int(active["end_at"]) > now:
                active_rank = plans.plan_rank(str(active["plan_id"] or "free"))
                target_rank = plans.plan_rank(order["plan_id"])
                if str(active["plan_id"]) == order["plan_id"]:
                    # 反序交付时，零抵扣订单可能先开启目标档周期，含抵扣订单随后
                    # 才进入同档续费。目标周期尚未记入任何抵扣时允许补记本单抵扣；
                    # 已有抵扣则证明同一升级价值已入账，不得再次累计。
                    renewal_credit = (credited if int(active["credited_amount_cents"] or 0) == 0
                                      else 0)
                    new_end = int(active["end_at"]) + cycle_seconds
                    # 月度额度不叠加；顺延有效期后按累计 30 天子账期自动发放新月额度，
                    # 当期已发放的 30 天账期不重复叠加，避免续费白送多倍当期额度。
                    new_quota = int(active["quota_tokens"])
                    changed = store.execute(
                        """UPDATE user_plan_periods
                           SET end_at=?, quota_tokens=?,
                               paid_amount_cents=paid_amount_cents+?,
                               credited_amount_cents=credited_amount_cents+?,
                               updated_at=?
                           WHERE id=? AND status='active' AND end_at=?""",
                        (new_end, new_quota, int(order["amount_cents"]), renewal_credit, now,
                         active["id"], int(active["end_at"])))
                    if changed.rowcount != 1:
                        raise ValueError("当前付费周期已变化，请刷新后重试")
                    _grant(store, user["id"], active["id"], quota, now,
                           event_key="period:%s:renewal:%s" % (active["id"], order["id"]))
                    _set_user_plan(store, user["id"], order["plan_id"], new_quota, concurrency, now)
                    store.execute(
                        "UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
                        (now, user["id"]))
                    period = store.one("SELECT * FROM user_plan_periods WHERE id=?", (active["id"],))
                elif target_rank < active_rank:
                    # 当前高档周期保持到原结束时间；低档订单实付金额全额进入
                    # 降级后的可用价值，而不是按高档周期剩余比例再次折损。
                    schedule_downgrade(store, user["id"], order["plan_id"],
                                       order["billing_cycle"], at=now,
                                       additional_value_cents=int(order["amount_cents"]))
                    period = store.one("SELECT * FROM user_plan_periods WHERE id=?", (active["id"],))
                else:
                    # 升级：结束旧周期并从当前时间开启完整新周期。
                    store.execute(
                        "UPDATE user_plan_periods SET status='cancelled', updated_at=? WHERE user_id=? AND status='active'",
                        (now, user["id"]))
                    store.execute(
                        "UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
                        (now, user["id"]))
                    cursor = store.execute(
                        """INSERT INTO user_plan_periods(user_id, plan_id, start_at, end_at, quota_tokens,
                                                         paid_amount_cents, credited_amount_cents,
                                                         source_order_id, status, created_at, updated_at)
                           VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
                        (user["id"], order["plan_id"], now, now + cycle_seconds,
                         quota, order["amount_cents"], credited, order["id"], now, now))
                    period_id = cursor.lastrowid
                    _grant(store, user["id"], period_id, quota, now)
                    _set_user_plan(store, user["id"], order["plan_id"], quota, concurrency, now)
                    period = store.one("SELECT * FROM user_plan_periods WHERE id=?", (period_id,))
            else:
                store.execute(
                    "UPDATE user_plan_periods SET status='cancelled', updated_at=? WHERE user_id=? AND status='active'",
                    (now, user["id"]))
                store.execute(
                    "UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
                    (now, user["id"]))
                cursor = store.execute(
                    """INSERT INTO user_plan_periods(user_id, plan_id, start_at, end_at, quota_tokens,
                                                     paid_amount_cents, credited_amount_cents,
                                                     source_order_id, status, created_at, updated_at)
                       VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
                    (user["id"], order["plan_id"], now, now + cycle_seconds,
                     quota, order["amount_cents"], credited, order["id"], now, now))
                period_id = cursor.lastrowid
                _grant(store, user["id"], period_id, quota, now)
                _set_user_plan(store, user["id"], order["plan_id"], quota, concurrency, now)
                period = store.one("SELECT * FROM user_plan_periods WHERE id=?", (period_id,))
        store.execute(
            """UPDATE payment_orders SET status='delivered', delivered_at=?, updated_at=?,
                        key_sync_status='pending' WHERE id=?""", (now, now, order["id"]))
        return {
            "order": store.one("SELECT * FROM payment_orders WHERE id=?", (order["id"],)),
            "period": dict(period) if period is not None else None,
            "addon": store.one("SELECT * FROM addon_purchases WHERE order_id=?", (order["id"],)),
            "already_delivered": False,
        }


def _delivered_downgrade_cash(store, user_id, period, at):
    """当前高档周期内已交付低档订单的实付现金（分）。

    现金不保存在 active 周期金额中，而是用于预约降级；后续替换预约时必须从
    订单事实表重新带入，不能随旧 scheduled 行一起被抵消。
    """
    active_rank = plans.plan_rank(str(period["plan_id"] or "free"))
    rows = store.query(
        """SELECT plan_id, amount_cents FROM payment_orders
           WHERE user_id=? AND product_type='plan'
             AND status IN ('delivered','refunding') AND delivered_at IS NOT NULL
             AND delivered_at>=? AND delivered_at<=?""",
        (int(user_id), float(period["start_at"]), int(at)))
    return sum(int(row["amount_cents"] or 0) for row in rows
               if plans.plan_rank(str(row["plan_id"] or "free")) < active_rank)


def schedule_downgrade(store, user_id, to_plan_id, billing_cycle, at=None,
                       additional_value_cents=0):
    """预计算剩余价值可购买的目标秒数；新请求替换旧的 scheduled 变更。

    ``additional_value_cents`` 用于本次尚在交付中的低档订单；此前已交付订单
    的现金由订单事实表继承，替换预约不会丢款。
    """
    now = _now(at)
    if isinstance(additional_value_cents, bool):
        raise ValueError("降级附加价值无效")
    try:
        additional_value_cents = int(additional_value_cents or 0)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("降级附加价值无效") from exc
    if additional_value_cents < 0:
        raise ValueError("降级附加价值无效")
    to_plan_id = plans.normalize_plan_id(to_plan_id)
    if to_plan_id not in catalog.PLAN_PRICES_CENTS or billing_cycle not in catalog.CYCLE_DAYS:
        raise ValueError("无效的降级目标")
    with store.transaction():
        period = current_period(store, user_id, at=now)
        if period is None:
            raise ValueError("没有可降级的付费周期")
        if plans.plan_rank(to_plan_id) >= plans.plan_rank(period["plan_id"]):
            raise ValueError("降级目标必须低于当前套餐")
        plan_row = _plan(store, to_plan_id)
        price = int(catalog.plan_prices(plan_row).get(billing_cycle) or 0)
        if price <= 0:
            raise ValueError("目标套餐价格尚未配置，无法计算降级时长")
        order_cash = _delivered_downgrade_cash(store, user_id, period, now)
        remaining = (remaining_value_cents(store, user_id, at=now) +
                     order_cash + additional_value_cents)
        duration = remaining * catalog.CYCLE_DAYS[billing_cycle] * 86400 // price
        if duration < 1:
            raise ValueError("剩余价值不足 1 秒，请联系管理员")
        store.execute(
            "UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
            (now, user_id))
        cursor = store.execute(
            """INSERT INTO user_plan_changes(user_id, from_plan_id, to_plan_id, billing_cycle,
                                             effective_at, duration_seconds, remaining_value_cents,
                                             status, created_at, updated_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, ?)""",
            (user_id, period["plan_id"], to_plan_id, billing_cycle, period["end_at"],
             duration, remaining, now, now))
        return dict(store.one("SELECT * FROM user_plan_changes WHERE id=?", (cursor.lastrowid,)))


def apply_due_changes(store, at=None):
    """在原到期日切换到预计算的付费目标周期；续费导致的旧计划会被取消。"""
    now = _now(at)
    applied = 0
    cancelled = 0
    with store.transaction():
        changes = store.query(
            "SELECT * FROM user_plan_changes WHERE status='scheduled' AND effective_at<=? ORDER BY id",
            (now,))
        for change in changes:
            period = _active_period(store, change["user_id"])
            if period is None or int(period["end_at"]) != int(change["effective_at"]):
                store.execute("UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE id=?",
                              (now, change["id"]))
                cancelled += 1
                continue
            plan = _plan(store, change["to_plan_id"])
            store.execute("UPDATE user_plan_periods SET status='expired', updated_at=? WHERE id=?",
                          (now, period["id"]))
            cursor = store.execute(
                """INSERT INTO user_plan_periods(user_id, plan_id, start_at, end_at, quota_tokens,
                                                 paid_amount_cents, credited_amount_cents,
                                                 source_order_id, status, created_at, updated_at)
                   VALUES(?, ?, ?, ?, ?, 0, ?, NULL, 'active', ?, ?)""",
                (change["user_id"], change["to_plan_id"], change["effective_at"],
                 int(change["effective_at"]) + int(change["duration_seconds"]), plan["monthly_tokens"],
                 change["remaining_value_cents"], now, now))
            _grant(store, change["user_id"], cursor.lastrowid, int(plan["monthly_tokens"]), now)
            _set_user_plan(store, change["user_id"], change["to_plan_id"],
                           int(plan["monthly_tokens"]), int(plan["concurrency_limit"]), now)
            store.execute("UPDATE user_plan_changes SET status='applied', updated_at=? WHERE id=?",
                          (now, change["id"]))
            applied += 1
    return {"applied": applied, "cancelled": cancelled}


def expire_periods(store, at=None):
    """到期付费用户回 Free；邀请赠送和永久加量包余额不回收。"""
    now = _now(at)
    expired = 0
    with store.transaction():
        periods = store.query(
            "SELECT * FROM user_plan_periods WHERE status='active' AND end_at<=? ORDER BY id", (now,))
        free = _free_plan(store)
        for period in periods:
            store.execute("UPDATE user_plan_periods SET status='expired', updated_at=? WHERE id=? AND status='active'",
                          (now, period["id"]))
            _set_user_plan(store, period["user_id"], "free", free["monthly_tokens"],
                           free["concurrency_limit"], now)
            update_free_quota_period(
                store, period["user_id"], free["monthly_tokens"], at=now)
            store.execute(
                "UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
                (now, period["user_id"]))
            expired += 1
    return {"expired": expired}


def _usage_snapshots(store, user_id):
    """读取旧累计快照，仅供订单交付审计快照使用。"""
    snapshots = {}
    rows = store.query(
        """SELECT source_event_key, bucket, tokens, source, created_at FROM entitlement_usage
           WHERE user_id=? AND source IN ('reconcile', 'reconcile_total')""", (user_id,))
    for row in rows:
        key = row["source_event_key"]
        snapshot = snapshots.setdefault(key, {"plan": 0, "bonus": 0, "addon": 0, "total": None,
                                              "snapshot_at": 0})
        snapshot["snapshot_at"] = max(int(snapshot["snapshot_at"]), int(row["created_at"] or 0))
        if row["source"] == "reconcile_total":
            snapshot["total"] = int(row["tokens"])
        else:
            snapshot[row["bucket"]] = int(row["tokens"])
    for snapshot in snapshots.values():
        if snapshot["total"] is None:
            snapshot["total"] = snapshot["plan"] + snapshot["bonus"] + snapshot["addon"]
    return snapshots


def _period_is_current(store, user_id, period_key, at=None):
    reference_at = _now(at)
    spans = period_resolver.resolve_spans(store, user_id)
    try:
        span = period_resolver.span_for_time(spans, reference_at)
        if span.key == period_key:
            return True
        if period_key.startswith("paid:") and span.kind == "paid":
            sub = _span_for_key(store, user_id, period_key)
            return sub.start_at <= reference_at < sub.end_at
        return False
    except ValueError:
        start_at, end_at = _period_bounds_for_key(store, user_id, period_key)
        return start_at <= reference_at < end_at


def _period_bounds_for_key(store, user_id, period_key):
    span = _span_for_key(store, user_id, period_key)
    return span.start_at, span.end_at


def _legacy_usage_event(period_key, tokens, observed_at):
    """把旧累计总量包装为只读合成事件；不写入任何来源表。"""
    event_id = (int(period_key.split(":")[1]) if period_key.startswith("paid:") else
                -int(period_key[5:].replace("-", "")))
    return {
        "kind": "usage", "at": observed_at, "observed_at": observed_at,
        "source": "entitlement_usage", "id": event_id,
        "payload": {"standard_tokens": int(tokens), "period_key": period_key},
    }


def _legacy_daily_usage_event(day, tokens, period_key, current_day="", observed_at=None):
    """历史日映射到 UTC+8 日初；当前日使用明确观察时间，避免追溯消费次日奖励。"""
    day_start = calendar.timegm(time.strptime(day, "%Y-%m-%d")) - 8 * 3600
    at = observed_at if day == current_day and observed_at is not None else day_start
    return {
        "kind": "usage", "at": at, "observed_at": at,
        "source": "usage_daily", "id": -int(day.replace("-", "")),
        "payload": {"standard_tokens": int(tokens), "period_key": period_key, "day": day},
    }


def _legacy_usage_rows(store, user_id, spans, period_key, start_at, end_at):
    """按 Resolver 选择完整 legacy 日，并计算与同日精确事件去重后的 residual。"""
    first = time.strftime("%Y-%m-%d", time.gmtime(int(start_at) + 8 * 3600))
    last = time.strftime("%Y-%m-%d", time.gmtime(int(end_at) - 1 + 8 * 3600))
    if first > last:
        return [], 0

    def totals(table):
        return {row["day"]: dict(row) for row in store.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM %s WHERE user_id=? AND day>=? AND day<=? GROUP BY day""" % table,
            (user_id, first, last))}

    exact = totals("usage_events")
    daily = totals("usage_daily")
    legacy_only = totals("usage_legacy_only")
    rows = []
    for day in sorted(set(daily) | set(legacy_only)):
        owner = period_resolver.span_for_legacy_day(spans, day)
        if owner is not None and owner.kind == "paid" and period_key.startswith("paid:"):
            if ":sub:" in period_key:
                row_period = store.one("SELECT * FROM user_plan_periods WHERE id=?", (owner.source_id,))
                day_mid = calendar.timegm(time.strptime(day, "%Y-%m-%d")) - 8 * 3600 + 43200
                if row_period is not None and _sub_key_for_time(row_period, day_mid) != period_key:
                    continue
            elif owner.key != period_key:
                continue
        elif owner is None or owner.key != period_key:
            continue
        if day in legacy_only:
            total = int(legacy_only[day].get("total_tokens") or 0)
            standard = int(legacy_only[day].get("standard_tokens") or 0)
        else:
            precise = exact.get(day) or {}
            total = max(0, int(daily[day].get("total_tokens") or 0) -
                        int(precise.get("total_tokens") or 0))
            standard = max(0, int(daily[day].get("standard_tokens") or 0) -
                           int(precise.get("standard_tokens") or 0))
        if total or standard:
            rows.append({"day": day, "total_tokens": total, "standard_tokens": standard})
    return rows, sum(int(row["standard_tokens"]) for row in rows)


def _replay_events(store, user_id, period_key, standard_used, at=None):
    _ensure_bonus_replay_state(store, user_id)
    events = entitlement_events.load_events(store, user_id)
    spans = period_resolver.resolve_spans(store, user_id)
    period_rows = {int(row["id"]): row for row in store.query(
        "SELECT * FROM user_plan_periods WHERE user_id=?", (user_id,))}
    target_is_main_paid = bool(re.fullmatch(r"paid:[0-9]+", str(period_key or "")))
    precise_totals = {}
    for event in events:
        if event["source"] == "usage_events":
            owner = period_resolver.span_for_time(spans, event["at"])
            key = owner.key
            if not target_is_main_paid and owner.kind == "paid" and owner.source_id in period_rows:
                # 子账期/Free 调用：精确用量归入所属 30 天子账期；主键调用保持旧主周期语义兼容。
                key = _sub_key_for_time(period_rows[owner.source_id], event["at"])
            event["payload"]["period_key"] = key
            precise_totals[key] = (precise_totals.get(key, 0) +
                                   int(event["payload"].get("standard_tokens") or 0))
    totals = {row["source_event_key"]: row for row in store.query(
        """SELECT * FROM entitlement_usage
           WHERE user_id=? AND source='reconcile_total' AND tokens>0 ORDER BY source_event_key""",
        (user_id,))}
    if target_is_main_paid:
        # 旧主键调用：保留旧主键快照语义，仅在不存在子键数据时兼容
        legacy_target_totals = {k: v for k, v in totals.items() if not k.startswith("paid:") or ":sub:" not in k}
    else:
        # 子账期/Free 调用：历史主键 reconcile_total 归入所属子账期，避免同一用量在主键与子键重复扣减；
        # 已存在同名子键快照时以子键为准。
        legacy_target_totals = {}
        for key, row in totals.items():
            if key.startswith("paid:") and ":sub:" not in key:
                try:
                    pid = int(key.split(":")[1])
                except (ValueError, IndexError):
                    continue
                prow = period_rows.get(pid)
                if prow is None:
                    continue
                mapped = _sub_key_for_time(prow, row["created_at"] or prow["start_at"])
                if mapped in totals:
                    continue
                legacy_target_totals[mapped] = row
            elif ":sub:" in key or not key.startswith("paid:"):
                legacy_target_totals[key] = row
    totals_for_keys = dict(totals)
    current = totals_for_keys.get(period_key)
    tokens = int(standard_used)
    period_start, period_end = _period_bounds_for_key(store, user_id, period_key)
    if current is not None:
        observed_at = current["created_at"]
    else:
        if period_key.startswith("paid:"):
            span = _span_for_key(store, user_id, period_key)
            if ":sub:" in period_key:
                observed_at = span.start_at
            else:
                base_period = period_rows.get(int(span.source_id))
                observed_at = (base_period["start_at"] if base_period is not None else span.start_at)
        else:
            observed_at = store.value("SELECT created_at FROM users WHERE id=?", (user_id,))
        replay_started_at = store.value(
            "SELECT started_at FROM bonus_replay_state WHERE user_id=?", (user_id,), 0)
        observed_at = max(int(observed_at or 0), int(replay_started_at or 0))
        if at is not None:
            observed_at = _now(at)
    reference_at = float(time.time() if at is None else at)
    current_day = time.strftime("%Y-%m-%d", time.gmtime(reference_at + 8 * 3600))
    is_current = period_start <= reference_at < period_end

    keys_to_fill = set()
    if target_is_main_paid:
        # 主键兼容重放只处理主周期与 Free 月键，不混入子账期，避免同一用量在两侧重复扣减。
        keys_to_fill.update(k for k in totals.keys() if ":sub:" not in k)
        keys_to_fill.add(period_key)
    else:
        keys_to_fill.update(legacy_target_totals.keys())
        keys_to_fill.add(period_key)
        # 所有付费周期的每个子账期都要生成 legacy 日贡献，防止历史用量串到主键或丢失
        for pid, prow in period_rows.items():
            try:
                count = _sub_count(prow)
            except (TypeError, ValueError):
                continue
            for k in range(count):
                keys_to_fill.add("paid:%s:sub:%d" % (pid, k))
    for key in sorted(keys_to_fill):
        try:
            start_at, end_at = _period_bounds_for_key(store, user_id, key)
        except ValueError:
            continue
        legacy_days, legacy_total = _legacy_usage_rows(
            store, user_id, spans, key, start_at, end_at)
        for row in legacy_days:
            standard = int(row.get("standard_tokens") or 0)
            events.append(_legacy_daily_usage_event(
                row["day"], standard, key,
                current_day=current_day, observed_at=reference_at))
        if key == period_key:
            desired = tokens
        elif key in legacy_target_totals:
            desired = int(legacy_target_totals[key]["tokens"])
        else:
            desired = None
        if desired is None:
            continue
        missing = desired - int(precise_totals.get(key, 0)) - legacy_total
        if missing > 0:
            if key == period_key:
                fallback_at = observed_at
            elif key in totals_for_keys:
                fallback_at = totals_for_keys[key]["created_at"]
            else:
                fallback_at = legacy_target_totals[key]["created_at"]
            if current is None and is_current and at is None and key == period_key:
                fallback_at = period_start
            events.append(_legacy_usage_event(key, missing, fallback_at))
    return sorted(events, key=entitlement_events.event_sort_key)


def _free_quota_map(store, user_id):
    return {row["period_key"]: int(row["quota_tokens"]) for row in store.query(
        "SELECT period_key, quota_tokens FROM entitlement_quota_periods WHERE user_id=?",
        (user_id,))}


def _reduce(events, include_allocations=False, free_quotas=None, free_quota=None, now_at=None):
    if free_quota is None:
        free_quota = int(plans.PLAN_DEFAULTS["free"]["monthly_tokens"])
    return entitlement_reducer.reduce_events(
        events, free_quota=int(free_quota),
        include_allocations=include_allocations, free_quotas=free_quotas, now_at=now_at)


def _allocation_rows(state):
    """把 Reducer 单次遍历产生的用量明细聚合为周期/购买稳定键。"""
    allocations = {}
    for usage in state["allocations"]:
        key = usage["period_key"]
        for allocation in usage["allocations"]:
            purchase_id = allocation["purchase_id"]
            row = allocations.setdefault((key, purchase_id), {
                "period_key": key, "purchase_id": purchase_id, "tokens": 0,
                "event_index": usage["event_index"],
                "balance_after": allocation["balance_after"],
            })
            row["tokens"] += allocation["tokens"]
            row["event_index"] = usage["event_index"]
            row["balance_after"] = allocation["balance_after"]
    return sorted(allocations.values(), key=lambda row: (row["event_index"], row["period_key"], row["purchase_id"]))


def _target_remaining(store, events, state, user, period_key, plan_quota, standard_used,
                      free_quotas=None, include_later_events=False, now_at=None):
    target = state["periods"].get(period_key)
    if target is None:
        _, end_at = _period_bounds_for_key(store, int(user["id"]), period_key)
        prefix_events = [event for event in events if event["at"] < end_at]
        prefix = _reduce(prefix_events, free_quotas=free_quotas,
                         free_quota=_free_quota(store), now_at=now_at)
        return (max(0, plan_quota - max(0, int(standard_used))) + int(prefix["bonus_balance"]) +
                sum(purchase["remaining"] for purchase in prefix["purchases"].values()))
    usage_indices = [index for index, event in enumerate(events)
                     if event["kind"] == "usage" and
                     event["payload"].get("period_key") == period_key]
    _, end_at = _period_bounds_for_key(store, int(user["id"]), period_key)
    if include_later_events:
        prefix_events = [event for event in events if event["at"] < end_at]
    elif usage_indices:
        last_usage_index = max(usage_indices)
        prefix_events = [event for index, event in enumerate(events)
                         if index <= last_usage_index or
                         (event["kind"] == "addon_purchase" and event["at"] < end_at)]
    else:
        prefix_events = [event for event in events if event["at"] < end_at]
    prefix = _reduce(prefix_events, free_quotas=free_quotas,
                     free_quota=_free_quota(store), now_at=now_at)
    # 历史周期只能看到截至周期末（或末次用量）的赠送 lot；当前周期含未来发放且已按 now_at 排除过期。
    bonus_remaining = int(state["bonus_balance"]) if include_later_events else int(prefix["bonus_balance"])
    return (max(0, plan_quota - int(target["plan"])) + bonus_remaining +
            sum(purchase["remaining"] for purchase in prefix["purchases"].values()))


def _period_row_values(period_key, period):
    period_id = int(period_key.split(":")[1]) if period_key.startswith("paid:") else None
    usage_month = period_key[5:] if period_id is None else ""
    return period_id, usage_month


def _expected_usage_rows(user_id, state):
    rows = []
    for key in sorted(state["periods"]):
        period = state["periods"][key]
        period_id, usage_month = _period_row_values(key, period)
        for bucket in ("plan", "bonus", "addon"):
            rows.append((user_id, period_id, usage_month, bucket, period[bucket],
                         "reconcile", key, period["observed_at"]))
        rows.append((user_id, period_id, "", "plan", period["total"],
                     "reconcile_total", key, period["observed_at"]))
    return rows


def _current_usage_rows(store, user_id):
    return [tuple(row) for row in store.query(
        """SELECT user_id, period_id, usage_month, bucket, tokens, source, source_event_key, created_at
           FROM entitlement_usage WHERE user_id=? AND source IN ('reconcile', 'reconcile_total')
           ORDER BY source_event_key, source, bucket""", (user_id,))]


def _current_consume_rows(store, user_id):
    return [tuple(row) for row in store.query(
        """SELECT event_key, user_id, purchase_id, event_type, tokens, balance_after, created_at
           FROM addon_ledger WHERE user_id=? AND event_type='consume'
           ORDER BY created_at, event_key""", (user_id,))]


def _derived_matches(store, user_id, state, allocations):
    expected_usage = sorted(_expected_usage_rows(user_id, state),
                            key=lambda row: (row[6], row[5], row[3]))
    if _current_usage_rows(store, user_id) != expected_usage:
        return False
    expected_consume = sorted([
        ("consume:%s:%s:%s" % (user_id, row["period_key"], row["purchase_id"]),
         user_id, row["purchase_id"], "consume", row["tokens"], row["balance_after"], state["observed_at"])
        for row in allocations], key=lambda row: (row[6], row[0]))
    if _current_consume_rows(store, user_id) != expected_consume:
        return False
    for purchase_id, purchase in state["purchases"].items():
        if int(store.value("SELECT remaining_tokens FROM addon_purchases WHERE id=?",
                           (purchase_id,), default=-1)) != purchase["remaining"]:
            return False
    balance = sum(purchase["remaining"] for purchase in state["purchases"].values())
    if int(store.value("SELECT balance_tokens FROM addon_balances WHERE user_id=?",
                       (user_id,), default=0)) != balance:
        return False
    return int(store.user_by_id(user_id)["bonus_tokens"]) == state["bonus_balance"]


def _write_derived(store, user_id, state, allocations):
    observed_at = state["observed_at"]
    store.execute(
        "DELETE FROM entitlement_usage WHERE user_id=? AND source IN ('reconcile', 'reconcile_total')",
        (user_id,))
    for values in _expected_usage_rows(user_id, state):
        store.execute(
            """INSERT INTO entitlement_usage(user_id, period_id, usage_month, bucket, tokens,
                                              source, source_event_key, created_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?)""", values)
    store.execute("DELETE FROM addon_ledger WHERE user_id=? AND event_type='consume'", (user_id,))
    for row in allocations:
        store.execute(
            """INSERT INTO addon_ledger(event_key, user_id, purchase_id, event_type,
                                         tokens, balance_after, created_at)
               VALUES(?, ?, ?, 'consume', ?, ?, ?)""",
            ("consume:%s:%s:%s" % (user_id, row["period_key"], row["purchase_id"]),
             user_id, row["purchase_id"], row["tokens"], row["balance_after"], observed_at))
    for purchase_id, purchase in state["purchases"].items():
        store.execute("UPDATE addon_purchases SET remaining_tokens=?, updated_at=? WHERE id=?",
                      (purchase["remaining"], observed_at, purchase_id))
    balance = sum(purchase["remaining"] for purchase in state["purchases"].values())
    if store.one("SELECT user_id FROM addon_balances WHERE user_id=?", (user_id,)) is not None:
        store.execute(
            """UPDATE addon_balances SET balance_tokens=?, version=version+1, updated_at=?
               WHERE user_id=?""", (balance, observed_at, user_id))
    store.execute("UPDATE users SET bonus_tokens=? WHERE id=?", (state["bonus_balance"], user_id))


def _source_snapshot(store, user_id):
    """返回事实版本摘要；周期状态与边界变化也必须使重放结果失效。"""
    snapshot = []
    for table in ("usage_events", "bonus_ledger", "addon_purchases"):
        snapshot.append(tuple(store.one(
            "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM %s WHERE user_id=?" % table,
            (user_id,))))
    snapshot.append(tuple(tuple(row) for row in store.query(
        """SELECT id, status, updated_at, start_at, end_at, quota_tokens
           FROM user_plan_periods WHERE user_id=? ORDER BY id""", (user_id,))))
    snapshot.append(tuple(store.one(
        """SELECT COUNT(*), COALESCE(MAX(r.id), 0) FROM payment_refunds r
           JOIN payment_orders o ON o.id=r.order_id
           WHERE o.user_id=? AND r.status='succeeded' AND r.succeeded_at IS NOT NULL""",
        (user_id,))))
    snapshot.append(tuple(store.one(
        "SELECT opening_tokens, started_at FROM bonus_replay_state WHERE user_id=?",
        (user_id,))))
    snapshot.append(tuple(store.one(
        """SELECT COUNT(*), COALESCE(MAX(updated_at), 0) FROM entitlement_quota_periods
           WHERE user_id=?""", (user_id,))))
    return tuple(snapshot)


def _current_period_key_and_used(store, user_id, at):
    """返回 at 所在周期键与当前已用量，用于与 reconcile_usage 完全同口径的 lot 清扫重放。"""
    spans = period_resolver.resolve_spans(store, user_id)
    try:
        span = period_resolver.span_for_time(spans, at)
    except ValueError:
        return _free_period_key(at), 0
    key = span.key
    period_rows = {int(row["id"]): row for row in store.query(
        "SELECT * FROM user_plan_periods WHERE user_id=?", (user_id,))}
    if span.kind == "paid" and span.source_id in period_rows:
        key = _sub_key_for_time(period_rows[span.source_id], at)
        start_at, end_at = _period_bounds_for_key(store, user_id, key)
    else:
        start_at, end_at = span.start_at, span.end_at
    row = store.one(
        """SELECT tokens FROM entitlement_usage
           WHERE user_id=? AND source='reconcile_total' AND source_event_key=? AND tokens>0""",
        (user_id, key))
    if row is not None:
        used = int(row["tokens"] or 0)
    else:
        used = int(store.usage_period_sum(user_id, start_at, end_at).get("standard_tokens") or 0)
    return key, used


def expire_bonus_lots(store, now=None):
    """主动清扫已到期的赠送 lot：只扣该 lot 未用完剩余，写 source='expire' 幂等流水。"""
    at = float(_now(now)) if now is not None else time.time()
    rows_by_user = store.query(
        """SELECT DISTINCT user_id FROM bonus_ledger
           WHERE expires_at IS NOT NULL AND expires_at<=? AND amount>0
           UNION
           SELECT user_id FROM bonus_replay_state
           WHERE opening_tokens>0 AND opening_expires_at IS NOT NULL AND opening_expires_at<=?""",
        (at, at))
    expired_count = 0
    for row in rows_by_user:
        uid = int(row["user_id"])
        with store.transaction():
            _ensure_bonus_replay_state(store, uid)
            period_key, used = _current_period_key_and_used(store, uid, at)
            events = _replay_events(store, uid, period_key, used, at=at)
            state = entitlement_reducer.reduce_events(
                events, free_quota=_free_quota(store),
                free_quotas=_free_quota_map(store, uid),
                now_at=at, return_lots=True)
            lots = state.get("lots", {})
            expired_lots = [
                lot for lot in lots.values()
                if lot["expires_at"] is not None and lot["expires_at"] <= at and lot["remaining"] > 0]
            if not expired_lots:
                continue
            user = store.user_by_id(uid)
            balance = int(user["bonus_tokens"] or 0) if user is not None else 0
            for lot in sorted(expired_lots, key=lambda item: (item["expires_at"], item["created_at"], item["key"])):
                lot_key = lot["key"]
                suffix = lot_key.split(":", 1)[1] if lot_key.startswith("bonus:") else lot_key
                reference = "expire:%s" % (lot_key if lot_key == "opening" else suffix)
                dup = store.one(
                    "SELECT 1 FROM bonus_ledger WHERE user_id=? AND source='expire' AND reference=?",
                    (uid, reference))
                if dup is not None:
                    continue
                amount = int(lot["remaining"])
                balance = max(0, balance - amount)
                store.execute(
                    """INSERT INTO bonus_ledger(user_id, amount, balance_after, source, reference,
                                                note, created_at, expires_at)
                       VALUES(?,?,?,'expire',?,?,?,NULL)""",
                    (uid, -amount, balance, reference,
                     "赠送积分到期自动清零（lot %s）" % lot_key, at))
                expired_count += 1
            store.execute("UPDATE users SET bonus_tokens=?, updated_at=? WHERE id=?",
                          (balance, at, uid))
    return expired_count


def _effective_remaining_at(store, user, period_key, standard_used, at=None, sweep=True):
    user_id = int(user["id"])
    reference_now = float(at) if at is not None else time.time()
    if sweep:
        expire_bonus_lots(store, reference_now)
        user = store.user_by_id(user_id) or user
    period_key, _, plan_quota, _ = _context(store, user_id, period_key, at=reference_now)
    events = _replay_events(store, user_id, period_key, standard_used, at=reference_now)
    free_quotas = _free_quota_map(store, user_id)
    state = _reduce(events, free_quotas=free_quotas, free_quota=_free_quota(store),
                    now_at=reference_now)
    return int(_target_remaining(store, events, state, user, period_key, plan_quota,
                                 standard_used, free_quotas=free_quotas,
                                 include_later_events=_period_is_current(
                                     store, user_id, period_key, at=reference_now),
                                 now_at=reference_now))


def effective_remaining(store, user, period_key, standard_used, at=None):
    """使用与落账相同的 Reducer 结果返回目标周期剩余（过期 lot 立即视为 0 可用）。"""
    return _effective_remaining_at(store, user, period_key, standard_used, at=at, sweep=True)


def reconcile_usage(store, user_id, period_key, standard_used, at=None):
    """锁外加载并重放事实，短事务内校验来源版本后替换全部派生账本。"""
    if int(standard_used) < 0:
        raise ValueError("用量不能为负数")
    reference_now = float(at) if at is not None else time.time()
    # 先提交过期清扫，再采集 _source_snapshot，避免快照内 COUNT/MAX(id) 冲突。
    expire_bonus_lots(store, reference_now)
    user = store.user_by_id(user_id)
    if user is None:
        raise ValueError("用户不存在")
    _ensure_bonus_replay_state(store, user_id)
    period_key, _, plan_quota, _ = _context(store, user_id, period_key, at=reference_now)
    source_snapshot = _source_snapshot(store, user_id)
    events = _replay_events(store, user_id, period_key, standard_used, at=reference_now)
    free_quotas = _free_quota_map(store, user_id)
    legacy_main_target = bool(re.fullmatch(r"paid:[0-9]+", str(period_key or "")))
    state = _reduce(events, include_allocations=True, free_quotas=free_quotas,
                    free_quota=_free_quota(store), now_at=reference_now)
    allocations = _allocation_rows(state)
    has_current_snapshot = bool(store.value(
        """SELECT 1 FROM entitlement_usage
           WHERE user_id=? AND source='reconcile_total' AND source_event_key=? AND tokens>0""",
        (user_id, period_key)))
    target = state["periods"].get(period_key, {
        "plan": 0, "bonus": 0, "addon": 0, "total": max(0, int(standard_used)),
        "uncovered": max(0, int(standard_used)),
    })
    remaining = _target_remaining(store, events, state, user, period_key, plan_quota,
                                  standard_used, free_quotas=free_quotas,
                                  include_later_events=(_period_is_current(
                                      store, user_id, period_key, at=reference_now)
                                      and not legacy_main_target),
                                  now_at=reference_now)
    with store.transaction():
        if store.user_by_id(user_id) is None:
            raise ValueError("用户不存在")
        _context(store, user_id, period_key, at=reference_now)
        if _source_snapshot(store, user_id) != source_snapshot:
            return {"period_key": period_key, "conflict": True, "reason": "source_changed"}
        unchanged = _derived_matches(store, user_id, state, allocations)
        if not unchanged:
            _write_derived(store, user_id, state, allocations)
        return {
            "period_key": period_key,
            "usage": [{"bucket": bucket, "tokens": target[bucket]}
                      for bucket in ("plan", "bonus", "addon")],
            "uncovered_tokens": target["uncovered"],
            "remaining": remaining,
            "unchanged": unchanged,
        }
