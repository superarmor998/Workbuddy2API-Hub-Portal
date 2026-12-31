"""支付商品目录：价格与加量包规格由数据库配置，常量仅作迁移种子与兼容回退。"""

import json
import time

import wbportal.plans as plans


BRAND = "饕鬄API"
CYCLE_DAYS = {"month": 30, "year": 365}
PLAN_PRICES_CENTS = {
    "plus": {"month": 1990, "year": 19900},
    "pro": {"month": 5490, "year": 54900},
    "ultra": {"month": 18900, "year": 207900},
}
ADDON_PRODUCTS = {
    "addon_10m": {"title": "500 积分加量包", "tokens": 500 * plans.CREDIT_SCALE,
                  "amount_cents": 290},
    "addon_50m": {"title": "2000 积分加量包", "tokens": 2000 * plans.CREDIT_SCALE,
                  "amount_cents": 990},
    "addon_100m": {"title": "10000 积分加量包", "tokens": 10000 * plans.CREDIT_SCALE,
                   "amount_cents": 3990},
}
# Free 月额度较小时，加量包购买上限放宽到至少 2000 积分。
FREE_ADDON_CAP_UNITS = 2000 * plans.CREDIT_SCALE
PAID_PLANS = ("plus", "pro", "ultra")


def _plan_row(store, plan_id):
    row = store.one("SELECT * FROM plans WHERE id=?", (plan_id,))
    if row is not None:
        return dict(row)
    return dict(plans.PLAN_DEFAULTS[plan_id], id=plan_id, pool_id=None,
                price_month_cents=PLAN_PRICES_CENTS.get(plan_id, {}).get("month", 0),
                price_year_cents=PLAN_PRICES_CENTS.get(plan_id, {}).get("year", 0))


def free_plan(store):
    """读取数据库中的 Free 套餐配置；数据库缺失时回退内置默认值。"""
    defaults = plans.PLAN_DEFAULTS["free"]
    row = store.one("SELECT * FROM plans WHERE id='free'")
    if row is None:
        return dict(defaults, id="free")
    item = dict(row)
    for field in ("monthly_tokens", "daily_tokens", "concurrency_limit", "enabled"):
        if item.get(field) is None:
            item[field] = defaults[field]
    return item


def plan_prices(row):
    """读取套餐行价格；免费套餐固定 0，缺失时回退内置默认价。"""
    plan_id = str(row.get("id") or "")
    if plan_id == "free":
        return {"month": 0, "year": 0}
    fallback = PLAN_PRICES_CENTS.get(plan_id, {"month": 0, "year": 0})
    month = row.get("price_month_cents")
    year = row.get("price_year_cents")
    return {
        "month": int(fallback["month"] if month is None else month),
        "year": int(fallback.get("year", 0) if year is None else year),
    }


def _billing_cycles(row):
    plan_id = str(row.get("id") or "")
    if plan_id == "free":
        return [{"billing_cycle": "month", "days": CYCLE_DAYS["month"], "amount_cents": 0}]
    prices = plan_prices(row)
    return [
        {"billing_cycle": cycle, "days": CYCLE_DAYS[cycle],
         "amount_cents": int(prices[cycle])}
        for cycle in ("month", "year")
    ]


def _month(at):
    return time.strftime("%Y-%m", time.gmtime(float(at) + 8 * 3600))


def _addon_rows(store, only_enabled=True):
    rows = store.payment_addons(only_enabled=only_enabled)
    return [dict(row) for row in rows]


def current_monthly_quota(store, user, at=None):
    """当前周期权威月额度：有效付费周期快照优先，否则用户 Free/账户额度。

    返回 0 表示不限量（例如管理员或 Free 套餐配置为 0）。
    """
    user = dict(user or {})
    now = time.time() if at is None else float(at)
    user_id = user.get("id")
    if user_id is not None:
        period = store.one(
            """SELECT quota_tokens FROM user_plan_periods
               WHERE user_id=? AND status='active' AND start_at<=? AND end_at>?
               ORDER BY id DESC LIMIT 1""", (user_id, now, now))
        if period is not None:
            return max(0, int(period["quota_tokens"] or 0))
    try:
        return max(0, int(user.get("quota_monthly_tokens") or 0))
    except (TypeError, ValueError):
        return 0


def month_addon_purchased(store, user, at=None):
    """返回当前 UTC+8 自然月已购加量包 Token 数。"""
    user = dict(user or {})
    if user.get("id") is None:
        return 0
    balance = store.one("SELECT * FROM addon_balances WHERE user_id=?", (user["id"],))
    if balance is None:
        return 0
    now = time.time() if at is None else float(at)
    if balance["purchase_month"] != _month(now):
        return 0
    return max(0, int(balance["month_purchased_tokens"] or 0))


def month_addon_pending(store, user, at=None, exclude_order_id=None, before_order=None):
    """返回交付月未交付订单占用的加量包 Token；过期未支付订单不占额度。

    已支付订单不受 created_at 月份和收银台有效期限制，跨月仍持续占用，直到
    交付或退款/人工处理；未支付 pending 只占用其创建月份。创建与交付共用本函数，
    避免多笔 pending 订单分别通过月上限校验。
    ``before_order`` 只统计交付顺序更早的占用，避免历史超额订单互相死锁。
    """
    user = dict(user or {})
    if user.get("id") is None:
        return 0
    now = time.time() if at is None else float(at)
    args = [user["id"], now, now]
    excluded = ""
    if exclude_order_id is not None:
        excluded = " AND id<>?"
        args.append(int(exclude_order_id))
    rows = store.query(
        """SELECT id, status, snapshot_json, created_at, checkout_expires_at
           FROM payment_orders
           WHERE user_id=? AND product_type='addon' AND delivered_at IS NULL
             AND status IN ('pending','paid')
             AND (status='paid' OR (
                  COALESCE(checkout_expires_at, created_at+1800)>?
                  AND strftime('%Y-%m', created_at, 'unixepoch', '+8 hours')=
                      strftime('%Y-%m', ?, 'unixepoch', '+8 hours')))""" + excluded,
        tuple(args))
    pending = 0
    before_key = None
    if before_order is not None:
        before_key = (float(before_order["created_at"]), int(before_order["id"]))
    for row in rows:
        if before_key is not None and (float(row["created_at"]), int(row["id"])) >= before_key:
            continue
        try:
            snapshot = json.loads(row["snapshot_json"] or "{}")
            tokens = int(snapshot.get("tokens") or 0) if isinstance(snapshot, dict) else 0
        except (TypeError, ValueError, OverflowError):
            tokens = 0
        pending += max(0, tokens)
    return pending


def pending_upgrade_credit_cents(store, user, at=None):
    """返回未交付升级订单已冻结的剩余价值抵扣，防止重复报价。"""
    user = dict(user or {})
    if user.get("id") is None:
        return 0
    now = time.time() if at is None else float(at)
    return max(0, int(store.value(
        """SELECT COALESCE(SUM(credit_cents),0) FROM payment_orders
           WHERE user_id=? AND product_type='plan' AND credit_cents>0
             AND delivered_at IS NULL AND status IN ('pending','paid')
             AND (status='paid' OR COALESCE(checkout_expires_at, created_at+1800)>?)""",
        (user["id"], now), 0) or 0))


def _active_user(user):
    return bool(user) and str((user or {}).get("status") or "active") == "active"


def plan_purchasable(store, user, plan_id, at=None):
    """单一可售性判定：套餐启用且月付/年付价格均为正。"""
    plan_id = str(plan_id or "").strip().lower()
    if not _active_user(user) or plan_id not in PAID_PLANS:
        return False
    row = _plan_row(store, plan_id)
    if not int(row.get("enabled", 1) or 0):
        return False
    prices = plan_prices(row)
    return int(prices.get("month", 0)) > 0 and int(prices.get("year", 0)) > 0


def validate_plan_purchase(store, user, plan_id, billing_cycle, at=None):
    """校验套餐商品可售并返回 (row, amount)；失败抛出 ValueError。"""
    if not _active_user(user):
        raise ValueError("用户不可购买商品")
    plan_id = str(plan_id or "").strip().lower()
    billing_cycle = str(billing_cycle or "").strip().lower()
    if plan_id not in PAID_PLANS or billing_cycle not in CYCLE_DAYS:
        raise ValueError("无效的套餐商品标识")
    row = _plan_row(store, plan_id)
    if not int(row.get("enabled", 1) or 0):
        raise ValueError("套餐不存在或已停用")
    amount = int(plan_prices(row)[billing_cycle])
    if amount <= 0 or not plan_purchasable(store, user, plan_id, at=at):
        if amount <= 0:
            raise ValueError("套餐价格尚未配置")
        raise ValueError("套餐不存在或已停用")
    now = time.time() if at is None else float(at)
    current_plan = str(user.get("plan") or "free")
    if plans.plan_rank(plan_id) < plans.plan_rank(current_plan):
        user_id = user.get("id")
        active = None
        if user_id is not None:
            active = store.one(
                """SELECT 1 FROM user_plan_periods
                   WHERE user_id=? AND status='active' AND start_at<=? AND end_at>?""",
                (user_id, now, now))
        if active is not None or current_plan in PAID_PLANS:
            raise ValueError("低档降级需在当前周期结束后生效，请使用套餐降级预约")
    return row, amount


def addon_cap_quota(store, user, at=None):
    """加量包月购买上限：月额度为 0 不限；Free 至少 2000 积分；付费不超套餐月额度。"""
    quota = current_monthly_quota(store, user, at=at)
    if quota <= 0:
        return 0
    if str((user or {}).get("plan") or "free") == "free" or plans.plan_rank(str((user or {}).get("plan") or "free")) == 0:
        return max(quota, FREE_ADDON_CAP_UNITS)
    return quota


def addon_purchasable(store, user, product, at=None):
    """单一加量包可售性判定；额度不限（<=0）时跳过 100% 上限。"""
    if not _active_user(user) or not isinstance(product, dict):
        return False
    if not int(product.get("enabled", 1) or 0):
        return False
    try:
        amount = int(product.get("amount_cents") or 0)
        tokens = int(product.get("tokens") or 0)
    except (TypeError, ValueError):
        return False
    if amount <= 0 or tokens <= 0:
        return False
    quota = addon_cap_quota(store, user, at=at)
    if quota <= 0:
        return True
    purchased = month_addon_purchased(store, user, at=at)
    pending = month_addon_pending(store, user, at=at)
    return purchased + pending + tokens <= quota


def validate_addon_purchase(store, user, addon_id, at=None):
    """校验加量包商品可售并返回 product 行；失败抛出 ValueError。"""
    if not _active_user(user):
        raise ValueError("用户不可购买商品")
    addon_id = str(addon_id or "").strip().lower()
    product = store.payment_addon(addon_id) if addon_id else None
    if product is None or not int(product.get("enabled", 1) or 0):
        raise ValueError("加量包不存在或已停用")
    amount = int(product.get("amount_cents") or 0)
    tokens = int(product.get("tokens") or 0)
    if amount <= 0 or tokens <= 0:
        raise ValueError("加量包商品配置无效")
    if not addon_purchasable(store, user, product, at=at):
        quota = addon_cap_quota(store, user, at=at)
        if quota > 0:
            raise ValueError("超出当前套餐月积分购买上限（免费版每月最高 2000 积分，付费版不超过当前套餐月积分）")
        raise ValueError("加量包商品配置无效")
    return product


def validate_purchase(store, user, product_type, plan_id="", billing_cycle="",
                      addon_id="", at=None):
    """目录/报价/下单共用的商品可售性校验。"""
    product_type = str(product_type or "").strip().lower()
    plan_id = str(plan_id or "").strip().lower()
    billing_cycle = str(billing_cycle or "").strip().lower()
    addon_id = str(addon_id or "").strip().lower()
    if product_type == "plan":
        if addon_id:
            raise ValueError("无效的套餐商品标识")
        row, amount = validate_plan_purchase(store, user, plan_id, billing_cycle, at=at)
        return {"product_type": "plan", "plan_id": plan_id,
                "billing_cycle": billing_cycle, "row": row, "amount_cents": amount}
    if product_type == "addon":
        if plan_id or billing_cycle:
            raise ValueError("无效的加量包商品标识")
        product = validate_addon_purchase(store, user, addon_id, at=at)
        return {"product_type": "addon", "addon_id": addon_id,
                "product": product, "amount_cents": int(product["amount_cents"])}
    raise ValueError("无效的商品类型")


def list_products(store, user):
    """返回当前品牌套餐、加量包及登录用户的可购买状态。"""
    user = dict(user or {})
    active = str(user.get("status") or "active") == "active"
    current_plan = str(user.get("plan") or "free")
    monthly_quota = current_monthly_quota(store, user) if active else 0
    if not active and current_plan in plans.PLAN_DEFAULTS:
        current = _plan_row(store, current_plan)
        monthly_quota = int(current["monthly_tokens"]) if current else 0

    plan_products = []
    for plan_id in plans.PLAN_ORDER:
        row = _plan_row(store, plan_id)
        enabled = bool(row.get("enabled", 1))
        prices = plan_prices(row)
        plan_products.append({
            "plan_id": plan_id,
            "title": row["name"],
            "prices_cents": prices,
            "billing_cycles": _billing_cycles(row),
            "monthly_tokens": plans.credits_from_units(row["monthly_tokens"]),
            "daily_tokens": plans.credits_from_units(row["daily_tokens"]),
            "concurrency_limit": row["concurrency_limit"],
            "current": plan_id == current_plan,
            "available": bool(active and enabled and plan_id in PAID_PLANS
                              and prices.get("month", 0) > 0
                              and prices.get("year", 0) > 0),
        })

    purchased = month_addon_purchased(store, user)
    addon_products = []
    for product in _addon_rows(store, only_enabled=True):
        addon_products.append({
            "addon_id": product["id"],
            "title": product["title"],
            "tokens": plans.credits_from_units(product["tokens"]),
            "amount_cents": int(product["amount_cents"]),
            "available": addon_purchasable(store, user, product),
        })

    return {
        "brand": BRAND,
        "plans": plan_products,
        "addons": addon_products,
        "user": {
            "plan_id": current_plan,
            "monthly_tokens": plans.credits_from_units(
                addon_cap_quota(store, user) if active else monthly_quota),
            "month_addon_purchased_tokens": plans.credits_from_units(purchased),
            "active": active,
        },
    }


def quote(store, user, product_type, plan_id="", billing_cycle="", addon_id="", at=None):
    """按服务端商品标识报价；仅向上升级折算当前付费周期剩余价值（抵扣封顶）。"""
    product_type = str(product_type or "").strip().lower()
    plan_id = str(plan_id or "").strip().lower()
    billing_cycle = str(billing_cycle or "").strip().lower()
    addon_id = str(addon_id or "").strip().lower()
    if not user or str(user.get("status") or "active") != "active":
        raise ValueError("用户不可购买商品")

    now = time.time() if at is None else float(at)
    credit = 0
    if product_type == "plan":
        if addon_id:
            raise ValueError("无效的套餐商品标识")
        row, amount = validate_plan_purchase(store, user, plan_id, billing_cycle, at=now)
        if plans.plan_rank(plan_id) > plans.plan_rank(str(user.get("plan") or "free")):
            import wbportal.entitlements as entitlements

            remaining = entitlements.remaining_value_cents(store, user["id"], at=now)
            reserved = pending_upgrade_credit_cents(store, user, at=now)
            credit = min(max(0, int(remaining) - reserved), amount)
        snapshot = {
            "product_type": "plan",
            "plan_id": plan_id,
            "billing_cycle": billing_cycle,
            "addon_id": "",
            "title": "%s %s" % (row["name"], "月付" if billing_cycle == "month" else "年付"),
            "cycle_days": CYCLE_DAYS[billing_cycle],
            "monthly_tokens": int(row["monthly_tokens"]),
            "daily_tokens": int(row["daily_tokens"]),
            "concurrency_limit": row["concurrency_limit"],
            "unit": "credit",
            "at": now,
        }
    elif product_type == "addon":
        if plan_id or billing_cycle:
            raise ValueError("无效的加量包商品标识")
        product = validate_addon_purchase(store, user, addon_id, at=now)
        amount = int(product["amount_cents"])
        snapshot = {
            "product_type": "addon",
            "plan_id": "",
            "billing_cycle": "",
            "addon_id": addon_id,
            "title": product["title"],
            "cycle_days": 0,
            "tokens": int(product["tokens"]),
            "unit": "credit",
            "at": now,
        }
    else:
        raise ValueError("无效的商品类型")

    return {
        "original_amount_cents": amount,
        "credit_cents": credit,
        "amount_cents": max(0, amount - credit),
        "billing_cycle": snapshot["billing_cycle"],
        "snapshot": snapshot,
    }
