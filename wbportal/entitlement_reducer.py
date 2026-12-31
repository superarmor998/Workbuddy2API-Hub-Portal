"""权益事件纯确定性 Reducer。

输入必须由 ``entitlement_events`` 按固定顺序排序。本模块只读取事件字典，
不访问数据库、文件或当前时间；相同输入重复调用返回相同结果。
"""
import logging

from wbportal.entitlement_events import period_key_for_at


logger = logging.getLogger(__name__)


def _nonnegative_int(value):
    return max(0, int(value or 0))


def _purchase_id(event):
    payload = event["payload"]
    for field in ("purchase_id", "addon_purchase_id", "id"):
        if payload.get(field) is not None:
            return payload[field]
    return event["id"]


def _period(periods, plan_remaining, key, quota, period_quotas=None):
    if key not in periods:
        periods[key] = {
            "plan": 0, "bonus": 0, "addon": 0, "total": 0,
            "uncovered": 0, "observed_at": 0,
        }
        plan_remaining[key] = _nonnegative_int(quota)
        if period_quotas is not None:
            period_quotas[key] = _nonnegative_int(quota)
    return periods[key]


def _refund_purchase_id(payload, purchases_by_order):
    for field in ("purchase_id", "addon_purchase_id"):
        if payload.get(field) is not None:
            return payload[field]
    order_id = payload.get("order_id")
    if order_id is not None:
        return purchases_by_order.get(order_id)
    return None


def _explicit_refund_tokens(payload):
    for field in ("refunded_tokens", "refund_tokens", "tokens"):
        if payload.get(field) is not None:
            return _nonnegative_int(payload[field])
    return None


def _lot_sort_key(lot):
    # FEFO：先到期先扣；NULL（永久有效）排最后；同到期时间按发放时间与 lot key。
    expires = lot.get("expires_at")
    return (1 if expires is None else 0, float(expires or 0),
            float(lot.get("created_at") or 0), str(lot["key"]))


def _lot_alive(lot, at):
    if lot["remaining"] <= 0 or lot.get("expires_at") is None:
        return lot["remaining"] > 0
    reference = lot.get("last_at", 0)
    return lot["expires_at"] > reference and (at is None or lot["expires_at"] > at)


def reduce_events(events, free_quota=50_000_000, include_allocations=False,
                  free_quotas=None, now_at=None, return_lots=False):
    """按已排序事件重放权益，返回周期汇总、购买账本和全局余额。

    ``include_allocations=True`` 时同时在单次遍历中返回每条用量的加量包分配明细，
    供派生账本重建使用；默认返回值保持原有接口兼容。
    """
    periods = {}
    plan_remaining = {}
    period_quotas = {}
    purchases = {}
    purchase_order = []
    purchases_by_order = {}
    free_quotas = free_quotas or {}
    lots = {}
    addon_balance = 0
    uncovered = 0
    observed_at = None
    active_period = None
    active_end_at = None
    started_at = None
    usage_allocations = []

    for event_index, event in enumerate(events):
        kind = event["kind"]
        at = event["at"]
        payload = event["payload"]
        event_observed_at = event.get("observed_at")
        if event_observed_at is None:
            event_observed_at = payload.get("created_at", at)
        observed_at = (event_observed_at if observed_at is None else
                       max(observed_at, event_observed_at))

        if kind == "bonus_opening":
            amount = _nonnegative_int(payload.get("opening_tokens", 0))
            if amount:
                opening_expires = payload.get("opening_expires_at")
                lots["opening"] = {
                    "key": "opening", "remaining": amount,
                    "expires_at": (float(opening_expires) if opening_expires is not None else None),
                    "created_at": float(at or 0), "last_at": float(at or 0),
                }
            started_at = payload.get("started_at")
            continue
        if started_at is not None and at is not None and at < started_at:
            logger.warning("entitlement_event_before_replay_start kind=%s id=%s",
                           kind, event.get("id"))

        if kind == "plan_period_start":
            key = "paid:%s" % event["id"]
            _period(periods, plan_remaining, key, payload.get("quota_tokens", 0),
                    period_quotas)
            active_period = key
            active_end_at = payload.get("end_at")
            continue

        def active_lots():
            ordered = sorted(lots.values(), key=_lot_sort_key)
            return [lot for lot in ordered if lot["remaining"] > 0 and (
                lot["expires_at"] is None or lot["expires_at"] > float(at or 0))]

        def deduct_lots(amount, target_key=None):
            remaining_need = _nonnegative_int(amount)
            deducted = 0
            candidates = active_lots()
            if target_key is not None:
                candidates = [lot for lot in candidates if lot["key"] == target_key]
            for lot in candidates:
                if remaining_need <= 0:
                    break
                used = min(remaining_need, lot["remaining"])
                lot["remaining"] -= used
                lot["last_at"] = max(float(lot.get("last_at") or 0), float(at or 0))
                remaining_need -= used
                deducted += used
            return deducted

        if kind == "usage":
            if (active_period is not None and active_end_at is not None and
                    at >= active_end_at):
                active_period = None
                active_end_at = None
            key = payload.get("period_key") or active_period or period_key_for_at(at)
            if key.startswith("free:"):
                quota = free_quotas.get(key, free_quota)
            elif key in plan_remaining:
                quota = plan_remaining[key]
            elif ":sub:" in key:
                quota = period_quotas.get(key.split(":sub:", 1)[0], 0)
            else:
                quota = plan_remaining.get(key, 0)
            period = _period(periods, plan_remaining, key, quota, period_quotas)
            tokens = _nonnegative_int(payload.get("standard_tokens", 0))

            plan_used = min(tokens, plan_remaining[key])
            plan_remaining[key] -= plan_used
            need = tokens - plan_used

            bonus_used = deduct_lots(need)
            need -= bonus_used

            addon_used = 0
            event_allocations = []
            for purchase_id in purchase_order:
                if need == 0:
                    break
                purchase = purchases[purchase_id]
                used = min(need, purchase["remaining"])
                purchase["remaining"] -= used
                purchase["consumed"] += used
                addon_balance -= used
                addon_used += used
                need -= used
                if include_allocations and used > 0:
                    event_allocations.append({
                        "purchase_id": purchase_id, "tokens": used,
                        "balance_after": addon_balance,
                    })

            if include_allocations:
                usage_allocations.append({
                    "event_index": event_index, "period_key": key,
                    "allocations": event_allocations,
                })

            period["plan"] += plan_used
            period["bonus"] += bonus_used
            period["addon"] += addon_used
            period["total"] += tokens
            period["uncovered"] += need
            uncovered += need
            continue

        if kind == "bonus_grant":
            amount = _nonnegative_int(payload.get("amount", 0))
            if amount:
                key = "bonus:%s" % event["id"]
                expires_at = payload.get("expires_at")
                lots[key] = {
                    "key": key, "remaining": amount,
                    "expires_at": (float(expires_at) if expires_at is not None else None),
                    "created_at": float(at or 0), "last_at": float(at or 0),
                }
            continue

        if kind == "bonus_expire":
            reference = str(payload.get("reference") or "")
            target_key = (reference.split("expire:", 1)[1]
                          if "expire:" in reference else "")
            if target_key == "opening":
                key = "opening"
            elif target_key.startswith("bonus:"):
                key = target_key
            else:
                key = "bonus:%s" % target_key
            lot = lots.get(key)
            amount = max(0, -int(payload.get("amount", 0) or 0))
            if lot is not None:
                used = min(lot["remaining"], amount)
                lot["remaining"] -= used
            continue

        if kind == "bonus_adjustment":
            adjustment = max(0, -int(payload.get("amount", 0) or 0))
            deduct_lots(adjustment)
            continue

        if kind == "addon_purchase":
            purchase_id = _purchase_id(event)
            purchase = {
                "tokens": _nonnegative_int(payload.get("tokens", 0)),
                "remaining": _nonnegative_int(payload.get("tokens", 0)),
                "consumed": 0,
                "refunded": 0,
            }
            purchases[purchase_id] = purchase
            purchase_order.append(purchase_id)
            addon_balance += purchase["tokens"]
            if payload.get("order_id") is not None:
                purchases_by_order[payload["order_id"]] = purchase_id
            continue

        if kind == "refund":
            # 仅 action=none 自动按剩余 Token 回收；manual/partial_keep 保留余额。
            action = payload.get("refund_action")
            if action is not None and action != "none":
                continue
            purchase_id = _refund_purchase_id(payload, purchases_by_order)
            purchase = purchases.get(purchase_id)
            if purchase is None:
                logger.warning("entitlement_refund_before_purchase refund_id=%s order_id=%s",
                               event.get("id"), payload.get("order_id"))
                continue
            explicit = _explicit_refund_tokens(payload)
            if explicit is not None:
                tokens = explicit
            elif action == "none" or action is None:
                tokens = purchase["remaining"]
            else:
                tokens = 0
            refunded = min(tokens, purchase["remaining"])
            purchase["remaining"] -= refunded
            purchase["refunded"] += refunded
            addon_balance -= refunded
            continue

        raise ValueError("未知权益事件类型: %s" % kind)

    observed_at = 0 if observed_at is None else observed_at
    for period in periods.values():
        period["observed_at"] = observed_at

    reference_now = float(now_at) if now_at is not None else float(observed_at)
    bonus_balance = sum(lot["remaining"] for lot in lots.values()
                        if lot["expires_at"] is None or lot["expires_at"] > reference_now)
    result = {
        "periods": periods,
        "purchases": purchases,
        "bonus_balance": bonus_balance,
        "uncovered": uncovered,
        "observed_at": observed_at,
    }
    if return_lots:
        result["lots"] = lots
    if include_allocations:
        result["allocations"] = usage_allocations
    return result
