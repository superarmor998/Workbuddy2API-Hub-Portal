"""权益重放的不可变事实事件加载与确定性排序。"""

import json
import time


_PRIORITIES = {
    "bonus_opening": -1,
    "plan_period_start": 0,
    "usage": 1,
    "addon_purchase": 2,
    "bonus_grant": 2,
    "bonus_adjustment": 3,
    "bonus_expire": 3,
    "refund": 3,
}


def _event(kind, source, row, at_field):
    return {
        "kind": kind,
        "at": row[at_field],
        "observed_at": row["created_at"],
        "source": source,
        "id": row["id"],
        "payload": dict(row),
    }


def event_sort_key(event):
    """返回所有来源共用的排序键：事实时间、优先级、来源表、来源 ID。"""
    return (event["at"], _PRIORITIES[event["kind"]], event["source"], event["id"])


def period_key_for_at(at):
    """把 Unix 秒映射为 UTC+8 的 Free 自然月。"""
    return "free:" + time.strftime("%Y-%m", time.gmtime(float(at) + 8 * 3600))


def _latest_adjustments(store, refund_ids):
    """返回每条退款最新一条权益动作记录，用于 Reducer 与人工动作同源。"""
    if not refund_ids:
        return {}
    placeholders = ",".join("?" for _ in refund_ids)
    rows = store.query(
        """SELECT a.* FROM payment_refund_adjustments a
           JOIN (SELECT refund_id, MAX(id) AS last_id FROM payment_refund_adjustments
                 WHERE refund_id IN (%s) GROUP BY refund_id) m ON m.last_id=a.id""" % placeholders,
        tuple(refund_ids))
    return {row["refund_id"]: row for row in rows}


def load_events(store, user_id):
    """加载指定用户的事实事件，并按统一排序键返回。"""
    events = []

    for row in store.query(
            "SELECT * FROM usage_events WHERE user_id=? ORDER BY id", (user_id,)):
        events.append(_event("usage", "usage_events", row, "at"))

    for row in store.query(
            "SELECT * FROM user_plan_periods WHERE user_id=? ORDER BY id", (user_id,)):
        events.append(_event("plan_period_start", "user_plan_periods", row, "start_at"))

    replay_state = store.one(
        "SELECT * FROM bonus_replay_state WHERE user_id=?", (user_id,))
    if replay_state is not None:
        events.append({
            "kind": "bonus_opening", "at": replay_state["started_at"],
            "observed_at": replay_state["started_at"], "source": "bonus_replay_state",
            "id": user_id, "payload": dict(replay_state),
        })
    bonus_rows = store.query(
        """SELECT * FROM bonus_ledger
           WHERE user_id=? AND source!='quota' AND amount!=0""",
        (user_id,))
    if replay_state is not None:
        bonus_rows = [row for row in bonus_rows
                      if row["created_at"] > replay_state["started_at"]]
    for row in sorted(bonus_rows, key=lambda item: item["id"]):
        if row["amount"] < 0 and row["source"] == "expire":
            kind = "bonus_expire"
        else:
            kind = "bonus_grant" if row["amount"] > 0 else "bonus_adjustment"
        events.append(_event(kind, "bonus_ledger", row, "created_at"))

    for row in store.query(
            "SELECT * FROM addon_purchases WHERE user_id=? ORDER BY id", (user_id,)):
        events.append(_event("addon_purchase", "addon_purchases", row, "created_at"))

    refund_rows = [dict(row) for row in store.query(
        """SELECT r.* FROM payment_refunds r
           JOIN payment_orders o ON o.id=r.order_id
           WHERE o.user_id=? AND r.status='succeeded' AND r.succeeded_at IS NOT NULL
           ORDER BY r.id""", (user_id,))]
    adjustments = _latest_adjustments(store, [row["id"] for row in refund_rows])
    for row in refund_rows:
        adjustment = adjustments.get(row["id"])
        action = str(adjustment["action"]) if adjustment is not None else "manual"
        row["refund_action"] = action
        row["action"] = action
        row["adjustment_action"] = action
        if adjustment is not None:
            try:
                adjustment_payload = json.loads(adjustment["payload_json"] or "{}")
            except (TypeError, ValueError):
                adjustment_payload = {}
            if isinstance(adjustment_payload, dict):
                if adjustment_payload.get("refunded_tokens") is not None:
                    row["refunded_tokens"] = adjustment_payload["refunded_tokens"]
                if adjustment_payload.get("adjustment") is not None:
                    row["refund_adjustment"] = adjustment_payload["adjustment"]
                if adjustment_payload.get("amount_cents") is not None:
                    row["adjustment_amount_cents"] = adjustment_payload["amount_cents"]
        events.append(_event("refund", "payment_refunds", row, "succeeded_at"))

    # 管理员对加量包执行的人工回收（refund_id 为空）同样作为不可变事实参与重放。
    order_ids = {int(row["id"]) for row in store.query(
        "SELECT id FROM payment_orders WHERE user_id=?", (user_id,))}
    for adjustment in store.query(
            """SELECT * FROM payment_refund_adjustments
               WHERE refund_id IS NULL AND action='none' ORDER BY id"""):
        try:
            payload = json.loads(adjustment["payload_json"] or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(payload, dict) or payload.get("operation") != "revoke_addon":
            continue
        try:
            if int(payload.get("order_id") or 0) not in order_ids:
                continue
            tokens = max(0, int(payload.get("revoked_tokens") or 0))
        except (TypeError, ValueError):
            continue
        if tokens <= 0:
            continue
        events.append({
            "kind": "refund", "at": adjustment["created_at"],
            "observed_at": adjustment["created_at"],
            "source": "payment_refund_adjustments", "id": adjustment["id"],
            "payload": {
                "id": adjustment["id"],
                "purchase_id": payload.get("purchase_id"),
                "order_id": payload.get("order_id"),
                "refunded_tokens": tokens,
                "refund_action": "none",
                "adjustment": payload.get("adjustment", ""),
                "created_at": adjustment["created_at"],
            },
        })

    return sorted(events, key=event_sort_key)
