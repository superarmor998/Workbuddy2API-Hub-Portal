"""用户邀请关系与首次成功调用奖励。"""

import math
import re
import secrets
import time

REFERRAL_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def generate_invite_code():
    """生成适合分享的随机邀请码。"""
    return secrets.token_urlsafe(9).upper().rstrip("=")


def normalize_referral_code(value):
    """校验并规范化推荐邀请码；长度或字符集不符时视为空（不建立关系）。"""
    code = str(value or "").strip().upper()
    if not code or not REFERRAL_CODE_RE.fullmatch(code):
        return ""
    return code


def invite_settings(cfg, store):
    """只读取最终有效 cfg；旧数据库键不得覆盖开关或奖励数量。"""
    enabled = cfg.get("invite_reward_enabled") is True

    def _amount(key):
        raw = cfg.get(key, 0 if key in cfg else None) if key in cfg else 0
        try:
            value = int(raw or 0)
        except (TypeError, ValueError, OverflowError):
            value = 0
        return max(0, value) if enabled else 0

    growth = cfg.get("growth") if isinstance(cfg.get("growth"), dict) else {}
    raw_days = cfg.get("invite_reward_expire_days",
                       growth.get("invite_reward_expire_days", 30))
    try:
        days = int(raw_days)
    except (TypeError, ValueError, OverflowError):
        days = 30
    if days < 1 or days > 365:
        days = min(365, max(1, days))
    return {
        "enabled": enabled,
        "reward_tokens": _amount("invite_reward_tokens"),
        "invitee_reward_tokens": _amount("invitee_reward_tokens"),
        "expire_days": days,
    }


def _token_count(value):
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def reconcile_bonus_usage(store, user_id, month, month_standard_used):
    """按月度套餐超额量对账赠送余额；不足部分留待后续同步补扣。"""
    user_id = invite_id_or_zero(user_id)
    month = str(month or "")
    used = _token_count(month_standard_used)
    with store.transaction():
        user = store.user_by_id(user_id)
        if user is None:
            return {"target": 0, "recorded": 0, "deducted": 0, "refunded": 0,
                    "balance": 0, "pending": 0}
        quota = _token_count(user["quota_monthly_tokens"])
        balance = _token_count(user["bonus_tokens"])
        target = max(0, used - quota) if quota > 0 else 0
        row = store.one(
            "SELECT tokens FROM bonus_usage_monthly WHERE user_id = ? AND month = ?",
            (user_id, month))
        recorded = _token_count(row["tokens"] if row else 0)
        delta = target - recorded
        deducted = min(delta, balance) if delta > 0 else 0
        refunded = min(-delta, recorded) if delta < 0 else 0
        actual = deducted - refunded
        new_recorded = recorded + actual
        new_balance = balance - actual
        if actual:
            now = time.time()
            store.execute("UPDATE users SET bonus_tokens = ?, updated_at = ? WHERE id = ?",
                          (new_balance, now, user_id))
            sequence = int(store.value(
                "SELECT COALESCE(MAX(id), 0) + 1 FROM bonus_ledger WHERE user_id = ?",
                (user_id,), 1))
            store.execute(
                """INSERT INTO bonus_ledger(user_id, amount, balance_after, source, reference,
                                            note, created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (user_id, -deducted if deducted else refunded, new_balance, "quota",
                 "quota:%s:%d" % (month, sequence),
                 "套餐额度外赠送扣减" if deducted else "套餐额度提高返还赠送", now))
        store.execute(
            """INSERT INTO bonus_usage_monthly(user_id, month, tokens) VALUES(?,?,?)
               ON CONFLICT(user_id, month) DO UPDATE SET tokens = excluded.tokens""",
            (user_id, month, new_recorded))
        return {"target": target, "recorded": new_recorded, "deducted": deducted,
                "refunded": refunded, "balance": new_balance,
                "pending": max(0, target - new_recorded)}


def effective_remaining(store, user, month_standard_used):
    """返回有限套餐的标准额度剩余；0 月额度沿用 unlimited 哨兵语义。"""
    if not user:
        return 0
    quota = _token_count(user["quota_monthly_tokens"])
    if quota <= 0:
        return 0
    plan_remaining = max(0, quota - _token_count(month_standard_used))
    return plan_remaining + _token_count(user["bonus_tokens"])


def attach_invite(store, invitee_id, invite_code):
    """原子建立邀请关系；无效、自邀、重复受邀或非活跃账号返回 ``None``。"""
    code = normalize_referral_code(invite_code)
    if not code:
        return None
    with store.transaction():
        invitee = store.user_by_id(int(invite_id_or_zero(invitee_id)))
        if not invitee or invitee["status"] != "active":
            return None
        if invitee["invited_by_user_id"] is not None:
            return None
        # 邀请码生成时即大写，按精确索引列查询，避免 upper() 全表扫描。
        inviter = store.one("SELECT * FROM users WHERE invite_code = ?", (code,))
        if not inviter or inviter["status"] != "active" or inviter["id"] == invitee["id"]:
            return None
        now = time.time()
        cur = store.execute(
            """INSERT INTO invites(inviter_id, invitee_id, invite_code, created_at)
               VALUES(?,?,?,?)""",
            (inviter["id"], invitee["id"], code, now))
        store.execute("UPDATE users SET invited_by_user_id = ?, updated_at = ? WHERE id = ?",
                      (inviter["id"], now, invitee["id"]))
        return dict(store.one("SELECT * FROM invites WHERE id = ?", (cur.lastrowid,)))


def invite_id_or_zero(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _credit_bonus(store, user_id, amount, source, reference, note, now, expires_at=None):
    """在调用方事务内幂等增加赠送余额，返回新余额；已发过返回 None。"""
    if amount <= 0:
        return None
    user = store.user_by_id(int(user_id))
    if not user or user["status"] != "active":
        return None
    if store.one("SELECT 1 FROM bonus_ledger WHERE user_id = ? AND source = ? "
                 "AND reference = ?", (user["id"], source, reference)):
        return None
    balance = int(user["bonus_tokens"] or 0) + int(amount)
    store.execute("UPDATE users SET bonus_tokens = ?, updated_at = ? WHERE id = ?",
                  (balance, now, user["id"]))
    store.execute(
        """INSERT INTO bonus_ledger(user_id, amount, balance_after, source, reference,
                                    note, created_at, expires_at)
           VALUES(?,?,?,?,?,?,?,?)""",
        (user["id"], int(amount), balance, source, reference, note, now, expires_at))
    return balance


def grant_invitee_reward(store, invitee_id, cfg=None):
    """受邀人注册成功后发放欢迎赠送余额；同一邀请关系幂等。"""
    settings = invite_settings(cfg or {}, store)
    amount = settings["invitee_reward_tokens"]
    if amount <= 0:
        return None
    with store.transaction():
        invite = store.one("SELECT * FROM invites WHERE invitee_id = ?",
                           (invite_id_or_zero(invitee_id),))
        if invite is None:
            return None
        now = time.time()
        return _credit_bonus(store, invite["invitee_id"], amount, "invitee",
                             "invite:%d" % invite["id"], "受邀注册奖励", now,
                             now + settings["expire_days"] * 86400)


def maybe_reward_invite(store, invitee_id, event, cfg=None):
    """为受邀人的首次正向完成调用发奖；唯一引用保证幂等。"""
    if not isinstance(event, dict) or event.get("outcome") != "completed":
        return None
    try:
        if int(event.get("total_tokens") or 0) <= 0:
            return None
    except (TypeError, ValueError, OverflowError):
        return None
    settings = invite_settings(cfg or {}, store)
    amount = settings["reward_tokens"]
    invitee_amount = settings["invitee_reward_tokens"]
    if amount <= 0 and invitee_amount <= 0:
        return None
    reference = None
    with store.transaction():
        invite = store.one(
            "SELECT * FROM invites WHERE invitee_id = ? AND status = 'pending'",
            (invite_id_or_zero(invitee_id),))
        if invite is None:
            return None
        inviter = store.user_by_id(invite["inviter_id"])
        if not inviter or inviter["status"] != "active":
            return None
        reference = "invite:%d" % invite["id"]
        now = time.time()
        if invitee_amount > 0:
            _credit_bonus(store, invite["invitee_id"], invitee_amount, "invitee",
                          reference, "受邀注册奖励", now,
                          now + settings["expire_days"] * 86400)
        if amount <= 0:
            return None
        if store.one("SELECT 1 FROM bonus_ledger WHERE user_id = ? AND source = 'invite' "
                     "AND reference = ?", (inviter["id"], reference)):
            return None
        try:
            event_at = float(event.get("at"))
            if not math.isfinite(event_at) or event_at <= 0:
                event_at = now
        except (TypeError, ValueError, OverflowError):
            event_at = now
        _credit_bonus(store, inviter["id"], amount, "invite", reference,
                      "受邀人首次成功调用", now,
                      now + settings["expire_days"] * 86400)
        store.execute(
            """UPDATE invites SET status = 'rewarded', first_call_at = ?, rewarded_at = ?,
                      reward_tokens = ? WHERE id = ? AND status = 'pending'""",
            (event_at, now, amount, invite["id"]))
        return dict(store.one("SELECT * FROM invites WHERE id = ?", (invite["id"],)))


def reward_committed_events(store, events, cfg=None, log=None):
    """提交后逐个发奖；任何奖励失败只记录，不回滚用量。"""
    log = log or (lambda message, level="INFO": None)
    for event in events or []:
        try:
            maybe_reward_invite(store, event["user_id"], event, cfg)
        except Exception as exc:
            message = "邀请奖励失败，用户 %s：%s" % (event.get("user_id"), exc)
            log(message, level="WARN")
            try:
                store.audit(event.get("user_id"), "", "invite_reward_failed",
                            target=str(event.get("user_id") or ""), detail=str(exc)[:500])
            except Exception as audit_exc:
                log("邀请奖励失败审计写入失败：%s" % audit_exc, level="WARN")


def retry_pending_rewards(store, cfg=None, log=None):
    """下轮摄入重试此前失败的待发奖邀请，使用最早一次正向完成事件。"""
    rows = store.query(
        """SELECT i.invitee_id, e.* FROM invites i
           JOIN usage_events e ON e.id = (
               SELECT id FROM usage_events
               WHERE user_id = i.invitee_id AND outcome = 'completed'
                 AND total_tokens > 0
               ORDER BY at ASC, id ASC LIMIT 1)
           WHERE i.status = 'pending' ORDER BY i.id""")
    reward_committed_events(store, [dict(row) for row in rows], cfg, log)
