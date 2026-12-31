"""邮箱 OTP 挑战：密码登录二次验证与绑定会话/动作的敏感操作验证。

验证码只在发信调用期间以明文存在，数据库仅保存 ``code_digest`` 结果。
登录挑战的校验成功返回匹配用户 ID；未注册邮箱返回 0，便于统一错误提示。
"""

import json
import time

import wbportal.security as security
from wbportal.service import PortalError

# 全部 step-up 动作与中文描述的静态白名单：新增动作必须在此登记，
# 请求路径不得再运行时修改该字典。
STEP_UP_ACTIONS = {
    "auth_password": "修改密码",
    "totp_reset": "重置两步验证",
    "key_create": "创建或启用 API Key",
    "key_rotate": "轮换 API Key",
    "key_delete": "删除 API Key",
    "admin_reset_password": "重置用户密码",
    "admin_rotate_key": "管理员轮换用户 API Key",
    "admin_user_quota": "调整用户额度",
    "admin_user_role": "修改用户角色、状态或备注",
    "admin_invite_settings": "修改邀请奖励设置",
    "admin_user_bonus": "调整用户赠送余额",
    "admin_channel_config": "修改渠道配置或执行渠道测试",
    "admin_channel_account": "执行渠道账号操作",
    "pool_manage": "管理跨渠道回退池或套餐默认池",
    "user_pool": "修改用户负载池覆盖",
    "model_mapping": "修改模型别名与统一映射",
    "admin_payment_query": "查询支付订单或退款状态",
    "admin_payment_refund": "审核并执行支付退款",
    "admin_payment_mark_refund": "登记线下已退款订单",
    "admin_payment_entitlement_adjustment": "人工调整支付订单权益",
    "admin_payment_channel_write": "新增、修改或删除支付通道",
    "admin_payment_catalog_write": "修改商品定价与加量包",
    "admin_payment_reconcile": "手动触发支付对账",
    "admin_payment_event_retry": "重试支付事件或人工补交付",
    "admin_payment_plan_change": "变更用户套餐续费或降级计划",
    "admin_payment_refund_cancel": "取消未发送或确认失败的支付退款",
    "admin_payment_manual_deliver": "人工确认交付已支付订单",
    "session_revoke": "下线其他登录会话",
    "admin_gateway_write": "修改、测试或删除网关连接",
    "admin_models_bulk": "批量修改模型可见性或权重",
    "admin_model_write": "修改单个模型配置",
    "admin_weight_policy": "修改计费权重策略",
    "admin_settings_write": "修改系统设置、SMTP 或安全策略",
    "admin_redeem_write": "生成或启停兑换码",
    "admin_plan_write": "修改套餐配置",
    "admin_backup_write": "创建、下载、删除或恢复备份",
    "admin_announcement_write": "发布、修改或删除公告",
    "admin_sync_write": "手动触发数据同步",
}


def _email(value):
    email = security.normalize_email(value)
    if not email:
        raise PortalError("请输入有效的邮箱地址", code="invalid_email")
    return email


def _code(value):
    code = str(value or "").strip()
    if not security.CODE_RE.match(code):
        raise PortalError("请输入 6 位验证码", code="invalid_code")
    return code


def _audit(store, challenge, action, result, ip=""):
    detail = {"challenge_id": challenge["id"],
              "email": security.mask_email(challenge["email"]),
              "purpose": challenge["purpose"], "action": challenge["action"],
              "result": result}
    if challenge.get("ip"):
        detail["ip"] = challenge["ip"]
    elif ip:
        detail["ip"] = ip
    store.audit(None, "", "otp_" + action, target=str(challenge["id"]), ip=detail.get("ip", ""),
                detail=json.dumps(detail, ensure_ascii=False, sort_keys=True))


def _security_config(cfg):
    return cfg.get("security") or {}


def _create_challenge(store, mailer, cfg, email, purpose, action, session_hash, ip, ua):
    security_cfg = _security_config(cfg)
    email = _email(email)
    now = time.time()
    code = security.new_email_code()
    ttl_seconds = int(security_cfg.get("code_ttl_minutes", 10)) * 60
    resend_after = int(security_cfg.get("code_resend_seconds", 60))
    hourly_limit = int(security_cfg.get("code_max_per_hour_per_email", 6))

    # 在同一写事务内核对并创建，避免并发请求同时绕过冷却/小时上限。
    with store.transaction():
        latest = store.one(
            """SELECT created_at, consumed_at FROM email_otp_challenges
               WHERE email = ? COLLATE NOCASE AND purpose = ? ORDER BY id DESC LIMIT 1""",
            (email, purpose))
        # 冷却只约束尚未消费的挑战（防重复发信/轰炸）；刚完成验证的挑战
        # 已证明邮箱持有，继续操作其他动作时应允许立即下发新验证码。
        if latest is not None and latest["consumed_at"] is None:
            age = now - float(latest["created_at"] or 0)
            if age < resend_after:
                raise PortalError(
                    "请 %d 秒后再获取验证码" % max(1, int(resend_after - age + 1)),
                    status=429, code="code_cooldown",
                    extra={"retry_after": max(1, int(resend_after - age + 1))})
        recent = int(store.value(
            """SELECT COUNT(*) FROM email_otp_challenges
               WHERE email = ? COLLATE NOCASE AND purpose = ? AND created_at >= ?""",
            (email, purpose, now - 3600), 0))
        if recent >= hourly_limit:
            raise PortalError("本小时验证码请求过多，请稍后再试", status=429,
                              code="code_rate_limited")
        challenge_id = store.create_otp_challenge(
            email, purpose, action, session_hash,
            security.code_digest(email, code), ttl_seconds, ip, ua,
            max_attempts=int(security_cfg.get("code_max_attempts", 5)),
            invalidate_previous=False)

    values = {"code": code, "minutes": int(ttl_seconds / 60)}
    if purpose == "step_up":
        values["action"] = STEP_UP_ACTIONS[action]
    try:
        mailer.send_template(email, "%s_code" % purpose, **values)
    except Exception:
        # 删除本次新挑战：旧挑战尚未失效，小时配额与冷却也不会被占用。
        store.delete_otp_challenge(challenge_id)
        raise PortalError("验证码邮件发送失败，请稍后重试", status=503,
                          code="mail_failed")
    store.invalidate_otp_challenges(email, purpose, challenge_id)
    _audit(store, store.otp_challenge(challenge_id), "challenge_created", "created")
    return {"id": challenge_id, "expires_at": now + ttl_seconds,
            "resend_after": resend_after}


def create_login_challenge(store, mailer, cfg, email, ip, ua):
    return _create_challenge(store, mailer, cfg, email, "login", "", "", ip, ua)


def create_step_up_challenge(store, mailer, cfg, user, session_hash, action, ip, ua):
    if not isinstance(user, dict) or not user.get("email"):
        raise PortalError("用户状态无效，请重新登录", status=401, code="invalid_user")
    session_hash = str(session_hash or "")
    action = str(action or "")
    if not session_hash or action not in STEP_UP_ACTIONS:
        raise PortalError("敏感操作验证请求无效", code="invalid_step_up")
    return _create_challenge(store, mailer, cfg, user["email"], "step_up",
                             action, session_hash, ip, ua)


def _validated_challenge(store, challenge_id, email, session_hash, action):
    try:
        challenge_id = int(challenge_id)
    except (TypeError, ValueError):
        raise PortalError("验证码已失效，请重新获取", code="code_expired")
    challenge = store.otp_challenge(challenge_id)
    now = time.time()
    if challenge is None or challenge["consumed_at"] is not None:
        raise PortalError("验证码已使用或失效，请重新获取", code="code_used")
    if float(challenge["expires_at"] or 0) < now:
        raise PortalError("验证码已过期，请重新获取", code="code_expired")
    # 绑定校验失败不消耗尝试次数，避免误操作耗掉合法挑战。
    if challenge["email"].strip().lower() != email.strip().lower():
        raise PortalError("验证码已失效，请重新获取", code="code_mismatch")
    if challenge["session_hash"] != session_hash or challenge["action"] != action:
        raise PortalError("验证码与当前会话或操作不匹配", code="code_mismatch")
    return challenge


def _consume_valid_code(store, challenge, email, code):
    attempts = store.bump_otp_attempts(challenge["id"])
    if attempts == 0:
        _audit(store, challenge, "challenge_locked", "locked")
        raise PortalError("验证码尝试次数过多，请重新获取", code="code_locked")
    if not security.code_matches(email, code, challenge["code_hash"]):
        left = max(0, int(challenge["max_attempts"]) - attempts)
        _audit(store, challenge, "code_failed", "invalid_code")
        if left == 0:
            _audit(store, challenge, "challenge_locked", "locked")
        raise PortalError("验证码不正确，还可尝试 %d 次" % left, code="invalid_code")
    if not store.consume_otp_challenge(challenge["id"]):
        raise PortalError("验证码已使用，请重新获取", code="code_used")
    _audit(store, challenge, "challenge_consumed", "success")


def verify_login_challenge(store, challenge_id, email, code):
    email = _email(email)
    code = _code(code)
    challenge = _validated_challenge(store, challenge_id, email, "", "")
    if challenge["purpose"] != "login":
        raise PortalError("验证码类型不匹配", code="code_mismatch")
    _consume_valid_code(store, challenge, email, code)
    user = store.user_by_email(email)
    return int(user["id"]) if user is not None else 0


def verify_step_up_challenge(store, challenge_id, session_hash, action, code):
    code = _code(code)
    try:
        challenge_id = int(challenge_id)
    except (TypeError, ValueError):
        raise PortalError("验证码已失效，请重新获取", code="code_expired")
    challenge = store.otp_challenge(challenge_id)
    if challenge is None:
        raise PortalError("验证码已失效，请重新获取", code="code_expired")
    challenge = _validated_challenge(store, challenge_id, challenge["email"],
                                     str(session_hash or ""), str(action or ""))
    if challenge["purpose"] != "step_up":
        raise PortalError("验证码类型不匹配", code="code_mismatch")
    _consume_valid_code(store, challenge, challenge["email"], code)
    return None
