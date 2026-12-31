"""HTTP 层：路由、会话 Cookie、CSRF、限流、安全响应头、静态资源。

只用标准库 ``http.server``：门户是低并发控制面（注册、看用量、管理员操作），
不值得引入框架；数据面（模型调用）本来就不经过这里。
"""

import hashlib
import hmac
import html
import json
import math
import os
import re
import threading
import time
import traceback
from email.utils import formatdate, parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import wbportal.auth_otp as auth_otp
import wbportal.security as security
from wbportal.backup import BackupManager
from wbportal.gateway import GatewayError
from wbportal.service import CHANNEL_REQUEST_CONTROL_FIELDS, PortalError

COOKIE_NAME = "wb_portal_sid"
KEY_WRITE_PATHS = {"/api/keys/create", "/api/keys/toggle", "/api/keys/rotate", "/api/keys/delete",
                   "/api/key/provision", "/api/key/rotate"}
MAX_BODY_BYTES = 64 * 1024
STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".webmanifest": "application/manifest+json",
    ".json": "application/json; charset=utf-8",
}

ROUTES = []
MAX_CONCURRENT_REQUESTS = 64
STATIC_RATE_LIMIT = 600


class _StreamBody(object):
    """响应体为已打开的文件流；由 Handler 分块发送并在结束后关闭。"""

    def __init__(self, handle, size):
        self.handle = handle
        self.size = int(size or 0)


class _HeadBodySuppressor(object):
    """代理独立发送路径的 HEAD 写出过滤器；响应头写完后仅丢弃实体。"""

    def __init__(self, wrapped):
        self._wrapped = wrapped
        self._suppress = False

    def suppress_body(self):
        self._suppress = True

    def write(self, data):
        if self._suppress:
            return len(data)
        return self._wrapped.write(data)

    def __getattr__(self, name):
        return getattr(self._wrapped, name)


def route(method, pattern, auth="user"):
    def register(func):
        ROUTES.append((method, re.compile("^%s$" % pattern), func.__name__, auth))
        return func
    return register


class Api(object):
    """把 ``Portal`` 暴露成 JSON 接口。"""

    def __init__(self, cfg, portal, log=None):
        self.cfg = cfg
        self.portal = portal
        self.log = log or (lambda message, level="INFO": None)
        self.web_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
        self.backups = BackupManager(portal.store, on_restore=portal.reload_runtime_config,
                                     restore_lock=portal._settings_lock)
        portal.set_maintenance_gate(self.backups.access)
        self._backup_idempotency_locks = [threading.RLock() for _ in range(64)]
        self._backup_completed = {}
        self._backup_uncertain = {}
        self.request_slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        self.trusted_nets = security.parse_networks(cfg.get("trusted_proxies") or [])

    # ------------------------------------------------------------ 备份帮助
    def _backup_rate(self, ctx, scope):
        wait = self.portal.limiter.hit("backup_%s" % scope, ctx["ip"], 30, 60)
        if wait:
            raise PortalError("备份操作过于频繁，请稍后再试", status=429,
                              code="backup_rate_limited", extra={"retry_after": wait})

    def _backup_audit(self, ctx, action, target="", detail=""):
        actor_id = ctx["user"].get("id")
        if actor_id is not None and self.portal.store.user_by_id(actor_id) is None:
            actor_id = None
        self.portal.store.audit(actor_id, ctx["user"]["email"], action,
                                target=target, ip=ctx["ip"], detail=detail)

    def _backup_write(self, ctx, scope, operation, action):
        payload = ctx["payload"] or {}
        key = str(payload.get("idempotency_key") or
                  ctx["headers"].get("Idempotency-Key") or "").strip()
        if not key or len(key) > 128:
            raise PortalError("备份写操作需要有效的幂等键", code="idempotency_key_required")
        request_hash = hashlib.sha256(json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        stripe = int(request_hash[:8], 16) % len(self._backup_idempotency_locks)
        # 同一进程内覆盖检查—副作用—记录全过程；跨进程再由下面的唯一索引
        # 原子占位保证只有一个请求能进入副作用。
        with self._backup_idempotency_locks[stripe]:
            return self._backup_write_locked(ctx, scope, key, request_hash, operation, action)

    def _backup_write_locked(self, ctx, scope, key, request_hash, operation, action):
        self._backup_rate(ctx, scope)
        actor_id = ctx["user"].get("id")
        cache_key = (actor_id, scope, key)
        cached = self._backup_completed.get(cache_key)
        if cached is not None:
            if cached[0] != request_hash:
                raise PortalError("幂等键已用于不同请求", status=409, code="idempotency_conflict")
            result = dict(cached[1])
            result["replayed"] = True
            return result
        if cache_key in self._backup_uncertain:
            raise PortalError("恢复状态不确定，请检查数据库后使用新的幂等键",
                              status=409, code="idempotency_in_progress",
                              extra={"retry_after": 5})
        # 备份写操作统一强制 step-up；已完成请求在上面直接重放，不重复验证码。
        self._step_up(ctx, "admin_backup_write")
        actor_exists = actor_id is not None and self.portal.store.user_by_id(actor_id) is not None
        claimed = False
        if actor_exists:
            cursor = self.portal.store.execute(
                """INSERT OR IGNORE INTO idempotency_records(user_id, scope, idempotency_key,
                       request_hash, response_json, status, created_at, expires_at)
                   VALUES(?,?,?,?,'',102,?,?)""",
                (actor_id, scope, key, request_hash, time.time(), time.time() + 86400))
            claimed = cursor.rowcount == 1
        previous = self.portal.store.one(
            "SELECT * FROM idempotency_records WHERE user_id = ? AND scope = ? AND idempotency_key = ?",
            (actor_id, scope, key))
        if previous is not None and not claimed:
            if previous["request_hash"] != request_hash:
                raise PortalError("幂等键已用于不同请求", status=409, code="idempotency_conflict")
            if previous["status"] != 200:
                message = ("恢复状态不确定，请检查数据库与自动备份后使用新的幂等键"
                           if action == "backup_restore" else "操作仍在进行，请稍后重试")
                raise PortalError(message, status=409, code="idempotency_in_progress",
                                  extra={"retry_after": 5})
            result = json.loads(previous["response_json"])
            result["replayed"] = True
            return result
        try:
            result = operation()
        except Exception as exc:
            # 非恢复操作可安全释放占位并重试；恢复失败后保留 started，
            # 防止调用方在未知写回结果时重复执行恢复。
            safe_retry = action != "backup_restore" or (
                isinstance(exc, PortalError) and exc.code in {
                    "restore_confirmation_required", "backup_not_found", "backup_unavailable",
                    "invalid_backup_path", "backup_integrity_failed", "backup_failed"})
            if claimed and safe_retry:
                self.portal.store.execute(
                    "DELETE FROM idempotency_records WHERE user_id = ? AND scope = ? AND idempotency_key = ?",
                    (actor_id, scope, key))
            elif action == "backup_restore":
                self._backup_uncertain[cache_key] = request_hash
            detail = json.dumps({"status": "failed", "error_type": type(exc).__name__})
            if action != "backup_restore":
                self._backup_audit(ctx, action + "_failed", detail=detail)
            raise
        result.setdefault("warnings", [])
        if claimed:
            try:
                cursor = self.portal.store.execute(
                    """UPDATE idempotency_records SET response_json = ?, status = 200
                       WHERE user_id = ? AND scope = ? AND idempotency_key = ? AND status = 102""",
                    (json.dumps(result, ensure_ascii=False, separators=(",", ":")),
                     actor_id, scope, key))
                if action == "backup_restore" and cursor.rowcount == 0 and actor_exists:
                    # 恢复会用快照覆盖当前库，started 占位可能随旧库消失；
                    # 完成后显式补回终态，防止同一请求再次执行恢复。
                    self.portal.store.execute(
                        """INSERT OR IGNORE INTO idempotency_records(user_id, scope, idempotency_key,
                               request_hash, response_json, status, created_at, expires_at)
                           VALUES(?,?,?,?,?,200,?,?)""",
                        (actor_id, scope, key, request_hash,
                         json.dumps(result, ensure_ascii=False, separators=(",", ":")),
                         time.time(), time.time() + 86400))
            except Exception as exc:
                result["replay_safe"] = False
                result["warnings"].append("幂等结果写入失败：%s" % type(exc).__name__)
        else:
            result["replay_safe"] = False
            result["warnings"].append("当前管理员不在快照中，幂等记录未持久化")
        status = "partial" if (result["warnings"] or result.get("restart_required")
                               or result.get("replay_safe") is False) else "success"
        audit_detail = {"status": status}
        audit_detail.update(result)
        try:
            self._backup_audit(ctx, action, detail=json.dumps(audit_detail, ensure_ascii=False))
        except Exception as exc:
            result["warnings"].append("审计写入失败：%s" % type(exc).__name__)
        if len(self._backup_completed) >= 512:
            self._backup_completed.clear()
        self._backup_completed[cache_key] = (request_hash, dict(result))
        return result

    # ------------------------------------------------------------ 帮助
    @staticmethod
    def _require_password_string(value, code):
        """JSON 类型错误按各接口既有校验错误码返回 400，而不是散列时崩溃。"""
        if value is not None and not isinstance(value, str):
            raise PortalError("密码必须是字符串", status=400, code=code)

    def public_user(self, user, ctx):
        data = self.portal.public_user(user)
        data["gateway"] = {
            "base_url": security.gateway_base_url(self.cfg, ctx["headers"], ctx["peer"]),
            "models_path": self.cfg["public_gateway_path"] + "/models",
        }
        data["csrf"] = ctx.get("csrf") or ""
        return data

    # ------------------------------------------------------------ 公共
    @route("GET", r"/api/public/config", auth="public")
    def public_config(self, ctx):
        import wbportal.config as config
        payload = config.public_config(self.cfg)
        payload["gateway_base_url"] = security.gateway_base_url(
            self.cfg, ctx["headers"], ctx["peer"])
        return 200, payload

    @route("GET", r"/api/public/models", auth="public")
    def public_models(self, ctx):
        models = self.portal.public_models()
        sync = self.portal.store.setting_json("models_sync", {}) or {}
        return 200, {"ok": True, "data": {
            "models": models,
            "updated_at": sync.get("at"),
            "stale": sync.get("ok") is not True,
        }}

    @route("GET", r"/api/public/status", auth="public")
    def public_status(self, ctx):
        return 200, {"ok": True, "data": self.portal.public_status()}

    @route("GET", r"/api/public/announcements", auth="public")
    def public_announcements(self, ctx):
        return 200, {"ok": True, "data": {
            "announcements": self.portal.public_announcements()}}

    @route("POST", r"/api/auth/register/start", auth="public")
    def register_start(self, ctx):
        payload = ctx["payload"]
        self._require_password_string(payload.get("password"), "weak_password")
        result = self.portal.register_start(
            payload.get("email"), payload.get("password"),
            payload.get("fingerprint"), payload.get("invite_code"),
            ctx["ip"], ctx["ua"], payload.get("referral_invite_code"))
        return 200, {"ok": True, "data": result}

    @route("POST", r"/api/auth/register/verify", auth="public")
    def register_verify(self, ctx):
        payload = ctx["payload"]
        result = self.portal.register_verify(
            payload.get("email"), payload.get("code"),
            payload.get("fingerprint"), ctx["ip"], ctx["ua"],
            payload.get("referral_invite_code"))
        user = self.portal.store.user_by_id(result["user"]["id"])
        token, csrf = self.portal.create_session(user, ctx["ip"], ctx["ua"])
        body = {"ok": True, "data": {"user": self.public_user(user, ctx),
                                     "api_key": result.get("api_key") or "",
                                     "warning": result.get("warning") or ""}}
        return 200, body, [("Set-Cookie", self._cookie(token, ctx))]

    @route("POST", r"/api/auth/register/resend", auth="public")
    def register_resend(self, ctx):
        payload = ctx["payload"]
        result = self.portal.register_resend(payload.get("email"), ctx["ip"])
        return 200, {"ok": True, "data": result}

    def _login_challenge(self, ctx):
        payload = ctx["payload"]
        self._require_password_string(payload.get("password"), "invalid_credentials")
        result = self.portal.start_login_otp(
            payload.get("email"), payload.get("password"), payload.get("totp"),
            ctx["ip"], ctx["ua"], fingerprint=payload.get("fingerprint"))
        if result.get("authenticated"):
            user = result["user"]
            token, csrf = self.portal.create_session(user, ctx["ip"], ctx["ua"])
            body = {"ok": True, "data": {"user": self.public_user(user, ctx),
                                         "api_key": "", "warning": "",
                                         "authenticated": True,
                                         "method": result.get("method") or ""}}
            return 200, body, [("Set-Cookie", self._cookie(token, ctx))]
        return 200, {"ok": True, "data": result}

    @route("POST", r"/api/auth/login", auth="public")
    def login(self, ctx):
        # 兼容旧页面/客户端：此入口也只发起挑战，不再直接建立会话。
        return self._login_challenge(ctx)

    @route("POST", r"/api/auth/login/start", auth="public")
    def login_start(self, ctx):
        return self._login_challenge(ctx)

    @route("POST", r"/api/auth/login/verify", auth="public")
    def login_verify(self, ctx):
        payload = ctx["payload"]
        user = self.portal.verify_login_otp(
            payload.get("id") or payload.get("challenge_id"), payload.get("email"),
            payload.get("code"), fingerprint=payload.get("fingerprint"))
        token, csrf = self.portal.create_session(user, ctx["ip"], ctx["ua"])
        body = {"ok": True, "data": {"user": self.public_user(user, ctx),
                                     "api_key": "", "warning": ""}}
        return 200, body, [("Set-Cookie", self._cookie(token, ctx))]

    def _step_up(self, ctx, action):
        payload = ctx["payload"] or {}
        query = ctx.get("query") or {}
        headers = ctx.get("headers") or {}

        def pick(name, header=None):
            value = payload.get(name)
            if value in (None, ""):
                raw = query.get(name)
                value = raw[0] if isinstance(raw, list) and raw else (raw if isinstance(raw, str) else "")
            if value in (None, "") and header:
                value = headers.get(header) or ""
            return value

        session_hash = (ctx.get("token_digest") or
                        security.token_digest(ctx.get("token") or ""))
        if self.portal.step_up_grace_valid(session_hash, action):
            return
        challenge_id = pick("step_up_challenge_id",
                            "X-Step-Up-Challenge-Id") or payload.get("id")
        code = pick("step_up_code", "X-Step-Up-Code") or payload.get("code")
        if not challenge_id or not code:
            raise PortalError("此操作需要邮箱验证码", status=403, code="step_up_required")
        actor = ctx.get("user") or {}
        try:
            self.portal.verify_step_up_otp(challenge_id, session_hash, action, code)
        except PortalError as exc:
            try:
                self.portal.store.audit(
                    actor.get("id"), actor.get("email") or "", "step_up_failed",
                    target=str(action or ""), ip=ctx.get("ip") or "",
                    detail=json.dumps({"action": action, "challenge_id": str(challenge_id)[:64],
                                       "result": exc.code}, ensure_ascii=False))
            except Exception:
                pass
            # 保留验证失败的真实错误码/状态/附加字段，便于前端区分过期、锁定与错误验证码。
            raise
        try:
            self.portal.store.audit(
                actor.get("id"), actor.get("email") or "", "step_up_verified",
                target=str(action or ""), ip=ctx.get("ip") or "",
                detail=json.dumps({"action": action, "challenge_id": str(challenge_id)[:64],
                                   "result": "success"}, ensure_ascii=False))
        except Exception:
            pass
        self.portal.grant_step_up_grace(session_hash, action)

    def _step_up_action_allowed(self, ctx, action):
        if ctx["user"].get("must_change_password") and action != "auth_password":
            raise PortalError("请先修改临时密码", status=403, code="password_change_required")

    def _admin_step_up_payload(self, ctx, action):
        self._step_up(ctx, action)
        return {key: value for key, value in (ctx["payload"] or {}).items()
                if key not in CHANNEL_REQUEST_CONTROL_FIELDS}

    def _channel_step_up_or_replay(self, ctx, action, scope, request):
        """已完成请求可直接重放；未完成请求仍必须重新做邮箱 step-up。"""
        payload = ctx["payload"] or {}
        key = payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key")
        key = self.portal._normalize_idempotency_key(key)
        cached = self.portal._channel_replay(ctx["user"], scope, key, request)
        if cached is not None:
            return 200, {"ok": True, "data": cached}
        self._step_up(ctx, action)
        return None

    @route("POST", r"/api/auth/step-up/start")
    def step_up_start(self, ctx):
        action = (ctx["payload"] or {}).get("action")
        self._step_up_action_allowed(ctx, action)
        challenge = self.portal.start_step_up_otp(
            ctx["user"], ctx["token_digest"], action, ctx["ip"], ctx["ua"])
        return 200, {"ok": True, "data": challenge}

    @route("POST", r"/api/auth/step-up/verify")
    def step_up_verify(self, ctx):
        payload = ctx["payload"] or {}
        self._step_up_action_allowed(ctx, payload.get("action"))
        self._step_up(ctx, payload.get("action"))
        return 200, {"ok": True}

    @route("POST", r"/api/auth/logout", auth="public")
    def logout(self, ctx):
        self.portal.logout(ctx.get("token") or "")
        return 200, {"ok": True}, [("Set-Cookie", self._cookie("", ctx, expire=True))]

    @route("GET", r"/api/health", auth="public")
    def health(self, ctx):
        return 200, {"ok": True}

    # ------------------------------------------------------------ 当前用户
    @route("GET", r"/api/me")
    def me(self, ctx):
        return 200, {"ok": True, "data": self.public_user(ctx["user"], ctx)}

    @route("GET", r"/api/invites")
    def invites(self, ctx):
        return 200, {"ok": True, "data": self.portal.invite_center(ctx["user"])}

    @route("POST", r"/api/auth/password")
    def password(self, ctx):
        self._step_up(ctx, "auth_password")
        payload = ctx["payload"] or {}
        self._require_password_string(payload.get("current"), "invalid_password")
        self._require_password_string(payload.get("new"), "weak_password")
        revoke_keys = payload.get("revoke_keys") is True
        result = self.portal.change_password(
            ctx["user"], payload.get("current"), payload.get("new"),
            revoke_keys=revoke_keys, ip=ctx["ip"])
        return 200, {"ok": True, "data": {"relogin": True,
                                           "revoke_keys": result["revoke_keys"]}}

    @route("POST", r"/api/auth/sessions/revoke-others")
    def revoke_other_sessions(self, ctx):
        self._step_up(ctx, "session_revoke")
        data = self.portal.revoke_other_sessions(
            ctx["user"], ctx.get("token_digest") or security.token_digest(ctx.get("token") or ""),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/auth/totp/start")
    def totp_start(self, ctx):
        payload = ctx["payload"] or {}
        self._require_password_string(payload.get("password"), "invalid_password")
        data = self.portal.start_totp(
            ctx["user"], payload.get("password"), payload.get("totp"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/auth/totp/enable")
    def totp_enable(self, ctx):
        payload = ctx["payload"] or {}
        data = self.portal.enable_totp(ctx["user"], payload.get("code"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/auth/totp/disable")
    def totp_disable(self, ctx):
        self._step_up(ctx, "totp_reset")
        payload = ctx["payload"] or {}
        self._require_password_string(payload.get("password"), "invalid_password")
        data = self.portal.disable_totp(
            ctx["user"], payload.get("password"), payload.get("totp"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 支付订单
    @route("GET", r"/api/payment/products")
    def payment_products(self, ctx):
        return 200, {"ok": True, "data": self.portal.payment_products(ctx["user"])}

    @route("POST", r"/api/payment/orders")
    def payment_orders_create(self, ctx):
        payload = ctx["payload"] or {}
        key = payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key")
        data = self.portal.create_payment_order(
            ctx["user"], payload, key, ctx["ip"], ctx["origin"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/payment/orders/(?P<order_no>[^/]+)/checkout")
    def payment_order_checkout(self, ctx, order_no):
        payload = ctx["payload"] or {}
        data = self.portal.resume_payment_checkout(
            ctx["user"], order_no, bool(payload.get("want_qr")), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/payment/orders/(?P<order_no>[^/]+)/cancel")
    def payment_order_cancel(self, ctx, order_no):
        data = self.portal.cancel_payment_order(ctx["user"], order_no, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/payment/orders")
    def payment_orders(self, ctx):
        limit = self._int(ctx["query"].get("limit"), 50, 1, 100)
        offset = self._int(ctx["query"].get("offset"), 0, 0, 1000000)
        data = self.portal.list_payment_orders(ctx["user"], limit, offset)
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/payment/orders/(?P<order_no>[^/]+)")
    def payment_order(self, ctx, order_no):
        return 200, {"ok": True, "data": self.portal.get_payment_order(ctx["user"], order_no)}

    @route("POST", r"/api/payment/orders/(?P<order_no>[^/]+)/refresh")
    def payment_order_refresh(self, ctx, order_no):
        data = self.portal.refresh_payment_order(ctx["user"], order_no)
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/payment/orders/(?P<order_no>[^/]+)/refund-request")
    def payment_refund_request(self, ctx, order_no):
        payload = ctx["payload"] or {}
        key = payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key")
        data = self.portal.request_payment_refund(
            ctx["user"], order_no, payload.get("reason"), key, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/payment/alipay/notify", auth="public")
    def payment_alipay_notify(self, ctx):
        result = self.portal.handle_alipay_notify(ctx["payload"], ctx["ip"])
        if result.get("ok") is True:
            return 200, b"success", [("Content-Type", "text/plain; charset=utf-8")]
        status = 500 if result.get("status") == "delivery_failed" else 400
        return status, b"failure", [("Content-Type", "text/plain; charset=utf-8")]

    @route("POST", r"/api/payment/zhiweipay/notify", auth="public")
    def payment_zhiweipay_notify(self, ctx):
        result = self.portal.handle_zhiweipay_notify(
            ctx.get("raw_body") or b"", ctx.get("headers"), ctx["ip"])
        if result.get("ok") is True:
            if result.get("status") == "accepted":
                return 200, {"ok": True, "status": "accepted"}
            return 500, {"ok": False, "error": "processing_failed",
                         "message": "支付通知处理失败，请稍后重试"}
        status_value = result.get("status")
        if status_value == "provider_unavailable":
            return 503, {"ok": False, "error": "provider_unavailable",
                         "message": "支付通道暂不可用"}
        if status_value == "processing_failed":
            return 500, {"ok": False, "error": "processing_failed",
                         "message": "支付通知处理失败，请稍后重试"}
        return 401, {"ok": False, "error": "invalid_signature", "message": "签名校验失败"}

    @route("GET", r"/api/payment/alipay/return", auth="public")
    def payment_alipay_return(self, ctx):
        values = ctx["query"].get("out_trade_no") or []
        order_no = values[0] if values and isinstance(values[0], str) else ""
        # 无论订单是否存在都统一 303 回首页，避免通过同步回跳接口枚举订单号。
        if (len(order_no) <= 64 and re.fullmatch(r"[A-Za-z0-9_-]+", order_no)
                and self.portal.store.order_by_no(order_no) is not None):
            return 303, b"", [("Location", "/?payment-return=" + order_no)]
        return 303, b"", [("Location", "/")]

    @route("POST", r"/api/payment/plan-change")
    def payment_plan_change(self, ctx):
        data = self.portal.request_plan_change(
            ctx["user"], ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 模型广场
    @route("GET", r"/api/models")
    def models(self, ctx):
        items = self.portal.models_for_user(ctx["user"])
        out = [{
            "id": item["id"],
            "name": item.get("name") or item["id"],
            "description": item.get("description") or "",
            "context_length": int(item.get("context_length") or 0),
            "max_output": int(item.get("max_output") or 0),
            "capabilities": item.get("capabilities") or {},
            "tags": item.get("tags") or [],
            "vendor": item.get("vendor") or "",
            "tier": item.get("tier") or "free",
            "sources": item.get("sources") or [],
        } for item in items]
        sync = self.portal.store.setting_json("models_sync", {}) or {}
        context = self.portal.model_access_context(ctx["user"])
        return 200, {"ok": True, "data": {
            "models": out,
            "updated_at": sync.get("at"),
            "stale": not bool(sync.get("ok")),
            "pool": context["pool"],
            "channel_order": context["channel_order"],
        }}

    # ------------------------------------------------------------ 用量
    @staticmethod
    def _public_usage_data(data):
        result = dict(data)
        ledger = result.get("ledger")
        if isinstance(ledger, dict):
            ledger = dict(ledger)
            ledger.pop("last_error", None)
            result["ledger"] = ledger
        return result

    @route("GET", r"/api/usage")
    def usage(self, ctx):
        days = self._int(ctx["query"].get("days"), 30, 7, 90)
        data = self.portal.usage_overview(
            ctx["user"], days, key_id=self._query_text(ctx["query"].get("key_id")),
            model=self._query_text(ctx["query"].get("model")))
        data["quota"] = self.public_user(ctx["user"], ctx)["quota"]
        return 200, {"ok": True, "data": self._public_usage_data(data)}

    @route("GET", r"/api/usage/recent")
    def usage_recent(self, ctx):
        page = self._int(ctx["query"].get("page"), 1, 1, 10000)
        data = self.portal.key_usage_rows(
            ctx["user"], page=page,
            key_id=self._query_text(ctx["query"].get("key_id")),
            model=self._query_text(ctx["query"].get("model")))
        return 200, {"ok": True, "data": self._public_usage_data(data)}

    # ------------------------------------------------------------ Key
    @route("GET", r"/api/key")
    def key(self, ctx):
        return 200, {"ok": True, "data": self.public_user(ctx["user"], ctx)["key"]}

    @route("POST", r"/api/key/provision")
    def key_provision(self, ctx):
        self._step_up(ctx, "key_create")
        user = ctx["user"]
        secret = self.portal.provision_key(user, only_if_missing=True) or ""
        self.portal.store.audit(user["id"], user["email"], "key_self_provision",
                                target=user.get("key_id") or "", ip=ctx["ip"],
                                detail="用户补开 Key（已有有效 Key 时不轮换）")
        return 200, {"ok": True, "data": {
            "api_key": secret,
            "key": self.public_user(self.portal.store.user_by_id(user["id"]), ctx)["key"]}}

    @route("POST", r"/api/key/rotate")
    def key_rotate(self, ctx):
        self._step_up(ctx, "key_rotate")
        user = ctx["user"]
        self._require_password_string(ctx["payload"].get("password"), "invalid_password")
        if not security.verify_password(ctx["payload"].get("password") or "",
                                        user["password_hash"]):
            raise PortalError("密码不正确", status=401, code="invalid_password")
        secret = self.portal.rotate_key(user)
        self.portal.store.audit(user["id"], user["email"], "key_rotate",
                                target=user.get("key_id") or "", ip=ctx["ip"],
                                detail="用户自助轮换 Key")
        return 200, {"ok": True, "data": {
            "api_key": secret,
            "key": self.public_user(self.portal.store.user_by_id(user["id"]), ctx)["key"]}}

    # ------------------------------------------------------------ 多 Key
    @route("GET", r"/api/keys")
    def keys(self, ctx):
        keys = self.portal.list_api_keys(ctx["user"])
        return 200, {"ok": True, "data": {
            "keys": keys, "primary_key_id": ctx["user"].get("key_id") or "",
            "reveal": self.portal.key_reveal_quota(ctx["user"])}}

    @route("POST", r"/api/keys/create")
    def keys_create(self, ctx):
        self._step_up(ctx, "key_create")
        data = self.portal.create_api_key(
            ctx["user"], ctx["payload"].get("name"),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/keys/toggle")
    def keys_toggle(self, ctx):
        self._step_up(ctx, "key_create")
        data = self.portal.toggle_api_key(
            ctx["user"], ctx["payload"].get("id") or ctx["payload"].get("gateway_key_id"),
            ctx["payload"].get("enabled"),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/keys/reveal")
    def keys_reveal(self, ctx):
        payload = ctx["payload"] or {}
        data = self.portal.reveal_api_key(
            ctx["user"], payload.get("id") or payload.get("gateway_key_id"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/keys/rotate")
    def keys_rotate(self, ctx):
        self._step_up(ctx, "key_rotate")
        data = self.portal.rotate_api_key(
            ctx["user"], ctx["payload"].get("id") or ctx["payload"].get("gateway_key_id"),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/keys/delete")
    def keys_delete(self, ctx):
        self._step_up(ctx, "key_delete")
        data = self.portal.delete_api_key(
            ctx["user"], ctx["payload"].get("id") or ctx["payload"].get("gateway_key_id"),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 兑换码
    @route("POST", r"/api/redeem")
    def redeem(self, ctx):
        data = self.portal.redeem_code(
            ctx["user"], ctx["payload"].get("code"),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/redeem-codes", auth="admin")
    def admin_redeem_codes(self, ctx):
        page = self._int(ctx["query"].get("page"), 1, 1, 100000)
        page_size = self._int(ctx["query"].get("page_size"), 50, 1, 100)
        raw_kind = ctx["query"].get("kind") or ""
        kind = (raw_kind[0] if isinstance(raw_kind, list) else raw_kind)
        raw_search = ctx["query"].get("q") or ""
        search = (raw_search[0] if isinstance(raw_search, list) else raw_search).strip()
        raw_enabled = ctx["query"].get("enabled")
        enabled = None
        if raw_enabled:
            value = raw_enabled[0] if isinstance(raw_enabled, list) else raw_enabled
            if value in ("1", "true"):
                enabled = True
            elif value in ("0", "false"):
                enabled = False
        data = self.portal.admin_list_redeem_codes(search, kind, enabled, page, page_size)
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/redeem-codes", auth="admin")
    def admin_redeem_codes_create(self, ctx):
        self._step_up(ctx, "admin_redeem_write")
        data = self.portal.admin_generate_redeem_codes(
            ctx["user"], ctx["payload"] or {},
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/redeem-codes/(?P<code_id>\d+)/toggle", auth="admin")
    def admin_redeem_codes_toggle(self, ctx, code_id):
        self._step_up(ctx, "admin_redeem_write")
        data = self.portal.admin_set_redeem_code_enabled(
            ctx["user"], int(code_id), ctx["payload"].get("enabled"),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 公告
    @route("GET", r"/api/admin/announcements", auth="admin")
    def admin_announcements(self, ctx):
        page = self._int(ctx["query"].get("page"), 1, 1, 100000)
        page_size = self._int(ctx["query"].get("page_size"), 50, 1, 100)
        raw_search = ctx["query"].get("q") or ""
        search = (raw_search[0] if isinstance(raw_search, list) else raw_search).strip()
        raw_state = ctx["query"].get("state") or ""
        state = (raw_state[0] if isinstance(raw_state, list) else raw_state).strip()
        enabled = self._query_bool(ctx["query"].get("enabled"))
        pinned = self._query_bool(ctx["query"].get("pinned"))
        data = self.portal.admin_list_announcements(
            search, enabled, pinned, state, page, page_size)
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/announcements", auth="admin")
    def admin_announcements_create(self, ctx):
        self._step_up(ctx, "admin_announcement_write")
        data = self.portal.admin_create_announcement(
            ctx["user"], ctx["payload"] or {},
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("PATCH", r"/api/admin/announcements/(?P<announcement_id>\d+)", auth="admin")
    def admin_announcements_update(self, ctx, announcement_id):
        self._step_up(ctx, "admin_announcement_write")
        data = self.portal.admin_update_announcement(
            ctx["user"], int(announcement_id), ctx["payload"] or {},
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("DELETE", r"/api/admin/announcements/(?P<announcement_id>\d+)", auth="admin")
    def admin_announcements_delete(self, ctx, announcement_id):
        self._step_up(ctx, "admin_announcement_write")
        data = self.portal.admin_delete_announcement(
            ctx["user"], int(announcement_id),
            ctx["payload"].get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 备份恢复
    @route("GET", r"/api/admin/backups", auth="admin")
    def admin_backups(self, ctx):
        self._backup_rate(ctx, "list")
        data = self.backups.list()
        self._backup_audit(ctx, "backup_list", detail="共 %d 份" % len(data))
        return 200, {"ok": True, "data": {"backups": data, "total": len(data)}}

    @route("POST", r"/api/admin/backups", auth="admin")
    def admin_backup_create(self, ctx):
        data = self._backup_write(
            ctx, "backup_create",
            lambda: self.backups.create(created_by=ctx["user"]["id"]), "backup_create")
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/backups/(?P<backup_id>\d+)/download", auth="admin")
    def admin_backup_download(self, ctx, backup_id):
        self._step_up(ctx, "admin_backup_write")
        self._backup_rate(ctx, "download")
        filename, handle, size = self.backups.open_download_handle(backup_id)
        try:
            self._backup_audit(ctx, "backup_download", target=backup_id,
                               detail=json.dumps({"filename": filename}, ensure_ascii=False))
        except Exception:
            handle.close()
            raise
        headers = [("Content-Disposition", 'attachment; filename="%s"' % filename),
                   ("Content-Type", "application/octet-stream"),
                   ("Cache-Control", "no-store")]
        return 200, _StreamBody(handle, size), headers

    @route("DELETE", r"/api/admin/backups/(?P<backup_id>\d+)", auth="admin")
    def admin_backup_delete(self, ctx, backup_id):
        data = self._backup_write(
            ctx, "backup_delete_%s" % backup_id,
            lambda: self.backups.delete(backup_id), "backup_delete")
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/backups/cleanup", auth="admin")
    def admin_backup_cleanup(self, ctx):
        keep = (ctx["payload"] or {}).get("keep", 10)
        data = self._backup_write(
            ctx, "backup_cleanup", lambda: self.backups.cleanup(keep), "backup_cleanup")
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/backups/(?P<backup_id>\d+)/restore", auth="admin")
    def admin_backup_restore(self, ctx, backup_id):
        payload = ctx["payload"] or {}
        data = self._backup_write(
            ctx, "backup_restore_%s" % backup_id,
            lambda: self.backups.restore(backup_id, payload.get("confirm"), ctx["user"]),
            "backup_restore")
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 渠道与账号
    @route("GET", r"/api/admin/channels", auth="admin")
    def admin_channels(self, ctx):
        return 200, {"ok": True, "data": self.portal.list_channels(ctx["user"])}

    @route("POST", r"/api/admin/channels/sync", auth="admin")
    def admin_channels_sync(self, ctx):
        payload = ctx["payload"] or {}
        request = {"payload": self.portal._channel_request(payload)}
        replay = self._channel_step_up_or_replay(ctx, "admin_channel_config", "channel_sync", request)
        if replay is not None:
            return replay
        def operation():
            response = self.portal.sync_channel_control()
            # 保留真实响应与幂等终态，同时让审计区分全部成功、部分失败和失败。
            return {"response": response,
                    "ok": isinstance(response, dict) and response.get("ok") is True}

        data = self.portal._run_channel_write(
            ctx["user"], "channel_sync",
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"),
            request, ctx["ip"], "channel_sync", operation, lambda result: None)
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/channels", auth="admin")
    def admin_channels_save(self, ctx):
        payload = ctx["payload"] or {}
        request = {"payload": self.portal._channel_request(payload)}
        replayed = self._channel_step_up_or_replay(
            ctx, "admin_channel_config", "channel_config", request)
        if replayed is not None:
            return replayed
        data = self.portal.save_channel(
            ctx["user"], payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/channels/(?P<channel_id>\d+)/accounts", auth="admin")
    def admin_channel_accounts(self, ctx, channel_id):
        data = self.portal.list_channel_accounts(ctx["user"], int(channel_id))
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/channels/(?P<channel_id>\d+)/test", auth="admin")
    def admin_channel_test(self, ctx, channel_id):
        payload = ctx["payload"] or {}
        channel_id = int(channel_id)
        request = {"channel_id": channel_id, "payload": self.portal._channel_request(payload)}
        replayed = self._channel_step_up_or_replay(
            ctx, "admin_channel_config", "channel_test:%d" % channel_id, request)
        if replayed is not None:
            return replayed
        data = self.portal.test_channel(
            ctx["user"], channel_id, payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/channels/(?P<channel_id>\d+)/accounts/(?P<account_id>[^/]+)/(?P<action>[a-z]+)", auth="admin")
    def admin_channel_account_action(self, ctx, channel_id, account_id, action):
        payload = ctx["payload"] or {}
        channel_id = int(channel_id)
        action = str(action or "").strip().lower()
        account_id = str(account_id or "").strip()
        request = {"channel_id": channel_id, "account_id": account_id, "action": action,
                   "payload": self.portal._channel_request(payload)}
        scope = "channel_account:%d:%s:%s" % (channel_id, account_id, action)
        replayed = self._channel_step_up_or_replay(ctx, "admin_channel_account", scope, request)
        if replayed is not None:
            return replayed
        data = self.portal.channel_account_action(
            ctx["user"], channel_id, action, payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"],
            account_id=account_id)
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 模型来源与映射
    @route("GET", r"/api/admin/model-aliases", auth="admin")
    def admin_model_aliases(self, ctx):
        data = self.portal.list_model_sources(ctx["user"])
        return 200, {"ok": True, "data": {"aliases": data["aliases"],
                                          "unified_models": data["unified_models"]}}

    @route("GET", r"/api/admin/model-sources", auth="admin")
    def admin_model_sources(self, ctx):
        return 200, {"ok": True, "data": self.portal.list_model_sources(ctx["user"])}

    @route("POST", r"/api/admin/model-aliases", auth="admin")
    def admin_model_aliases_save(self, ctx):
        payload = ctx["payload"] or {}
        try:
            channel_id = int(payload.get("channel_id"))
        except (TypeError, ValueError, OverflowError):
            channel_id = payload.get("channel_id")
        request = {
            "canonical_model": str(payload.get("canonical_model") or "").strip(),
            "channel_id": channel_id,
            "source_model": str(payload.get("source_model") or "").strip(),
            "display_name": str(payload.get("display_name") or "").strip(),
            "enabled": payload.get("enabled", True),
            "note": str(payload.get("note") or "").strip(),
        }
        scope = "model_mapping:%s:%s:%s" % (str(payload.get("canonical_model") or "").strip(),
                                            channel_id, str(payload.get("source_model") or "").strip())
        replayed = self._channel_step_up_or_replay(ctx, "model_mapping", scope, request)
        if replayed is not None:
            return replayed
        data = self.portal.save_model_alias(
            ctx["user"], payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 负载池
    @route("GET", r"/api/admin/pools", auth="admin")
    def admin_pools(self, ctx):
        return 200, {"ok": True, "data": self.portal.list_pools(ctx["user"])}

    @route("POST", r"/api/admin/pools", auth="admin")
    def admin_pools_save(self, ctx):
        payload = ctx["payload"] or {}
        pool_id = payload.get("id")
        if pool_id not in (None, ""):
            try:
                pool_id = str(int(pool_id))
            except (TypeError, ValueError, OverflowError):
                pool_id = str(pool_id)
        scope = "pool_manage:%s" % (pool_id if pool_id not in (None, "") else "new")
        request = {"payload": self.portal._channel_request(payload)}
        replayed = self._channel_step_up_or_replay(ctx, "pool_manage", scope, request)
        if replayed is not None:
            return replayed
        data = self.portal.save_pool(
            ctx["user"], payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/users/(?P<user_id>\d+)/pool", auth="admin")
    def admin_user_pool(self, ctx, user_id):
        payload = ctx["payload"] or {}
        user_id = int(user_id)
        request = {"user_id": user_id, "pool_id": payload.get("pool_id")}
        replayed = self._channel_step_up_or_replay(
            ctx, "user_pool", "user_pool:%d" % user_id, request)
        if replayed is not None:
            return replayed
        data = self.portal.assign_user_pool(
            ctx["user"], user_id, payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    # ------------------------------------------------------------ 管理后台
    @route("GET", r"/api/admin/plans", auth="admin")
    def admin_plans(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_plans()}

    @route("PATCH", r"/api/admin/plans/(?P<plan_id>[^/]+)", auth="admin")
    def admin_update_plan(self, ctx, plan_id):
        payload = ctx["payload"] or {}
        if "pool_id" in payload:
            request = {"plan_id": plan_id, "fields": self.portal._channel_request(payload)}
            replayed = self._channel_step_up_or_replay(
                ctx, "pool_manage", "plan_pool:%s" % plan_id, request)
            if replayed is not None:
                return replayed
            # 同时修改非池字段时仍需独立的套餐配置权限校验。
            if any(name not in ("pool_id",) and name not in CHANNEL_REQUEST_CONTROL_FIELDS
                   for name in payload):
                self._step_up(ctx, "admin_plan_write")
        elif any(name not in ("monthly_tokens", "daily_tokens", "concurrency_limit")
                 and name not in ("idempotency_key", "step_up_challenge_id", "step_up_code",
                                  "id", "code")
                 for name in payload):
            self._step_up(ctx, "admin_plan_write")
        else:
            self._step_up(ctx, "admin_user_quota")
        data = self.portal.admin_update_plan(
            ctx["user"], plan_id, payload, ctx["ip"],
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"))
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/weight-policy", auth="admin")
    def admin_weight_policy(self, ctx):
        return 200, {"ok": True, "data": self.portal.weight_policy()}

    @route("PATCH", r"/api/admin/weight-policy", auth="admin")
    def admin_update_weight_policy(self, ctx):
        self._step_up(ctx, "admin_weight_policy")
        data = self.portal.admin_update_weight_policy(ctx["user"],
                                                      ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/stats", auth="admin")
    def admin_stats(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_stats()}

    def _admin_payment_step_up_or_replay(self, ctx, action, scope, resource=None):
        payload = ctx["payload"] or {}
        key = self.portal._normalize_idempotency_key(
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"))
        request = self.portal._channel_request(payload)
        if resource:
            request = {"payload": request, "resource": resource}
        cached = self.portal._channel_replay(ctx["user"], scope, key, request)
        if cached is not None:
            return 200, {"ok": True, "data": dict(cached, replayed=True)}
        self._step_up_action_allowed(ctx, action)
        self._step_up(ctx, action)
        return None

    @route("GET", r"/api/admin/payment/orders", auth="admin")
    def admin_payment_orders(self, ctx):
        channel_id = self._query_text(ctx["query"].get("channel_id"))
        data = self.portal.admin_payment_orders(
            ctx["user"], self._int(ctx["query"].get("limit"), 50, 1, 100),
            self._int(ctx["query"].get("offset"), 0, 0, 1000000),
            self._query_text(ctx["query"].get("search")),
            self._query_text(ctx["query"].get("status")),
            channel_id=channel_id or None)
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/payment/channels", auth="admin")
    def admin_payment_channels(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_payment_channels(ctx["user"])}

    @route("POST", r"/api/admin/payment/channels", auth="admin")
    def admin_payment_channel_create(self, ctx):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_channel_write", "admin_payment_channel_write",
            resource={"channel_id": None, "action": "create"})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_channel_create(
            ctx["user"], ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("PATCH", r"/api/admin/payment/channels/(?P<channel_id>\d+)", auth="admin")
    def admin_payment_channel_update(self, ctx, channel_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_channel_write", "admin_payment_channel_write",
            resource={"channel_id": int(channel_id), "action": "update"})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_channel_update(
            ctx["user"], ctx["payload"] or {}, int(channel_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("DELETE", r"/api/admin/payment/channels/(?P<channel_id>\d+)", auth="admin")
    def admin_payment_channel_delete(self, ctx, channel_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_channel_write", "admin_payment_channel_write",
            resource={"channel_id": int(channel_id), "action": "delete"})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_channel_delete(
            ctx["user"], ctx["payload"] or {}, int(channel_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/payment/catalog", auth="admin")
    def admin_payment_catalog(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_payment_catalog(ctx["user"])}

    @route("PUT", r"/api/admin/payment/catalog", auth="admin")
    def admin_payment_catalog_update(self, ctx):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_catalog_write", "admin_payment_catalog_write")
        if replay is not None:
            return replay
        data = self.portal.admin_update_payment_catalog(
            ctx["user"], ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/payment/events", auth="admin")
    def admin_payment_events(self, ctx):
        data = self.portal.admin_payment_events(
            ctx["user"], self._int(ctx["query"].get("limit"), 50, 1, 100),
            self._int(ctx["query"].get("offset"), 0, 0, 1000000),
            self._query_text(ctx["query"].get("search")),
            self._query_text(ctx["query"].get("provider")),
            self._query_text(ctx["query"].get("verify_status")),
            self._query_text(ctx["query"].get("process_status")))
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/reconcile", auth="admin")
    def admin_payment_reconcile(self, ctx):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_reconcile", "admin_payment_reconcile")
        if replay is not None:
            return replay
        data = self.portal.admin_trigger_payment_reconcile(
            ctx["user"], ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/orders/(?P<order_id>\d+)/mark-refund", auth="admin")
    def admin_payment_mark_refund(self, ctx, order_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_mark_refund", "admin_payment_mark_refund",
            resource={"order_id": int(order_id), "action": "mark_refund"})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_mark_refund(
            ctx["user"], ctx["payload"] or {}, order_id, ctx["ip"], ctx["origin"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/orders/(?P<order_id>\d+)/query", auth="admin")
    def admin_payment_query(self, ctx, order_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_query", "admin_payment_query",
            resource={"order_id": int(order_id)})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_query(ctx["user"], ctx["payload"] or {},
                                               order_id, ctx["ip"], ctx["origin"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/orders/(?P<order_id>\d+)/refund", auth="admin")
    def admin_payment_refund(self, ctx, order_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_refund", "admin_payment_refund",
            resource={"order_id": int(order_id)})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_refund(ctx["user"], ctx["payload"] or {},
                                                order_id, ctx["ip"], ctx["origin"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/orders/(?P<order_id>\d+)/adjust-entitlement", auth="admin")
    def admin_payment_adjust_entitlement(self, ctx, order_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_entitlement_adjustment", "admin_payment_entitlement_adjustment",
            resource={"order_id": int(order_id)})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_adjust_entitlement(
            ctx["user"], ctx["payload"] or {}, order_id, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/orders/(?P<order_id>\d+)/deliver", auth="admin")
    def admin_payment_manual_deliver(self, ctx, order_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_manual_deliver", "admin_payment_manual_deliver",
            resource={"order_id": int(order_id), "action": "deliver"})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_manual_deliver(
            ctx["user"], ctx["payload"] or {}, int(order_id), ctx["ip"], ctx["origin"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/events/(?P<event_id>\d+)/retry", auth="admin")
    def admin_payment_event_retry(self, ctx, event_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_event_retry", "admin_payment_event_retry",
            resource={"event_id": int(event_id)})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_event_retry(
            ctx["user"], ctx["payload"] or {}, int(event_id), ctx["ip"], ctx["origin"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/refunds/(?P<refund_id>[^/]+)/cancel", auth="admin")
    def admin_payment_cancel_refund(self, ctx, refund_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_refund_cancel", "admin_payment_refund_cancel",
            resource={"refund_id": str(refund_id)})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_cancel_refund(
            ctx["user"], ctx["payload"] or {}, refund_id, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/payment/users/(?P<user_id>\d+)/plan-change", auth="admin")
    def admin_payment_plan_change(self, ctx, user_id):
        replay = self._admin_payment_step_up_or_replay(
            ctx, "admin_payment_plan_change", "admin_payment_plan_change",
            resource={"user_id": int(user_id)})
        if replay is not None:
            return replay
        data = self.portal.admin_payment_plan_change(
            ctx["user"], ctx["payload"] or {}, int(user_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/users", auth="admin")
    def admin_users(self, ctx):
        page = self._int(ctx["query"].get("page"), 1, 1, 100000)
        raw_search = ctx["query"].get("q") or ""
        search = (raw_search[0] if isinstance(raw_search, list) else raw_search).strip()
        return 200, {"ok": True, "data": self.portal.admin_users(search, page)}

    @route("PATCH", r"/api/admin/users/(?P<user_id>\d+)", auth="admin")
    def admin_patch_user(self, ctx, user_id):
        payload = ctx["payload"] or {}
        # 高风险字段优先且只执行一次独立验证：常规额度宽限不得覆盖角色/状态/备注，
        # 混合请求也不应要求管理员同时提供两个动作的验证码。
        if any(name in payload for name in ("role", "status", "note")):
            self._step_up(ctx, "admin_user_role")
        elif any(name in payload for name in
                 ("quota_monthly_tokens", "plan", "concurrency_limit")):
            self._step_up(ctx, "admin_user_quota")
        data = self.portal.admin_patch_user(ctx["user"], int(user_id),
                                            ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/invites/settings", auth="admin")
    def admin_invite_settings(self, ctx):
        self._step_up(ctx, "admin_invite_settings")
        data = self.portal.admin_update_invite_settings(
            ctx["user"], ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/users/(?P<user_id>\d+)/bonus", auth="admin")
    def admin_user_bonus(self, ctx, user_id):
        self._step_up(ctx, "admin_user_bonus")
        payload = ctx["payload"] or {}
        data = self.portal.admin_adjust_user_bonus(
            ctx["user"], int(user_id), payload,
            payload.get("idempotency_key") or ctx["headers"].get("Idempotency-Key"), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/users/(?P<user_id>\d+)/reset-password", auth="admin")
    def admin_reset_password(self, ctx, user_id):
        self._step_up(ctx, "admin_reset_password")
        data = self.portal.admin_reset_password(ctx["user"], int(user_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/users/(?P<user_id>\d+)/rotate-key", auth="admin")
    def admin_rotate_key(self, ctx, user_id):
        self._step_up(ctx, "key_rotate")
        data = self.portal.admin_rotate_key(ctx["user"], int(user_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/models", auth="admin")
    def admin_models(self, ctx):
        items = self.portal.admin_models()
        return 200, {"ok": True, "data": {
            "models": items, "sync": self.portal.store.setting_json("models_sync", {})}}

    @route("PATCH", r"/api/admin/models/(?P<model_id>[^/]+)", auth="admin")
    def admin_patch_model(self, ctx, model_id):
        self._step_up(ctx, "admin_model_write")
        data = self.portal.admin_patch_model(ctx["user"], model_id,
                                             ctx["payload"] or {}, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/sync/models", auth="admin")
    def admin_sync_models(self, ctx):
        self._step_up(ctx, "admin_sync_write")
        count = self.portal.sync_models(force=True)
        try:
            sync = self.portal.sync_quotas(force=True)
        except GatewayError as exc:
            sync = {"gateway_synced": False, "error": exc.message}
        return 200, {"ok": True, "data": {"count": count, "sync": sync}}

    @route("POST", r"/api/admin/sync/usage", auth="admin")
    def admin_sync_usage(self, ctx):
        self._step_up(ctx, "admin_sync_write")
        stats = self.portal.ingest_usage()
        quota_sync = self.portal.sync_quotas()
        return 200, {"ok": True, "data": {
            "rows": stats.rows, "skipped": stats.skipped, "rebuilt": stats.rebuilt,
            "events": stats.events, "error": stats.error, "ok": stats.ok,
            "gateways": stats.gateways, "totals": stats.totals,
            "sync": quota_sync}}

    @route("POST", r"/api/admin/sync/quota", auth="admin")
    def admin_sync_quota(self, ctx):
        self._step_up(ctx, "admin_sync_write")
        return 200, {"ok": True, "data": self.portal.sync_quotas(force=True)}

    @route("GET", r"/api/admin/ops", auth="admin")
    def admin_ops(self, ctx):
        return 200, {"ok": True, "data": self.portal.ops()}

    @route("GET", r"/api/admin/audit", auth="admin")
    def admin_audit(self, ctx):
        page = self._int(ctx["query"].get("page"), 1, 1, 100000)
        page_size = self._int(ctx["query"].get("page_size"), 100, 1, 100)
        values = {}
        for name in ("action", "user", "ip", "result"):
            raw = ctx["query"].get(name) or [""]
            values[name] = str(raw[0] if isinstance(raw, list) else raw).strip()
        if values["result"] not in ("", "success", "partial", "failed", "failure"):
            raise PortalError("result 只能是 success / partial / failed", code="bad_filter")
        for name in ("time_from", "time_to"):
            raw = ctx["query"].get(name) or [""]
            value = raw[0] if isinstance(raw, list) else raw
            if value in ("", None):
                values[name] = None
                continue
            try:
                values[name] = float(value)
            except (TypeError, ValueError):
                raise PortalError("时间筛选必须是 Unix 时间戳", code="bad_filter")
            if not math.isfinite(values[name]) or values[name] < 0:
                raise PortalError("时间筛选必须是有效的 Unix 时间戳", code="bad_filter")
        if (values["time_from"] is not None and values["time_to"] is not None
                and values["time_from"] > values["time_to"]):
            raise PortalError("开始时间不能晚于结束时间", code="bad_filter")
        return 200, {"ok": True, "data": self.portal.admin_audit(
            page=page, page_size=page_size, action=values["action"], user=values["user"],
            ip=values["ip"], result=values["result"], time_from=values["time_from"],
            time_to=values["time_to"])}

    @route("GET", r"/api/admin/gateways", auth="admin")
    def admin_gateways(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_gateways()}

    @route("GET", r"/api/admin/gateways/unmanaged-keys", auth="admin")
    def admin_unmanaged_keys(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_unmanaged_keys()}

    @route("POST", r"/api/admin/gateways", auth="admin")
    def admin_create_gateway(self, ctx):
        payload = self._admin_step_up_payload(ctx, "admin_gateway_write")
        data = self.portal.admin_create_gateway(ctx["user"], payload, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("PATCH", r"/api/admin/gateways/(?P<gateway_id>[0-9]+)", auth="admin")
    def admin_update_gateway(self, ctx, gateway_id):
        payload = self._admin_step_up_payload(ctx, "admin_gateway_write")
        data = self.portal.admin_update_gateway(
            ctx["user"], int(gateway_id), payload, ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("DELETE", r"/api/admin/gateways/(?P<gateway_id>[0-9]+)", auth="admin")
    def admin_delete_gateway(self, ctx, gateway_id):
        self._admin_step_up_payload(ctx, "admin_gateway_write")
        data = self.portal.admin_delete_gateway(ctx["user"], int(gateway_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("POST", r"/api/admin/gateways/(?P<gateway_id>[0-9]+)/test", auth="admin")
    def admin_test_gateway(self, ctx, gateway_id):
        self._admin_step_up_payload(ctx, "admin_gateway_write")
        data = self.portal.admin_test_gateway(ctx["user"], int(gateway_id), ctx["ip"])
        return 200, {"ok": True, "data": data}

    @route("GET", r"/api/admin/settings", auth="admin")
    def admin_settings(self, ctx):
        return 200, {"ok": True, "data": self.portal.admin_settings()}

    @route("PATCH", r"/api/admin/settings", auth="admin")
    def admin_update_settings(self, ctx):
        # 设置保存一律强制 step-up，不因字段数量或类型而豁免。
        self._step_up(ctx, "admin_settings_write")
        changed = self.portal.admin_update_settings(ctx["user"], ctx["payload"] or {},
                                                    ctx["ip"])
        return 200, {"ok": True, "data": {
            "changed": changed,
            "settings": self.portal.admin_settings(),
        }}

    @route("POST", r"/api/admin/models/bulk", auth="admin")
    def admin_models_bulk(self, ctx):
        payload = self._admin_step_up_payload(ctx, "admin_models_bulk")
        result = self.portal.admin_bulk_models(ctx["user"], payload, ctx["ip"])
        return 200, {"ok": True, "data": result}

    @route("GET", r"/api/admin/health", auth="admin")
    def admin_health(self, ctx):
        return 200, {"ok": True, "data": self.portal.health()}

    # ------------------------------------------------------------ 工具
    @staticmethod
    def _query_bool(values):
        if not values:
            return None
        value = values[0] if isinstance(values, list) else values
        if value in ("1", "true"):
            return True
        if value in ("0", "false"):
            return False
        return None

    @staticmethod
    def _query_text(values):
        if not values:
            return ""
        value = values[0] if isinstance(values, list) else values
        return str(value or "").strip()

    @staticmethod
    def _int(values, default, minimum, maximum):
        try:
            value = int((values or [""])[0])
        except (TypeError, ValueError, IndexError):
            return default
        return max(minimum, min(maximum, value))

    def _cookie(self, token, ctx, expire=False):
        secure = security.cookie_secure(self.cfg, ctx["origin"])
        parts = ["%s=%s" % (COOKIE_NAME, token or ""), "Path=/", "HttpOnly",
                 "SameSite=Lax"]
        if expire:
            parts.append("Max-Age=0")
        else:
            parts.append("Max-Age=%d" % (self.cfg["security"]["session_ttl_hours"] * 3600))
        if secure:
            parts.append("Secure")
        return "; ".join(parts)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "wb-portal"
    sys_version = ""
    timeout = 30

    api = None  # 由 make_server 注入

    # ------------------------------------------------------------ 调度
    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("GET", head=True)

    def do_POST(self):
        self._dispatch("POST")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_OPTIONS(self):
        if not self._framing_preflight():
            return
        try:
            origin = security.public_origin(self.api.cfg, self.headers,
                                            self.client_address[0] if self.client_address else "")
        except Exception:
            origin = ""
        headers = self._security_headers(origin)
        headers.append(("Allow", "GET, HEAD, POST, PATCH, PUT, DELETE, OPTIONS"))
        self._send(204, b"", headers)

    def handle_one_request(self):
        # 客户端提前断开（刷新、关标签）不应该在日志里留一整段 traceback
        try:
            BaseHTTPRequestHandler.handle_one_request(self)
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        try:
            BaseHTTPRequestHandler.send_error(self, code, message, explain)
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    @staticmethod
    def _redact_log_text(text):
        value = str(text or "")
        value = re.sub(
            r"([?&](?:sign|signature|out_trade_no|trade_no|idempotency_key|"
            r"step_up_code|step_up_challenge_id|code|password|token|api_key|key)=)[^&\s\"]*",
            r"\1***", value, flags=re.I)
        return value

    def log_message(self, fmt, *args):
        if self.api and self.api.log:
            try:
                rendered = fmt % args
            except Exception:
                rendered = " ".join(str(item) for item in args)
            self.api.log("%s %s" % (self.address_string(), self._redact_log_text(rendered)),
                         level="HTTP")

    # ------------------------------------------------------------ 核心
    def _dispatch(self, method, head=False):
        api = self.api
        if not api.request_slots.acquire(False):
            self.close_connection = True
            try:
                self._json(503, {"ok": False, "error": "server_busy",
                                 "message": "服务器繁忙，请稍后重试"},
                           [("Retry-After", "1"), ("Connection", "close")])
            except Exception:
                pass
            return
        try:
            self._dispatch_request(method, head=head)
        finally:
            api.request_slots.release()

    def _framing_preflight(self):
        """在鉴权、路由和代理之前拒绝歧义分帧，并重置每请求读取状态。"""
        self._request_body_consumed = False
        values = self.headers.get_all("Content-Length") or []
        if len(values) > 1:
            self.close_connection = True
            self._json(400, {"ok": False, "error": "bad_content_length",
                             "message": "不允许重复 Content-Length 请求头"},
                       [("Connection", "close")])
            return False
        return True

    def _request_body_unread(self):
        if getattr(self, "_request_body_consumed", False):
            return False
        if self.headers.get("Transfer-Encoding"):
            return True
        values = self.headers.get_all("Content-Length") or []
        if len(values) == 1:
            text = str(values[0]).strip()
            if re.fullmatch(r"[0-9]+", text):
                try:
                    return int(text) > 0
                except (ValueError, OverflowError):
                    return True
            return True
        # 写方法缺少长度时，即使提前鉴权失败也不能继续在同一个连接解析字节。
        return self.command in ("POST", "PATCH", "PUT", "DELETE")

    def _handle_proxy_head(self, proxy, parsed, api):
        """让 proxy._send_json 等独立写出路径同样遵守 HEAD 无实体语义。

        BaseHTTPRequestHandler 在 end_headers 中通过 wfile 写响应头，因此只在头写完
        后开启抑制；Content-Length 仍保留对应 GET 的实体长度。包装限定在当前同步
        调用与当前 Handler 线程，finally 恢复原对象，不影响其他请求。
        """
        original_wfile = self.wfile
        filtered = _HeadBodySuppressor(original_wfile)
        original_end_headers = self.end_headers
        missing = object()
        original_attribute = self.__dict__.get("end_headers", missing)

        def end_headers():
            original_end_headers()
            filtered.suppress_body()

        self.wfile = filtered
        self.end_headers = end_headers
        try:
            return proxy.handle(self, "HEAD", parsed, api)
        finally:
            self.wfile = original_wfile
            if original_attribute is missing:
                self.__dict__.pop("end_headers", None)
            else:
                self.end_headers = original_attribute

    def _dispatch_request(self, method, head=False):
        if not self._framing_preflight():
            return
        api = self.api
        cfg = api.cfg
        started = time.time()
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/v1" or path.startswith("/v1/"):
            usage_source = str((cfg.get("usage") or {}).get("source") or "").strip().lower()
            if usage_source != "portal":
                # 防止配置已切回网关账本、Nginx 仍转发门户时发生 portal + 账本双重计费。
                self.close_connection = True
                self._json(503, {"ok": False, "error": "portal_proxy_disabled",
                                 "message": "当前用量来源未启用门户代理，请检查 usage.source 与反代配置"},
                           [("Connection", "close")], head=head)
                return
            from wbportal import proxy
            if head:
                self._handle_proxy_head(proxy, parsed, api)
            else:
                proxy.handle(self, method, parsed, api)
            return
        query = parse_qs(parsed.query)
        peer = self.client_address[0] if self.client_address else ""
        self._request_path = path

        try:
            origin = security.public_origin(cfg, self.headers, peer)
        except security.SecurityError as exc:
            self._json(400, {"ok": False, "error": "bad_origin", "message": str(exc)})
            return

        ctx = {
            "ip": security.client_ip(peer, self.headers.get("X-Forwarded-For"),
                                     api.trusted_nets),
            "peer": peer,
            "origin": origin,
            "headers": self.headers,
            "ua": self.headers.get("User-Agent") or "",
            "query": query,
            "payload": {},
            "user": None,
            "session": None,
            "csrf": "",
            "token": self._cookie_token(),
        }

        if path.startswith("/api/"):
            self._handle_api(method, path, ctx, head, started)
            return
        try:
            self._serve_static(path, head)
        except Exception as exc:
            api.log("静态资源异常 %s: %s" % (path, type(exc).__name__), level="ERROR")
            try:
                self._json(500, {"ok": False, "error": "server_error",
                                 "message": "服务器内部错误，请稍后重试"})
            except Exception:
                self.close_connection = True

    @staticmethod
    def _safe_path_param(value):
        raw = str(value or "")
        try:
            decoded = unquote(raw, encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            raise PortalError("路径参数编码无效", code="bad_path_parameter")
        if any(ch in decoded for ch in ("/", "\\", "\x00")):
            raise PortalError("路径参数包含非法字符", code="bad_path_parameter")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
            raise PortalError("路径参数包含非法字符", code="bad_path_parameter")
        return decoded

    def _handle_api(self, method, path, ctx, head, started):
        api = self.api
        cfg = api.cfg
        wait = api.portal.limiter.hit("api_ip", ctx["ip"],
                                      cfg["security"]["api_max_per_minute"], 60)
        if wait:
            self._json(429, {"ok": False, "error": "rate_limited",
                             "message": "请求过于频繁，请稍后再试"},
                       [("Retry-After", str(wait))])
            return

        match = None
        for route_method, pattern, handler_name, auth in ROUTES:
            if route_method != method:
                continue
            found = pattern.match(path)
            if found:
                match = (handler_name, auth, found.groupdict())
                break
        if match is None:
            allowed = []
            for route_method, pattern, _handler, _auth in ROUTES:
                if pattern.match(path) and route_method not in allowed:
                    allowed.append(route_method)
            if allowed:
                if "GET" in allowed:
                    allowed.append("HEAD")
                allowed.append("OPTIONS")
                self._json(405, {"ok": False, "error": "method_not_allowed",
                                 "message": "不支持的请求方法"},
                           [("Allow", ", ".join(sorted(set(allowed))))])
                return
            self._json(404, {"ok": False, "error": "not_found", "message": "接口不存在"})
            return

        handler_name, auth, groups = match
        try:
            groups = {name: self._safe_path_param(value) for name, value in groups.items()}
        except PortalError as exc:
            self._json(exc.status, {"ok": False, "error": exc.code, "message": exc.message})
            return
        alipay_notify = path == "/api/payment/alipay/notify"
        zhiwei_notify = path == "/api/payment/zhiweipay/notify"
        notify_path = alipay_notify or zhiwei_notify
        if ctx["token"]:
            resolved = api.portal.session_user(ctx["token"], ctx["ip"])
            if resolved:
                ctx["user"] = resolved["user"]
                ctx["session"] = resolved["session"]
                ctx["token_digest"] = resolved["token_digest"]
                ctx["csrf"] = resolved["session"]["csrf"]

        if auth in ("user", "admin"):
            if ctx["user"] is None:
                self._json(401, {"ok": False, "error": "unauthorized",
                                 "message": "请先登录"})
                return
            if auth == "admin" and ctx["user"]["role"] != "admin":
                self._json(403, {"ok": False, "error": "forbidden",
                                 "message": "需要管理员权限"})
                return
            if (auth == "admin" and cfg["security"]["admin_totp_required"]
                    and not ctx["user"].get("totp_enabled")):
                self._json(403, {"ok": False, "error": "totp_setup_required",
                                 "message": "管理员必须先开启两步验证（账号 → 两步验证）"})
                return
            if ctx["user"].get("must_change_password"):
                allowed = ((method == "GET" and path == "/api/me")
                           or path in ("/api/auth/password", "/api/auth/logout",
                                       "/api/auth/step-up/start", "/api/auth/step-up/verify"))
                if not allowed:
                    self._json(403, {"ok": False, "error": "password_change_required",
                                     "message": "请先修改临时密码"})
                    return
            if method in ("POST", "PATCH", "PUT", "DELETE"):
                # 任何带会话的写操作都要 CSRF（包括 logout：否则第三方页面
                # 可以静默把用户踢下线）
                if not self._csrf_ok(ctx):
                    self._json(403, {"ok": False, "error": "csrf_failed",
                                     "message": "页面已过期，请刷新后重试"})
                    return
        elif method in ("POST", "PATCH", "PUT", "DELETE") and ctx["user"] is not None and not notify_path:
            if not self._csrf_ok(ctx):
                self._json(403, {"ok": False, "error": "csrf_failed",
                                 "message": "页面已过期，请刷新后重试"})
                return

        if zhiwei_notify:
            ctx["raw_body"] = self._read_raw_body()
            if ctx["raw_body"] is None:
                return
        elif alipay_notify:
            ctx["payload"] = self._read_form()
            if ctx["payload"] is None:
                return
        elif method in ("POST", "PATCH", "PUT", "DELETE"):
            if not self._origin_ok(ctx):
                self._json(403, {"ok": False, "error": "bad_origin",
                                 "message": "请求来源不合法"})
                return
            payload = self._read_json()
            if payload is None:
                return
            ctx["payload"] = payload

        if isinstance(ctx["payload"], dict):
            header_key = str(self.headers.get("Idempotency-Key") or "").strip()
            if header_key and not ctx["payload"].get("idempotency_key"):
                ctx["payload"]["idempotency_key"] = header_key

        handler = getattr(api, handler_name)
        try:
            result = handler(ctx, **groups)
        except PortalError as exc:
            body = {"ok": False, "error": exc.code, "message": exc.message}
            body.update(exc.extra or {})
            headers = []
            if exc.status == 429:
                retry_after = exc.extra.get("retry_after") or 5
                headers.append(("Retry-After", str(retry_after)))
            self._json(exc.status, body, headers)
            return
        except GatewayError as exc:
            if path.startswith("/api/admin/channels"):
                api.log("渠道网关错误：%s %s" % (path, type(exc).__name__), level="WARN")
            else:
                api.log("网关错误：%s" % api.portal._sync_error(exc), level="WARN")
            safe_status = exc.status if exc.status in (400, 404, 409, 429, 502) else 502
            headers = []
            if exc.retry_after:
                headers.append(("Retry-After", str(exc.retry_after)))
            if path.startswith("/api/admin/channels"):
                self._json(safe_status, {
                    "ok": False, "error": "channel_gateway_error",
                    "message": "渠道网关操作未确认，请检查渠道状态后使用新的幂等键重试"},
                    headers)
                return
            if path in KEY_WRITE_PATHS:
                self._json(safe_status, {
                    "ok": False, "error": "key_gateway_error",
                    "message": "网关暂时不可用，请稍后重试"}, headers)
                return
            body = {"ok": False, "error": exc.code,
                    "message": api.portal._sync_error(exc)}
            if exc.error_type:
                body["error_type"] = exc.error_type
            if exc.reset_at is not None:
                body["reset_at"] = exc.reset_at
            self._json(safe_status, body, headers)
            return
        except Exception as exc:
            api.log("接口异常 %s %s: %s\n%s" % (method, path, type(exc).__name__,
                                              traceback.format_exc()),
                    level="ERROR")
            self._json(500, {"ok": False, "error": "server_error",
                             "message": "服务器内部错误，请稍后重试"})
            return

        if not isinstance(result, tuple):
            result = (200, result)
        status, body = result[0], result[1]
        extra = result[2] if len(result) > 2 else []
        if isinstance(body, _StreamBody):
            self._binary_stream(status, body, extra, head=head)
            return
        if isinstance(body, bytes):
            self._binary(status, body, extra, head=head)
            return
        self._json(status, body, extra, head=head)

    def _csrf_ok(self, ctx):
        supplied = str(self.headers.get("X-CSRF-Token") or "")
        expected = str((ctx.get("session") or {}).get("csrf") or "")
        if not supplied or not expected:
            return False
        try:
            # HTTP 头按 latin-1 解码；非 ASCII str 直接交给 compare_digest 会抛 TypeError。
            return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))
        except (UnicodeError, TypeError):
            return False

    def _origin_ok(self, ctx):
        origin = str(self.headers.get("Origin") or "").strip()
        if not origin:
            # 同源 fetch 在部分代理下不带 Origin；Sec-Fetch-Site 兜底
            site = str(self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            return site in ("", "same-origin", "none")
        return origin.rstrip("/") == ctx["origin"].rstrip("/")

    def _read_form(self):
        length = self._content_length("bad_form")
        if length is None:
            return None
        content_type = str(self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            self.close_connection = True
            self._json(415, {"ok": False, "error": "bad_content_type",
                             "message": "只接受 application/x-www-form-urlencoded"},
                       [("Connection", "close")])
            return None
        try:
            raw = self.rfile.read(length)
        except (OSError, TimeoutError, ValueError):
            raw = None
        if raw is None or len(raw) != length:
            self.close_connection = True
            self._json(400, {"ok": False, "error": "bad_form",
                             "message": "请求体不是合法表单"}, [("Connection", "close")])
            return None
        self._request_body_consumed = True
        try:
            parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True, max_num_fields=128)
        except (UnicodeDecodeError, ValueError):
            self._json(400, {"ok": False, "error": "bad_form",
                             "message": "请求体不是合法表单"})
            return None
        return {name: values[0] if len(values) == 1 else values
                for name, values in parsed.items()}

    def _content_length(self, error_code):
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._json(400, {"ok": False, "error": error_code,
                             "message": "不支持分块传输编码（Transfer-Encoding）"},
                       [("Connection", "close")])
            return None
        values = self.headers.get_all("Content-Length") or []
        if len(values) > 1:
            self.close_connection = True
            self._json(400, {"ok": False, "error": error_code,
                             "message": "不允许重复 Content-Length 请求头"},
                       [("Connection", "close")])
            return None
        raw = values[0] if values else None
        if raw is None:
            self.close_connection = True
            self._json(411, {"ok": False, "error": "length_required",
                             "message": "缺少 Content-Length 请求头"},
                       [("Connection", "close")])
            return None
        text = str(raw).strip()
        if not text or "," in text or not re.fullmatch(r"[0-9]+", text):
            self.close_connection = True
            self._json(400, {"ok": False, "error": error_code,
                             "message": "Content-Length 无效"},
                       [("Connection", "close")])
            return None
        try:
            length = int(text)
        except ValueError:
            self.close_connection = True
            self._json(400, {"ok": False, "error": error_code,
                             "message": "Content-Length 无效"},
                       [("Connection", "close")])
            return None
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            self._json(413, {"ok": False, "error": "payload_too_large",
                             "message": "请求体过大"}, [("Connection", "close")])
            return None
        return length

    def _read_raw_body(self):
        length = self._content_length("bad_body")
        if length is None:
            return None
        if length == 0:
            self._request_body_consumed = True
            return b""
        try:
            raw = self.rfile.read(length)
        except (OSError, TimeoutError, ValueError):
            raw = None
        if raw is None or len(raw) != length:
            self.close_connection = True
            self._json(400, {"ok": False, "error": "bad_body",
                             "message": "请求读取失败"}, [("Connection", "close")])
            return None
        self._request_body_consumed = True
        return raw

    def _read_json(self):
        if (self.command == "DELETE" and not self.headers.get("Content-Length")
                and not self.headers.get("Transfer-Encoding")):
            # 浏览器对无请求体的 DELETE 不会带 Content-Length（例如后台删除网关），
            # 按空对象处理；其余方法仍要求显式长度，避免请求走私歧义。
            self._request_body_consumed = True
            return {}
        length = self._content_length("bad_json")
        if length is None:
            return None
        if length == 0:
            self._request_body_consumed = True
            return {}
        content_type = str(self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self.close_connection = True
            self._json(415, {"ok": False, "error": "bad_content_type",
                             "message": "只接受 application/json"},
                       [("Connection", "close")])
            return None
        try:
            raw = self.rfile.read(length)
        except (OSError, TimeoutError, ValueError):
            raw = None
        if raw is None or len(raw) != length:
            self.close_connection = True
            self._json(400, {"ok": False, "error": "bad_json",
                             "message": "请求读取失败"}, [("Connection", "close")])
            return None
        self._request_body_consumed = True
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"ok": False, "error": "bad_json",
                             "message": "请求体不是合法 JSON"})
            return None
        if not isinstance(payload, dict):
            self._json(400, {"ok": False, "error": "bad_json",
                             "message": "请求体必须是 JSON 对象"})
            return None
        return payload

    def _cookie_token(self):
        raw = str(self.headers.get("Cookie") or "")
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE_NAME:
                return value.strip()
        return ""

    # ------------------------------------------------------------ 响应
    def _security_headers(self, origin):
        connect_sources = ["'self'"]
        cfg = getattr(self.api, "cfg", {}) or {}
        gateway = cfg.get("gateway") or {}
        # base_url 是服务端内部上游；浏览器只需要公开网关源或同源 public_gateway_path。
        for name in ("public_base_url",):
            candidate = str(gateway.get(name) or "").strip()
            if not candidate:
                continue
            try:
                parsed = urlparse(candidate)
            except ValueError:
                continue
            if parsed.scheme in ("http", "https") and parsed.netloc:
                source = "%s://%s" % (parsed.scheme, parsed.netloc)
                if source not in connect_sources:
                    connect_sources.append(source)
        # 弹窗内「支付宝电脑网站支付前置模式」需在具名 iframe 中向官方网关 POST 已签表单。
        # 仅精确放行支付宝生产/沙箱网关（不接受任意表单目标），父页面 frame-ancestors 仍保持 'none'。
        alipay_form_origins = (
            "https://openapi.alipay.com https://openapi-sandbox.dl.alipaydev.com")
        headers = [
            ("Content-Security-Policy",
             "default-src 'self'; script-src 'self'; style-src 'self'; "
             "img-src 'self' data:; font-src 'self'; connect-src %s; "
             "frame-src 'self' %s; base-uri 'none'; form-action 'self' %s; "
             "frame-ancestors 'none'; object-src 'none'" % (
                 " ".join(connect_sources), alipay_form_origins, alipay_form_origins)),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ]
        if str(origin or "").startswith("https://"):
            headers.append(("Strict-Transport-Security", "max-age=31536000; includeSubDomains"))
        return headers

    def _json(self, status, payload, extra_headers=None, head=False):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = [("Content-Type", "application/json; charset=utf-8"),
                   ("Cache-Control", "no-store")]
        try:
            origin = security.public_origin(self.api.cfg, self.headers,
                                            self.client_address[0] if self.client_address else "")
        except Exception:
            origin = ""
        headers.extend(self._security_headers(origin))
        headers.extend(extra_headers or [])
        self._send(status, body, headers, head=head)

    def _binary(self, status, body, extra_headers=None, head=False):
        try:
            origin = security.public_origin(self.api.cfg, self.headers,
                                            self.client_address[0] if self.client_address else "")
        except Exception:
            origin = ""
        supplied = {str(name).lower() for name, _value in (extra_headers or [])}
        headers = [] if "content-type" in supplied else [("Content-Type", "application/octet-stream")]
        if "cache-control" not in supplied:
            headers.append(("Cache-Control", "no-store"))
        headers.extend(self._security_headers(origin))
        headers.extend(extra_headers or [])
        self._send(status, body, headers, head=head)

    def _binary_stream(self, status, stream, extra_headers=None, head=False):
        try:
            origin = security.public_origin(self.api.cfg, self.headers,
                                            self.client_address[0] if self.client_address else "")
        except Exception:
            origin = ""
        supplied = {str(name).lower() for name, _value in (extra_headers or [])}
        headers = []
        if "content-type" not in supplied:
            headers.append(("Content-Type", "application/octet-stream"))
        if "cache-control" not in supplied:
            headers.append(("Cache-Control", "no-store"))
        headers.extend(self._security_headers(origin))
        headers.extend(extra_headers or [])
        handle = stream.handle
        try:
            self._send(status, b"", headers, head=head,
                       content_length=stream.size, stream_handle=handle if not head else None)
        finally:
            try:
                handle.close()
            except Exception:
                pass

    def _send(self, status, body, headers, head=False, content_length=None,
              stream_handle=None):
        length = len(body) if content_length is None else int(content_length)
        # 所有错误分支共享 HEAD 语义；Content-Length 仍表示对应 GET 实体长度。
        head = head or self.command == "HEAD"
        if self._request_body_unread():
            # 提前返回时未消费的体可能是一条完整走私请求，绝不能留给下一轮解析。
            self.close_connection = True
            headers = [(name, value) for name, value in headers
                       if str(name).lower() != "connection"]
            headers.append(("Connection", "close"))
        try:
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(length))
            self.end_headers()
            if head:
                return
            if stream_handle is not None:
                while True:
                    chunk = stream_handle.read(64 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            elif body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    # ------------------------------------------------------------ 静态
    def _serve_static(self, path, head=False):
        api = self.api
        try:
            decoded_path = unquote(path, encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            decoded_path = path
        segments = [segment for segment in decoded_path.split("/") if segment]
        hidden = any(segment.startswith(".") for segment in segments)
        reserved = any(decoded_path == prefix or decoded_path.startswith(prefix + "/")
                       for prefix in ("/panel", "/settings", "/accounts"))
        if "\\" in decoded_path or "\x00" in decoded_path or hidden or reserved:
            self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
            return
        peer = self.client_address[0] if self.client_address else ""
        ip = security.client_ip(peer, self.headers.get("X-Forwarded-For"),
                                api.trusted_nets)
        wait = api.portal.limiter.hit("static_ip", ip, STATIC_RATE_LIMIT, 60)
        if wait:
            self._json(429, {"ok": False, "error": "rate_limited",
                             "message": "请求过于频繁，请稍后再试"},
                       [("Retry-After", str(wait))])
            return
        if path in ("/", "", "/index.html"):
            relative = "index.html"
        elif path.startswith("/assets/"):
            relative = os.path.join("assets", path[len("/assets/"):])
        else:
            relative = path.lstrip("/")
        relative = os.path.normpath(relative)
        if relative.startswith("..") or os.path.isabs(relative):
            self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
            return
        web_root = os.path.realpath(api.web_dir)
        full = os.path.realpath(os.path.join(api.web_dir, relative))
        if full != web_root and not full.startswith(web_root + os.sep):
            self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
            return
        if not os.path.isfile(full):
            # 前端是 hash 路由，未命中的页面一律回 index.html
            if "." not in os.path.basename(relative):
                full = os.path.realpath(os.path.join(api.web_dir, "index.html"))
            else:
                self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
                return
        try:
            stat = os.stat(full)
        except OSError:
            self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
            return
        ext = os.path.splitext(full)[1].lower()
        content_type = STATIC_TYPES.get(ext, "application/octet-stream")
        etag = '"%x-%x"' % (int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))),
                            int(stat.st_size))
        last_modified = formatdate(stat.st_mtime, usegmt=True)
        try:
            origin = security.public_origin(api.cfg, self.headers,
                                            self.client_address[0] if self.client_address else "")
        except Exception:
            origin = ""
        cache_control = "no-cache" if ext == ".html" else "public, max-age=300"
        headers = [("Content-Type", content_type), ("Cache-Control", cache_control),
                   ("ETag", etag), ("Last-Modified", last_modified)]
        headers.extend(self._security_headers(origin))
        if self._static_not_modified(etag, stat.st_mtime):
            self._send(304, b"", headers, head=True, content_length=0)
            return
        if ext == ".html":
            try:
                with open(full, "rb") as handle:
                    body = handle.read(2 * 1024 * 1024 + 1)
            except OSError:
                self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
                return
            if len(body) > 2 * 1024 * 1024:
                self._json(500, {"ok": False, "error": "static_too_large",
                                 "message": "页面模板过大"})
                return
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                text = body.decode("utf-8", errors="replace")
            # 标题在首屏 HTML 就带上站点名；lambda 替换避免站点名中的反斜杠被解释。
            site_name = html.escape(str(api.cfg.get("site_name") or "API 门户"))
            text = re.sub(r"<title>.*?</title>",
                          lambda _m: "<title>%s</title>" % site_name,
                          text, count=1, flags=re.DOTALL)
            body = text.encode("utf-8")
            self._send(200, body, headers, head=head)
            return
        try:
            handle = open(full, "rb")
        except OSError:
            self._json(404, {"ok": False, "error": "not_found", "message": "文件不存在"})
            return
        try:
            self._send(200, b"", headers, head=head,
                       content_length=stat.st_size,
                       stream_handle=handle if not head else None)
        finally:
            try:
                handle.close()
            except Exception:
                pass

    def _static_not_modified(self, etag, mtime):
        inm = str(self.headers.get("If-None-Match") or "").strip()
        if inm:
            candidates = [item.strip() for item in inm.split(",")]
            if "*" in candidates or etag in candidates:
                return True
        ims = str(self.headers.get("If-Modified-Since") or "").strip()
        if ims:
            try:
                parsed = parsedate_to_datetime(ims)
                if parsed is not None and int(mtime) <= int(parsed.timestamp()) + 1:
                    return True
            except (TypeError, ValueError, OverflowError):
                pass
        return False

def make_server(cfg, portal, log=None):
    api = Api(cfg, portal, log=log)
    handler = type("BoundHandler", (Handler,), {"api": api})
    server = ThreadingHTTPServer((cfg["listen_host"], cfg["listen_port"]), handler)
    server.daemon_threads = True
    return server, api
