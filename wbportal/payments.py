"""支付订单编排：服务端报价、幂等创建、零元交付与超时关闭。

金额恒为整数分。支付宝等 Provider 调用只发生在 SQLite 短事务之外；用户
可见订单经过字段白名单投影，不暴露幂等键、请求散列或 Provider 秘密。
"""

import hashlib
import json
import logging
import re
import secrets
import time
from urllib.parse import urlsplit

import wbportal.entitlements as entitlements
import wbportal.payment_catalog as catalog
import wbportal.payment_channels as payment_channels
import wbportal.plans as plans


ORDER_CHECKOUT_SECONDS = 30 * 60
REFUND_SUCCESS_STATUSES = ("REFUND_SUCCESS", "REFUNDSUCCESS")
SUCCESS_STATUSES = ("TRADE_SUCCESS", "TRADE_FINISHED")
CLOSED_RECONCILE_WINDOW = 24 * 3600
DELIVERED_RECONCILE_WINDOW = 14 * 86400
DELIVERED_RECONCILE_INTERVAL = 6 * 3600
ORDER_ID_PATTERN = re.compile(r"^[A-Za-z0-9]+$")


logger = logging.getLogger(__name__)


class PaymentError(Exception):
    def __init__(self, message, code, status=400):
        Exception.__init__(self, message)
        self.message = message
        self.code = code
        self.status = int(status)


def _audit(store, user, action, order_no, ip="", detail=None):
    try:
        store.audit((user or {}).get("id"), (user or {}).get("email") or "",
                    action, target=order_no, ip=ip,
                    detail=json.dumps(detail or {}, ensure_ascii=False,
                                      separators=(",", ":")))
    except Exception as exc:
        # 审计失败不得把已提交订单伪造成失败，也不能掩盖原始支付异常。
        logger.warning("payment_audit_failed action=%s target=%s error_type=%s",
                       action, order_no, type(exc).__name__)


def _provider_error(exc):
    message = getattr(exc, "message", None)
    code = getattr(exc, "code", None)
    status = getattr(exc, "http_status", None) or getattr(exc, "status", None)
    if not isinstance(status, (int, float)) or isinstance(status, bool):
        status = getattr(exc, "status", None)
    if not isinstance(message, str) or not message:
        message = "支付通道暂时不可用，请稍后重试"
        code = code or "payment_provider_failed"
        status = status or 502
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 503 if code else 502
    if status < 400 or status > 599:
        status = 502
    return PaymentError(message, str(code or "payment_provider_failed"), status)


def _resolve_provider(provider, order=None):
    """按订单通道解析 Provider；解析异常统一映射为 PaymentError。"""
    if provider is None:
        return None
    resolver = getattr(provider, "for_order", None)
    if not callable(resolver):
        return provider
    try:
        return resolver(order)
    except PaymentError:
        raise
    except Exception as exc:
        raise _provider_error(exc) from exc


def _provider_origin(provider):
    marker = "/api/payment/"
    for attribute in ("return_url", "notify_url"):
        url = str(getattr(provider, attribute, "") or "")
        if marker in url:
            return url.split(marker, 1)[0].rstrip("/")
    return ""


def _resolve_replay_provider(store, provider, order, resolver=None, origin="",
                             new_channel=None):
    """幂等重放时按原订单 channel_id/provider 解析 Provider，禁止改用新通道。"""
    if callable(resolver):
        try:
            resolved = resolver(dict(order))
        except PaymentError:
            raise
        except Exception as exc:
            raise _provider_error(exc) from exc
        if resolved is None:
            raise PaymentError("原订单支付通道不可用，请联系管理员",
                               "payment_provider_failed", 502)
        return resolved
    if callable(getattr(provider, "for_order", None)):
        return _resolve_provider(provider, dict(order))
    order_provider = str(order.get("provider") or "alipay").strip().lower()
    order_channel_id = order.get("channel_id")
    new_channel_id = None
    if isinstance(new_channel, dict) and new_channel.get("id") is not None:
        try:
            new_channel_id = int(new_channel["id"])
        except (TypeError, ValueError):
            new_channel_id = None
    if _provider_name(provider) == order_provider:
        if order_channel_id in (None, ""):
            # 无 channel_id 的历史订单：直接调用未传新通道时可复用原 Provider；
            # 若请求携带了新通道，则必须按默认通道规则解析原凭证。
            if new_channel is None:
                return provider
        elif new_channel_id is not None and int(order_channel_id) == new_channel_id:
            return provider
    try:
        channel = payment_channels.resolve_for_order(store, dict(order))
        return payment_channels.build_provider(None, channel, origin or _provider_origin(provider))
    except PaymentError:
        raise
    except Exception as exc:
        raise _provider_error(exc) from exc


def _provider_query(provider, order):
    if provider is None:
        raise PaymentError("支付通道不可用", "payment_provider_failed", 502)
    query_order = getattr(provider, "query_order", None)
    if callable(query_order):
        return query_order(order)
    return provider.query_payment(order["order_no"])


def _user_refund_rows(store, order_id):
    """用户侧订单退款摘要：脱敏内部操作人与 Provider 交易号。"""
    if store is None or order_id is None:
        return []
    rows = store.query(
        """SELECT refund_no, amount_cents, reason, status, created_at, updated_at, succeeded_at
           FROM payment_refunds WHERE order_id=? ORDER BY id""", (int(order_id),))
    return [{
        "refund_no": row["refund_no"],
        "amount_cents": int(row["amount_cents"]),
        "reason": row["reason"],
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "succeeded_at": row["succeeded_at"],
    } for row in rows]


def _refunded_cents(store, order_id):
    if store is None or order_id is None:
        return 0
    return int(store.value(
        """SELECT COALESCE(SUM(amount_cents),0) FROM payment_refunds
           WHERE order_id=? AND status='succeeded'""", (int(order_id),), 0))


def _safe_order(row, store=None):
    if row is None:
        return None
    row = dict(row)
    try:
        snapshot = json.loads(row.get("snapshot_json") or "{}")
    except (TypeError, ValueError):
        snapshot = {}
    if not isinstance(snapshot, dict):
        snapshot = {}
    order_id = row.get("id")
    return {
        "order_no": row["order_no"],
        "product_type": row["product_type"],
        "plan_id": row["plan_id"],
        "billing_cycle": row["billing_cycle"],
        "title": row["title"],
        "amount_cents": int(row["amount_cents"]),
        "original_amount_cents": int(row["original_amount_cents"]),
        "credit_cents": int(row["credit_cents"]),
        "status": row["status"],
        "provider": row["provider"],
        "provider_order_no": row.get("provider_order_no"),
        "provider_trade_no": row.get("provider_trade_no") or "",
        "channel_id": row.get("channel_id"),
        "snapshot": snapshot,
        "key_sync_status": row["key_sync_status"],
        "paid_at": row.get("paid_at"),
        "delivered_at": row.get("delivered_at"),
        "checkout_expires_at": row.get("checkout_expires_at"),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "refunds": _user_refund_rows(store, order_id),
        "refunded_cents": _refunded_cents(store, order_id),
    }


def _safe_checkout(result):
    if not isinstance(result, dict):
        raise PaymentError("支付渠道返回格式无效", "payment_provider_failed", 502)
    checkout = {}
    method = str(result.get("method") or "GET").upper()
    if method in ("GET", "POST"):
        checkout["method"] = method
    url = result.get("url")
    if url:
        if not isinstance(url, str):
            raise PaymentError("支付渠道返回格式无效", "payment_provider_failed", 502)
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise PaymentError("支付渠道返回格式无效", "payment_provider_failed", 502)
        checkout["url"] = url
    form_html = result.get("form_html")
    if form_html:
        if not isinstance(form_html, str) or len(form_html) > 1024 * 1024:
            raise PaymentError("支付渠道返回格式无效", "payment_provider_failed", 502)
        checkout["form_html"] = form_html
    if not checkout.get("url") and not checkout.get("form_html"):
        raise PaymentError("支付渠道未返回可用支付跳转", "payment_provider_failed", 502)
    for optional in ("pay_url", "qr_url"):
        value = result.get(optional)
        if value:
            if not isinstance(value, str):
                raise PaymentError("支付渠道返回格式无效", "payment_provider_failed", 502)
            parsed_opt = urlsplit(value)
            if parsed_opt.scheme != "https" or not parsed_opt.netloc:
                raise PaymentError("支付渠道返回格式无效", "payment_provider_failed", 502)
            checkout[optional] = value
    qr_form = _safe_qr_form(result.get("alipay_qr_form"))
    if qr_form is not None:
        checkout["alipay_qr_form"] = qr_form
    qr_exp = result.get("qr_expires_at")
    if isinstance(qr_exp, (int, float)) and not isinstance(qr_exp, bool) and qr_exp > 0:
        checkout["qr_expires_at"] = int(qr_exp)
    return checkout


ALLOWED_ALIPAY_GATEWAYS = frozenset((
    "https://openapi.alipay.com/gateway.do",
    "https://openapi-sandbox.dl.alipaydev.com/gateway.do",
))
QR_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def _safe_qr_form(raw):
    """二次过滤支付宝电脑网站支付表单：网关白名单 + 字段名/值长度白名单。"""
    if not isinstance(raw, dict):
        return None
    gateway = str(raw.get("gateway") or "").strip()
    fields = raw.get("fields")
    if gateway not in ALLOWED_ALIPAY_GATEWAYS or not isinstance(fields, dict):
        return None
    if not fields or len(fields) > 40:
        return None
    clean = {}
    for key, value in fields.items():
        if not isinstance(key, str) or not QR_FIELD_NAME_RE.match(key):
            return None
        if key in ("return_url",):
            return None
        if not isinstance(value, str) or len(value.encode("utf-8")) > 8192:
            return None
        clean[key] = value
    return {"gateway": gateway, "fields": clean}


def _product_request(payload):
    if not isinstance(payload, dict):
        raise PaymentError("订单请求必须是 JSON 对象", "invalid_payment_request")
    channel_id = payload.get("channel_id")
    if channel_id in (None, ""):
        normalized_channel = None
    elif isinstance(channel_id, bool):
        raise PaymentError("支付通道无效", "invalid_channel")
    else:
        try:
            normalized_channel = int(channel_id)
        except (TypeError, ValueError):
            raise PaymentError("支付通道无效", "invalid_channel")
    return {
        "product_type": str(payload.get("product_type") or "").strip().lower(),
        "plan_id": str(payload.get("plan_id") or "").strip().lower(),
        "billing_cycle": str(payload.get("billing_cycle") or "").strip().lower(),
        "addon_id": str(payload.get("addon_id") or "").strip().lower(),
        "channel_id": normalized_channel,
    }


def _validate_product_availability(store, user, request, quote):
    """在创建订单事务内复用商品目录同一可售性判定，避免口径分叉。"""
    at = float(quote["snapshot"]["at"])
    try:
        catalog.validate_purchase(
            store, user, request["product_type"], plan_id=request["plan_id"],
            billing_cycle=request["billing_cycle"], addon_id=request["addon_id"], at=at)
    except ValueError as exc:
        raise PaymentError(str(exc), "payment_product_unavailable") from exc


def _new_order_no(store):
    while True:
        order_no = "PAY-%d-%s" % (int(time.time()), secrets.token_hex(8))
        if store.one("SELECT 1 FROM payment_orders WHERE order_no=?", (order_no,)) is None:
            return order_no


def create_order(store, provider, user, payload, idempotency_key, request_hash, ip="",
                 channel=None, resolver=None, want_qr=False):
    """创建或重放订单；非零订单在事务外获取支付跳转，零元订单直接交付。"""
    if not user or user.get("id") is None:
        raise PaymentError("用户不存在", "order_user_not_found", 404)
    idempotency_key = str(idempotency_key or "").strip()
    if not idempotency_key or len(idempotency_key) > 128:
        raise PaymentError("缺少有效的幂等键", "idempotency_key_required")
    request_hash = str(request_hash or "")
    if not request_hash:
        raise PaymentError("缺少有效的请求散列", "invalid_payment_request")
    request = _product_request(payload)
    channel = dict(channel) if isinstance(channel, dict) else None
    if channel is not None:
        request["channel_id"] = int(channel.get("id") or 0) or None
    provider_name = str((channel or {}).get("provider") or _provider_name(provider))
    channel_id = int(channel["id"]) if channel is not None and channel.get("id") is not None else None
    user_id = int(user["id"])
    replayed = False

    with store.transaction():
        current_user = store.user_by_id(user_id)
        if current_user is None:
            raise PaymentError("用户不存在", "order_user_not_found", 404)
        existing = store.one(
            "SELECT * FROM payment_orders WHERE user_id=? AND idempotency_key=?",
            (user_id, idempotency_key))
        if existing is not None:
            if existing["request_hash"] != request_hash:
                raise PaymentError("同一幂等键不能用于不同请求", "idempotency_conflict", 409)
            order = dict(existing)
            replayed = True
        else:
            try:
                quote = catalog.quote(store, current_user, **{
                    key: request[key] for key in
                    ("product_type", "plan_id", "billing_cycle", "addon_id")})
            except ValueError as exc:
                message = str(exc)
                unavailable_messages = (
                    "套餐不存在或已停用", "加量包不存在或已停用", "套餐价格尚未配置",
                    "加量包商品配置无效",
                    "超出当前套餐月积分购买上限（免费版每月最高 2000 积分，付费版不超过当前套餐月积分）",
                    "用户不可购买商品")
                code = ("payment_product_unavailable" if message in unavailable_messages
                        else "invalid_payment_product")
                raise PaymentError(message, code) from exc
            _validate_product_availability(store, current_user, request, quote)
            now = time.time()
            order_no = _new_order_no(store)
            snapshot_json = json.dumps(quote["snapshot"], ensure_ascii=False,
                                       separators=(",", ":"))
            cursor = store.execute(
                """INSERT INTO payment_orders(
                       order_no, user_id, product_type, plan_id, billing_cycle, title,
                       amount_cents, original_amount_cents, credit_cents, status,
                       provider, channel_id, snapshot_json, idempotency_key, request_hash,
                       key_sync_status, checkout_expires_at, created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?,?,?,?,'pending',?,?,?)""",
                (order_no, user_id, request["product_type"], request["plan_id"],
                 request["billing_cycle"], quote["snapshot"]["title"],
                 int(quote["amount_cents"]), int(quote["original_amount_cents"]),
                 int(quote["credit_cents"]), provider_name, channel_id, snapshot_json,
                 idempotency_key, request_hash, now + ORDER_CHECKOUT_SECONDS, now, now))
            order = dict(store.one("SELECT * FROM payment_orders WHERE id=?", (cursor.lastrowid,)))
            _audit(store, current_user, "payment_order_created", order_no, ip,
                   {"amount_cents": order["amount_cents"], "status": "pending",
                    "provider": provider_name, "channel_id": channel_id})

    checkout = None
    if int(order["amount_cents"]) == 0:
        if order["status"] == "pending":
            try:
                delivered = entitlements.deliver_order(store, order)
                order = dict(delivered["order"])
            except Exception as exc:
                _audit(store, current_user, "payment_order_delivery_failed", order["order_no"],
                       ip, {"error_type": type(exc).__name__})
                raise PaymentError("订单交付失败，请稍后重试", "payment_delivery_failed", 500) from exc
            _audit(store, current_user, "payment_order_delivered", order["order_no"], ip,
                   {"amount_cents": 0, "status": "delivered"})
    elif order["status"] == "pending":
        result_block = _acquire_provider_checkout(
            store, order, provider, resolver=resolver, channel=channel,
            ip=ip, user=current_user, replayed=replayed, want_qr=want_qr)
        checkout = result_block.get("checkout")
        order = result_block["order"]
        if not result_block.get("ok"):
            # 建单失败但本地订单已落库：保留 pending 供「继续支付」按原 remote_no 恢复，
            # 同时抛出带明确 error_type 的 PaymentError，让前端引导用户去订单列表恢复，
            # 不要新建 remote_no 产生多笔待付单。
            error = result_block["error"]
            _audit(store, current_user, "payment_order_checkout_pending_recovery",
                   order["order_no"], ip,
                   {"error_type": error.code,
                    "provider_order_no": bool(order.get("provider_order_no"))})
            raise error

    return {"order": _safe_order(order, store), "checkout": checkout, "replayed": replayed}


def _call_create_payment(order_provider, order, want_qr=False, resume=False):
    """兼容旧签名 create_payment(order, return_url, notify_url) 与新参数 want_qr/_resume。"""
    safe_order = _safe_order(order, None)
    safe_order.pop("refunds", None)
    if resume:
        safe_order["_resume"] = True
    if order.get("_want_qr") is True:
        safe_order["_want_qr"] = True
    return_url = str(getattr(order_provider, "return_url", "") or "")
    notify_url = str(getattr(order_provider, "notify_url", "") or "")
    if getattr(order_provider, "name", "") == "zhiweipay" or "zhiweipay" in str(type(order_provider)):
        try:
            return order_provider.create_payment(safe_order, return_url, notify_url, want_qr=want_qr)
        except TypeError as exc:
            if "want_qr" not in str(exc):
                raise
    return order_provider.create_payment(safe_order, return_url, notify_url)


def _call_query_order(order_provider, order, want_qr=False):
    query_order = getattr(order_provider, "query_order", None)
    if callable(query_order):
        if want_qr:
            try:
                return query_order(dict(order), want_qr=True)
            except TypeError as exc:
                if "want_qr" not in str(exc):
                    raise
        return query_order(dict(order))
    return order_provider.query_payment(order["order_no"])


def _acquire_provider_checkout(store, order, provider, resolver=None, channel=None,
                               ip="", user=None, replayed=False, want_qr=False):
    """在事务外获取智维/支付宝支付跳转，成功后条件持久化 provider_order_no 与到期时间。"""
    try:
        if replayed or resolver is not None:
            order_provider = _resolve_replay_provider(
                store, provider, dict(order), resolver=resolver, new_channel=channel)
        else:
            order_provider = provider
        call_order = dict(order)
        if want_qr:
            call_order["_want_qr"] = True
        provider_result = _call_create_payment(order_provider, call_order, want_qr=want_qr,
                                               resume=bool(order.get("provider_order_no")))
        checkout = _safe_checkout(provider_result)
        provider_order_no = _text((provider_result or {}).get("provider_order_no"), 128)
        if want_qr and "alipay_qr_form" not in checkout and provider_order_no:
            # 手册 §10：建单未返回表单时，待付订单可用智维 order_id 发 GET 补取表单，不延长有效期。
            try:
                merged_for_qr = dict(order)
                merged_for_qr["provider_order_no"] = provider_order_no
                qr_remote = _call_query_order(order_provider, merged_for_qr, want_qr=True)
                if isinstance(qr_remote, dict) and qr_remote.get("ok"):
                    if str(qr_remote.get("provider_status") or "") not in ("pending",):
                        return {"ok": False, "order": order, "error": PaymentError(
                            "订单状态已变化，请刷新订单", "order_not_payable", 409)}
                    extra_form = _safe_qr_form(qr_remote.get("alipay_qr_form"))
                    if extra_form is not None:
                        checkout["alipay_qr_form"] = extra_form
                        qr_exp = qr_remote.get("qr_expires_at")
                        if isinstance(qr_exp, (int, float)) and not isinstance(qr_exp, bool) and qr_exp > 0:
                            checkout["qr_expires_at"] = int(qr_exp)
            except Exception:
                # 补取失败静默回退原收银台链接，不影响付款。
                pass
        expires_at = (provider_result or {}).get("expires_at")
        updates = {}
        # 已记录单号且与新单号不同：不覆盖已有单号，防止并发请求把订单改指另一笔智维单。
        if provider_order_no and not _text(order.get("provider_order_no"), 128):
            updates["provider_order_no"] = provider_order_no
        if (not isinstance(expires_at, bool)
                and isinstance(expires_at, (int, float)) and expires_at > time.time()):
            current_expires = order.get("checkout_expires_at")
            if current_expires is None or float(expires_at) < float(current_expires):
                updates["checkout_expires_at"] = float(expires_at)
        if updates:
            with store.transaction():
                sets, args = [], []
                for column, value in updates.items():
                    if column == "provider_order_no":
                        sets.append("provider_order_no=CASE WHEN (provider_order_no IS NULL OR "
                                    "provider_order_no='') THEN ? ELSE provider_order_no END")
                        args.append(value)
                    else:
                        sets.append(column + "=?")
                        args.append(value)
                sets.append("updated_at=?")
                args.extend((time.time(), order["id"]))
                store.execute("UPDATE payment_orders SET %s WHERE id=?" % ", ".join(sets), tuple(args))
            fresh = store.order_by_no(order["order_no"])
            if fresh is not None:
                order = dict(fresh)
                if updates.get("provider_order_no") and order.get("provider_order_no") != updates["provider_order_no"]:
                    raise PaymentError("订单已被并发更新，请重新点击继续支付",
                                       "payment_order_concurrent_update", 409)
        return {"ok": True, "checkout": checkout, "order": order}
    except PaymentError as exc:
        _audit(store, user, "payment_order_provider_failed", order["order_no"], ip,
               {"error_type": exc.code or "invalid_provider_response"})
        return {"ok": False, "order": order, "error": exc}
    except Exception as exc:
        mapped = _provider_error(exc)
        _audit(store, user, "payment_order_provider_failed", order["order_no"], ip,
               {"error_type": mapped.code, "provider_error": str(getattr(exc, "provider_code", "") or "")[:64]})
        return {"ok": False, "order": order, "error": mapped}


def resume_order_checkout(store, provider, user, order_no, resolver=None, want_qr=False, ip=""):
    """继续支付：原 remote_no/原金额恢复收银台入口。

    - 若已有 provider_order_no：先主动查单一次（paid 先交付、closed/refunded 提示状态变化），
      pending 或查询暂时失败时按同 remote_no 请求智维复用返回原 pay_url（手册 §2）。
    - 若无 provider_order_no（建单超时）：直接按同 remote_no/同金额重发建单，绝不新建本地 remote_no。
    """
    row = store.one("SELECT * FROM payment_orders WHERE user_id=? AND order_no=?",
                    (int(user["id"]), str(order_no or "")))
    if row is None:
        raise PaymentError("订单不存在", "order_not_found", 404)
    order = dict(row)
    if order["status"] != "pending":
        raise PaymentError("订单当前状态不可继续支付", "order_not_payable", 409)
    if _order_is_expired(order, time.time()):
        # 已过期：先按原单号查一次确认是否已付，否则关闭本地单并提示重新下单。
        if order.get("provider_order_no"):
            try:
                check_provider = _resolve_provider(provider, order)
                remote = _provider_query(check_provider, order)
                if isinstance(remote, dict) and remote.get("ok") and remote.get("trade_status") in SUCCESS_STATUSES:
                    outcome = query_and_deliver(store, check_provider, order["order_no"])
                    if outcome.get("ok"):
                        raise PaymentError("该订单已支付到账，无需重复付款", "order_already_paid", 409)
            except PaymentError as exc:
                if exc.code == "order_already_paid":
                    raise
            except Exception:
                pass
        close_expired_orders(store)
        fresh = store.order_by_no(order_no)
        if fresh is not None and fresh["status"] != "pending":
            raise PaymentError("订单已超过支付有效期并关闭，请重新下单", "order_closed", 409)

    order_provider = _resolve_provider(provider, order)
    # 已有智维单号时先查单确认未处于已付/已退款；查询失败不阻塞重试原单。
    if order.get("provider_order_no"):
        try:
            remote = _provider_query(order_provider, order)
            if isinstance(remote, dict) and remote.get("ok"):
                if remote.get("trade_status") in SUCCESS_STATUSES:
                    outcome = query_and_deliver(store, order_provider, order["order_no"])
                    if outcome.get("ok"):
                        raise PaymentError("该订单已支付到账，无需重复付款", "order_already_paid", 409)
                if remote.get("provider_status") in ("closed", "refunded"):
                    raise PaymentError("该订单在支付站已关闭或退款，请重新下单", "order_not_payable", 409)
        except PaymentError as exc:
            if exc.code in ("order_already_paid", "order_not_payable"):
                raise
        except Exception:
            pass

    outcome = _acquire_provider_checkout(
        store, order, order_provider, resolver=None, channel=None, ip=ip, user=user,
        replayed=False, want_qr=want_qr)
    if not outcome.get("ok"):
        raise outcome["error"]
    _audit(store, user, "payment_order_checkout_resumed", order["order_no"], ip,
           {"provider_order_no": bool(outcome["order"].get("provider_order_no"))})
    return {"order": _safe_order(outcome["order"], store),
            "checkout": outcome["checkout"], "resumed": True, "replayed": False}


def cancel_user_order(store, provider, user, order_no):
    """用户取消本地 pending 订单；若智维侧已付则优先交付，绝不把已付款单关闭丢弃。"""
    row = store.one("SELECT * FROM payment_orders WHERE user_id=? AND order_no=?",
                    (int(user["id"]), str(order_no or "")))
    if row is None:
        raise PaymentError("订单不存在", "order_not_found", 404)
    order = dict(row)
    if order["status"] != "pending":
        return {"order": _safe_order(order, store), "cancelled": False,
                "status": order["status"]}

    order_provider = None
    if order.get("provider_order_no"):
        order_provider = _resolve_provider(provider, order)
    if order_provider is not None:
        try:
            remote = _provider_query(order_provider, order)
            if isinstance(remote, dict) and remote.get("ok") and remote.get("trade_status") in SUCCESS_STATUSES:
                outcome = query_and_deliver(store, order_provider, order["order_no"])
                if outcome.get("ok"):
                    fresh = store.order_by_no(order_no)
                    return {"order": _safe_order(fresh, store) if fresh else None,
                            "cancelled": False, "status": "delivered"}
        except Exception:
            # 查单暂时失败：为避免误关已付单，拒绝取消，请用户稍后重试或继续支付。
            raise PaymentError("暂时无法核实支付状态，请稍后重试取消或点击继续支付",
                               "payment_order_cancel_unverified", 503)

    now = time.time()
    with store.transaction():
        cursor = store.execute(
            """UPDATE payment_orders SET status='closed', key_sync_status='synced', updated_at=?
               WHERE id=? AND user_id=? AND status='pending'""",
            (now, order["id"], int(user["id"])))
    if cursor.rowcount == 1:
        _audit(store, user, "payment_order_cancelled", order_no, detail={"reason": "user_cancel"})
        fresh = store.order_by_no(order_no)
        return {"order": _safe_order(fresh, store) if fresh else None, "cancelled": True,
                "status": "closed"}
    fresh = store.order_by_no(order_no)
    return {"order": _safe_order(fresh, store) if fresh else None, "cancelled": False,
            "status": fresh["status"] if fresh else order["status"]}


def list_user_orders(store, user_id, limit=50, offset=0):
    try:
        limit = max(1, min(100, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(offset))
    except (TypeError, ValueError):
        offset = 0
    rows = store.query(
        """SELECT * FROM payment_orders WHERE user_id=?
           ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
        (int(user_id), limit, offset))
    total = int(store.value("SELECT COUNT(*) FROM payment_orders WHERE user_id=?",
                            (int(user_id),), 0))
    return [_safe_order(row, store) for row in rows], total


def get_user_order(store, user_id, order_no):
    row = store.one(
        "SELECT * FROM payment_orders WHERE user_id=? AND order_no=?",
        (int(user_id), str(order_no or "")))
    if row is None:
        raise PaymentError("订单不存在", "order_not_found", 404)
    return _safe_order(row, store)


def list_admin_orders(store, limit=50, offset=0, search="", status="", channel_id=None):
    try:
        limit = max(1, min(100, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(offset))
    except (TypeError, ValueError):
        offset = 0
    where = " WHERE 1=1"
    args = []
    if search:
        where += (" AND (o.order_no LIKE ? OR o.provider_order_no LIKE ? "
                  "OR o.provider_trade_no LIKE ? OR u.email LIKE ?)")
        term = "%" + str(search)[:128] + "%"
        args.extend((term, term, term, term))
    if status:
        where += " AND o.status=?"
        args.append(str(status))
    if channel_id not in (None, ""):
        try:
            where += " AND o.channel_id=?"
            args.append(int(channel_id))
        except (TypeError, ValueError):
            pass
    rows = store.query("""SELECT o.*, u.email AS user_email FROM payment_orders o
                          JOIN users u ON u.id=o.user_id""" + where +
                        " ORDER BY o.created_at DESC, o.id DESC LIMIT ? OFFSET ?",
                        args + [limit, offset])
    total = int(store.value("SELECT COUNT(*) FROM payment_orders o JOIN users u ON u.id=o.user_id" + where,
                            args, 0))
    channels = {}
    for row in store.payment_channels():
        public = payment_channels.public_channel(row)
        if public:
            channels[int(public["id"])] = public
    orders = []
    for row in rows:
        item = _safe_order(row, store)
        channel = channels.get(int(row["channel_id"])) if row["channel_id"] is not None else None
        item.update(id=row["id"], user_id=row["user_id"], user_email=row["user_email"],
                    channel_name=(channel or {}).get("name") or "",
                    channel_provider_label=((channel or {}).get("provider_label") or ""),
                    supports_refund_api=bool((channel or {}).get("supports_refund_api", True)),
                    refunds=_refund_rows(store, row["id"]),
                    refunded_cents=int(store.value(
                        "SELECT COALESCE(SUM(amount_cents),0) FROM payment_refunds WHERE order_id=? AND status='succeeded'",
                        (row["id"],), 0)))
        orders.append(item)
    return orders, total


def list_admin_events(store, limit=50, offset=0, search="", provider="", verify_status="", process_status=""):
    try:
        limit = max(1, min(100, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(offset))
    except (TypeError, ValueError):
        offset = 0
    where = " WHERE 1=1"
    args = []
    if search:
        where += " AND (provider_event_key LIKE ? OR summary_json LIKE ?)"
        term = "%" + str(search)[:128] + "%"
        args.extend((term, term))
    if provider:
        where += " AND provider=?"
        args.append(str(provider)[:32])
    if verify_status:
        where += " AND verify_status=?"
        args.append(str(verify_status)[:32])
    if process_status:
        where += " AND process_status=?"
        args.append(str(process_status)[:32])
    rows = store.query(
        "SELECT * FROM payment_events" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        args + [limit, offset])
    total = int(store.value("SELECT COUNT(*) FROM payment_events" + where, args, 0))
    items = []
    for row in rows:
        try:
            summary = json.loads(row["summary_json"] or "{}")
        except (TypeError, ValueError):
            summary = {}
        items.append({
            "id": row["id"], "provider": row["provider"],
            "provider_event_key": row["provider_event_key"],
            "summary": summary if isinstance(summary, dict) else {},
            "verify_status": row["verify_status"], "process_status": row["process_status"],
            "trade_status": row["trade_status"], "error": row["error"],
            "received_at": row["received_at"], "processed_at": row["processed_at"],
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        })
    return items, total


def admin_query_order(store, provider, order_id):
    order = store.one("SELECT * FROM payment_orders WHERE id=?", (int(order_id),))
    if order is None:
        raise PaymentError("订单不存在", "order_not_found", 404)
    refunds = [row for row in store.query(
        "SELECT * FROM payment_refunds WHERE order_id=? AND status='processing' ORDER BY id", (order["id"],))]
    if refunds:
        return {"results": [query_refund_and_finalize(store, provider, row["id"]) for row in refunds]}
    if order["status"] in ("pending", "paid"):
        return {"results": [query_and_deliver(store, provider, order["order_no"],
                                              allow_reopen=True)]}
    if order["status"] == "closed":
        # 后台查单是可操作入口：关闭订单经 Provider 确认已支付后可受控重开交付。
        return {"results": [query_and_deliver(store, provider, order["order_no"],
                                              allow_reopen=True)]}
    if order["status"] == "refunding":
        return {"results": [{"ok": True, "status": "refunding"}]}
    return {"results": [{"ok": True, "status": "not_queryable"}]}


def close_expired_orders(store, at=None):
    """关闭超过 30 分钟仍为 pending 的订单，不触碰已支付或已交付订单。"""
    now = time.time() if at is None else float(at)
    cutoff = now - ORDER_CHECKOUT_SECONDS
    closed = 0
    with store.transaction():
        rows = store.query(
            """SELECT * FROM payment_orders
               WHERE status='pending' AND
                     (checkout_expires_at<=? OR
                      (checkout_expires_at IS NULL AND created_at<=?))
               ORDER BY id""", (now, cutoff))
        for row in rows:
            cursor = store.execute(
                """UPDATE payment_orders SET status='closed', key_sync_status='synced', updated_at=?
                   WHERE id=? AND status='pending'""", (now, row["id"]))
            if cursor.rowcount != 1:
                continue
            user = store.user_by_id(row["user_id"])
            _audit(store, user or {"id": row["user_id"], "email": ""},
                   "payment_order_closed", row["order_no"],
                   detail={"status": "closed", "reason": "checkout_expired"})
            closed += 1
    return closed


def _safe_refund(row):
    if row is None:
        return None
    return {key: row[key] for key in (
        "id", "refund_no", "order_id", "amount_cents", "reason", "status",
        "provider_refund_no", "operator_user_id", "created_at", "updated_at", "succeeded_at")}


def _refund_rows(store, order_id):
    return [_safe_refund(row) for row in store.query(
        "SELECT * FROM payment_refunds WHERE order_id=? ORDER BY id", (int(order_id),))]


def _request_replay(store, user, scope, key, request_hash):
    key = str(key or "").strip()
    if not key or len(key) > 128:
        raise PaymentError("缺少有效的幂等键", "idempotency_key_required")
    if not request_hash:
        raise PaymentError("缺少有效的请求散列", "invalid_payment_request")
    cached = store.idempotency_record(user["id"], scope, key)
    if cached is None:
        return key, None
    if cached["request_hash"] != request_hash:
        raise PaymentError("同一幂等键不能用于不同请求", "idempotency_conflict", 409)
    try:
        payload = json.loads(cached["response_json"] or "{}")
    except (TypeError, ValueError):
        payload = {}
    status = int(cached.get("status") or 200)
    if isinstance(payload, dict) and payload.get("error") == "refund_result_uncertain":
        raise PaymentError("退款结果尚未确认，请先查询确认后再处理",
                           "refund_result_uncertain", 502)
    if status in (102, 103, 104):
        raise PaymentError("退款操作状态尚未确认，请查询后重试", "idempotency_in_progress", 409)
    return key, payload if isinstance(payload, dict) else {}


def _save_replay(store, user, scope, key, request_hash, response, status=200):
    store.save_idempotency_record(user["id"], scope, key, request_hash, response, status=status)


def _admin_actor(actor):
    if not actor or actor.get("role") != "admin":
        raise PaymentError("需要管理员权限", "forbidden", 403)


def _refundable_cents(store, order, exclude_id=None):
    args = [order["id"]]
    exclude = ""
    if exclude_id is not None:
        exclude = " AND id<>?"
        args.append(int(exclude_id))
    reserved = int(store.value(
        "SELECT COALESCE(SUM(amount_cents),0) FROM payment_refunds WHERE order_id=? "
        "AND status IN ('pending','processing','succeeded')" + exclude, args, 0))
    return int(order["amount_cents"]) - reserved


def _refund_amount(value):
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise PaymentError("退款金额必须是正整数分", "invalid_refund_amount")
    return value


def _refund_decision(payload):
    if not isinstance(payload, dict):
        raise PaymentError("退款请求必须是 JSON 对象", "invalid_refund_request")
    decision = str(payload.get("decision") or "approve").strip().lower()
    if decision not in ("approve", "reject"):
        raise PaymentError("退款审核决定无效", "invalid_refund_decision")
    reason = str(payload.get("reason") or "").strip()
    if not reason or len(reason) > 500:
        raise PaymentError("请填写退款原因", "invalid_refund_reason")
    return decision, reason


def _refund_action(store, order, payload):
    action = str(payload.get("action") or "").strip().lower()
    adjustment = str(payload.get("adjustment") or "").strip()
    if action not in ("none", "revoke_period", "partial_keep", "manual"):
        raise PaymentError("请选择明确的权益处理方式", "invalid_refund_action")
    if len(adjustment) > 1000:
        raise PaymentError("权益调整说明过长", "invalid_refund_action")
    if order["product_type"] == "addon":
        if action not in ("none", "manual"):
            raise PaymentError("加量包仅支持自动回收或人工处理", "invalid_refund_action")
    elif action == "none":
        raise PaymentError("套餐退款必须明确选择权益处理方式", "invalid_refund_action")
    if action in ("revoke_period", "partial_keep", "manual") and not adjustment:
        raise PaymentError("请记录明确的权益调整说明", "invalid_refund_action")
    if action == "none":
        purchase = store.one("SELECT * FROM addon_purchases WHERE order_id=?", (order["id"],))
        if purchase is None:
            raise PaymentError("加量包购买记录不存在", "refund_manual_required", 409)
        if int(purchase["remaining_tokens"]) <= 0:
            raise PaymentError("加量包没有可回收余额，需人工处理", "refund_manual_required", 409)
        balance = store.one("SELECT balance_tokens FROM addon_balances WHERE user_id=?", (order["user_id"],))
        if balance is None or int(balance["balance_tokens"]) < int(purchase["remaining_tokens"]):
            raise PaymentError("加量包余额不足，需人工核对后调整", "refund_manual_required", 409)
    if action == "revoke_period":
        active = store.one(
            "SELECT * FROM user_plan_periods WHERE user_id=? AND status='active'", (order["user_id"],))
        if active is None or int(active["source_order_id"] or 0) != int(order["id"]):
            raise PaymentError("当前周期不属于该订单，不能自动回收", "refund_manual_required", 409)
    return action, adjustment


def _new_refund_no(store):
    while True:
        value = "RF-%d-%s" % (int(time.time() * 1000), secrets.token_hex(8))
        if store.one("SELECT 1 FROM payment_refunds WHERE refund_no=?", (value,)) is None:
            return value


def request_refund(store, user, order_no, reason, idempotency_key, request_hash):
    """用户提交退款申请；同一订单只允许一个进行中的申请。"""
    if not user or user.get("id") is None:
        raise PaymentError("用户不存在", "order_user_not_found", 404)
    reason = str(reason or "").strip()
    if not reason or len(reason) > 500:
        raise PaymentError("请填写退款原因", "invalid_refund_reason")
    scope = "payment_refund_request"
    key, cached = _request_replay(store, user, scope, idempotency_key, request_hash)
    if cached is not None:
        return dict(cached, replayed=True)
    with store.transaction():
        order = store.one("SELECT * FROM payment_orders WHERE user_id=? AND order_no=?",
                          (user["id"], str(order_no or "")))
        if order is None:
            raise PaymentError("订单不存在", "order_not_found", 404)
        if order["status"] not in ("delivered", "refunding"):
            raise PaymentError("仅已交付订单可申请退款", "refund_order_not_delivered", 409)
        # 已全部退款的订单仍可重放原请求，但不再接受新申请。
        if order["status"] == "refunding" and store.one(
                "SELECT 1 FROM payment_refunds WHERE order_id=? AND status IN ('pending','processing')",
                (order["id"],)):
            raise PaymentError("该订单已有进行中的退款申请", "refund_in_progress", 409)
        active = store.one("SELECT * FROM payment_refunds WHERE order_id=? AND status IN ('pending','processing')",
                           (order["id"],))
        if active is not None:
            raise PaymentError("该订单已有进行中的退款申请", "refund_in_progress", 409)
        if int(order["amount_cents"]) <= 0:
            raise PaymentError("该订单为 0 元订单，无需退款；如需调整权益请联系管理员",
                               "refund_not_supported_for_free_order", 400)
        refundable = _refundable_cents(store, order)
        if refundable <= 0:
            raise PaymentError("该订单已无可退余额", "refund_amount_exceeded", 409)
        now = time.time()
        cursor = store.execute(
            """INSERT INTO payment_refunds(refund_no, order_id, amount_cents, reason, status,
                   created_at, updated_at) VALUES(?,?,?,?,'pending',?,?)""",
            (_new_refund_no(store), order["id"], int(refundable), reason, now, now))
        refund = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (cursor.lastrowid,)))
        response = {"refund": _safe_refund(refund)}
        _save_replay(store, user, scope, key, request_hash, response)
        _audit(store, user, "payment_refund_requested", order["order_no"],
               detail={"refund_id": refund["id"], "amount_cents": refund["amount_cents"]})
    return dict(response, replayed=False)


def _has_uncertain_refund(store, order_id):
    rows = store.query("SELECT id FROM payment_refunds WHERE order_id=? AND status='processing'",
                       (int(order_id),))
    for row in rows:
        adjustment = store.one(
            "SELECT payload_json FROM payment_refund_adjustments WHERE refund_id=? ORDER BY id DESC LIMIT 1",
            (row["id"],))
        try:
            payload = json.loads(adjustment["payload_json"] or "{}") if adjustment is not None else {}
        except (TypeError, ValueError):
            payload = {}
        if isinstance(payload, dict) and payload.get("uncertain") is True:
            return True
    return False


def _renew_refund_lease(store, lease):
    from wbportal.gateway import GatewayError

    try:
        store.renew_gateway_operation(lease)
    except GatewayError:
        raise PaymentError("退款操作租约已丢失，请查询确认", "refund_result_uncertain", 409)


def _finish_refund_lease(store, lease):
    from wbportal.gateway import GatewayError

    try:
        store.finish_gateway_operation(lease)
    except GatewayError:
        raise PaymentError("退款操作租约已丢失，请查询确认", "refund_result_uncertain", 409)


def _cancel_unsent_refund(store, actor, reservation, error_code, ip=""):
    """退还未发送给 Provider 的预留：恢复订单/退款状态并记录 provider_attempted=false。"""
    order = reservation.get("order") or {}
    refund = reservation.get("refund") or {}
    adjustment_id = reservation.get("adjustment_id")
    if not order or not refund or adjustment_id is None:
        return
    payload_json = json.dumps({
        "action": reservation.get("action") or "",
        "adjustment": reservation.get("adjustment") or "",
        "amount_cents": int(reservation.get("amount") or 0),
        "uncertain": False,
        "cancelled": True,
        "provider_attempted": False,
        "cancel_reason": str(error_code or "not_sent")[:64],
    }, ensure_ascii=False, separators=(",", ":"))
    now = time.time()
    try:
        with store.transaction():
            current_adjustment = store.one(
                "SELECT payload_json FROM payment_refund_adjustments WHERE id=?",
                (adjustment_id,))
            try:
                current_payload = json.loads(
                    (dict(current_adjustment) if current_adjustment is not None else {}
                     ).get("payload_json") or "{}")
            except (TypeError, ValueError):
                current_payload = {}
            if isinstance(current_payload, dict) and current_payload.get("provider_attempted"):
                return
            store.execute(
                """UPDATE payment_refunds SET status='failed', updated_at=?
                   WHERE id=? AND status='processing'""", (now, refund["id"]))
            store.execute(
                """UPDATE payment_orders SET status='delivered', updated_at=?
                   WHERE id=? AND status='refunding'""", (now, order["id"]))
            store.execute(
                "UPDATE payment_refund_adjustments SET payload_json=? WHERE id=?",
                (payload_json, adjustment_id))
            _audit(store, actor, "payment_refund_cancelled_not_sent", order.get("order_no", ""), ip,
                   {"refund_id": refund["id"], "amount_cents": reservation.get("amount"),
                    "error_type": error_code})
    except Exception as exc:
        logger.warning("payment_refund_cancel_failed refund_id=%s error_type=%s",
                       refund.get("id"), type(exc).__name__)


def admin_cancel_refund(store, actor, refund_id, payload, idempotency_key, request_hash, ip=""):
    """取消尚未发送 Provider 的退款预留，或把确定未发送的 processing 退款标记失败。"""
    _admin_actor(actor)
    if not isinstance(payload, dict):
        raise PaymentError("退款取消请求必须是 JSON 对象", "invalid_refund_request")
    reason = str(payload.get("reason") or "管理员取消未发送退款").strip()
    if len(reason) > 500:
        raise PaymentError("取消原因过长", "invalid_refund_request")
    scope = "admin_payment_refund_cancel"
    key, cached = _request_replay(store, actor, scope, idempotency_key, request_hash)
    if cached is not None:
        return dict(cached, replayed=True)
    refund = _refund_by_id(store, refund_id)
    if refund is None:
        raise PaymentError("退款记录不存在", "refund_not_found", 404)
    if refund["status"] == "pending":
        with store.transaction():
            current = store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],))
            if current is None or current["status"] != "pending":
                raise PaymentError("退款状态已变化，请刷新后重试", "refund_state_conflict", 409)
            now = time.time()
            store.execute(
                "UPDATE payment_refunds SET status='failed', reason=?, operator_user_id=?, updated_at=? WHERE id=? AND status='pending'",
                ((str(current["reason"] or "") + "（" + reason + "）")[:500], actor["id"], now, current["id"]))
            result = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (current["id"],)))
            response = {"refund": _safe_refund(result)}
            _save_replay(store, actor, scope, key, request_hash, response)
            _audit(store, actor, "payment_refund_cancelled", "", ip,
                   {"refund_id": current["id"], "reason": reason})
        return dict(response, replayed=False)
    if refund["status"] != "processing":
        raise PaymentError("仅待审核或结果未确认的退款可取消", "refund_not_cancellable", 409)
    adjustment = store.one(
        "SELECT * FROM payment_refund_adjustments WHERE refund_id=? ORDER BY id DESC LIMIT 1",
        (refund["id"],))
    try:
        adjustment_payload = json.loads(
            (dict(adjustment) if adjustment is not None else {}).get("payload_json") or "{}")
    except (TypeError, ValueError):
        adjustment_payload = {}
    if not isinstance(adjustment_payload, dict) or adjustment_payload.get("provider_attempted"):
        raise PaymentError("退款请求可能已发送至支付渠道，请先查询确认结果",
                           "refund_provider_attempted", 409)
    order = store.one("SELECT * FROM payment_orders WHERE id=?", (refund["order_id"],))
    if order is None:
        raise PaymentError("订单不存在", "order_not_found", 404)
    with store.transaction():
        current = store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],))
        if current is None or current["status"] != "processing":
            raise PaymentError("退款状态已变化，请刷新后重试", "refund_state_conflict", 409)
        now = time.time()
        store.execute("UPDATE payment_refunds SET status='failed', updated_at=? WHERE id=? AND status='processing'",
                      (now, current["id"]))
        store.execute("UPDATE payment_orders SET status='delivered', updated_at=? WHERE id=? AND status='refunding'",
                      (now, order["id"]))
        cancelled_payload = dict(adjustment_payload)
        cancelled_payload.update({"uncertain": False, "cancelled": True,
                                  "provider_attempted": False,
                                  "cancel_reason": reason[:200]})
        if adjustment is not None:
            store.execute("UPDATE payment_refund_adjustments SET payload_json=? WHERE id=?",
                          (json.dumps(cancelled_payload, ensure_ascii=False, separators=(",", ":")),
                           adjustment["id"]))
        result = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (current["id"],)))
        response = {"refund": _safe_refund(result)}
        _save_replay(store, actor, scope, key, request_hash, response)
        _audit(store, actor, "payment_refund_cancelled", order["order_no"], ip,
               {"refund_id": current["id"], "reason": reason, "provider_attempted": False})
    return dict(response, replayed=False)


def admin_refund(store, provider, actor, order_id, payload, idempotency_key, request_hash, ip=""):
    """管理员审核退款；Provider 成功仅进入 processing，查询确认后才回收权益。"""
    from wbportal.gateway import GatewayError

    _admin_actor(actor)
    scope = "admin_payment_refund"
    key, cached = _request_replay(store, actor, scope, idempotency_key, request_hash)
    if cached is not None:
        return dict(cached, replayed=True)
    decision, reason = _refund_decision(payload)
    if decision == "reject":
        with store.transaction():
            order = store.one("SELECT * FROM payment_orders WHERE id=?", (int(order_id),))
            if order is None:
                raise PaymentError("订单不存在", "order_not_found", 404)
            refund = store.one("SELECT * FROM payment_refunds WHERE order_id=? AND status='pending' ORDER BY id DESC",
                               (order["id"],))
            if refund is None:
                raise PaymentError("没有待审核的退款申请", "refund_not_pending", 409)
            now = time.time()
            store.execute("UPDATE payment_refunds SET status='rejected', reason=?, operator_user_id=?, updated_at=? WHERE id=?",
                          (reason, actor["id"], now, refund["id"]))
            result = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],)))
            response = {"refund": _safe_refund(result)}
            _save_replay(store, actor, scope, key, request_hash, response)
            _audit(store, actor, "payment_refund_rejected", order["order_no"], ip,
                   {"refund_id": result["id"], "reason": reason})
        return dict(response, replayed=False)

    amount = _refund_amount(payload.get("amount_cents"))
    reservation = {"order": None, "refund": None, "adjustment_id": None,
                   "action": "", "adjustment": "", "amount": amount}
    try:
        lease = store.claim_gateway_operation("payment_refund:%d" % int(order_id))
    except GatewayError:
        raise PaymentError("该订单另有退款操作尚未确认，请查询后重试", "idempotency_in_progress", 409)
    provider_attempted = False
    try:
        reserved = store.reserve_idempotency_record(actor["id"], scope, key, request_hash,
                                                    {"status": "refund_pending"})
        if not reserved:
            _, cached = _request_replay(store, actor, scope, key, request_hash)
            if cached is not None:
                return dict(cached, replayed=True)
            raise PaymentError("退款操作状态尚未确认，请查询后重试", "idempotency_in_progress", 409)
        with store.keep_gateway_operation_alive(lease) as lost:
            with store.transaction():
                _renew_refund_lease(store, lease)
                order = store.one("SELECT * FROM payment_orders WHERE id=?", (int(order_id),))
                if order is None:
                    raise PaymentError("订单不存在", "order_not_found", 404)
                if order["status"] not in ("delivered", "refunding"):
                    raise PaymentError("仅已交付订单可退款", "refund_order_not_delivered", 409)
                provider = _resolve_provider(provider, order)
                if provider is None:
                    raise PaymentError("支付通道不可用", "payment_provider_failed", 502)
                if getattr(provider, "supports_refund_api", True) is False:
                    raise PaymentError("该支付通道不支持接口退款，请使用人工退款登记",
                                       "manual_refund_required", 409)
                if _has_uncertain_refund(store, order["id"]):
                    raise PaymentError("该订单有结果待确认的退款，请先查询确认", "refund_in_progress", 409)
                refund = store.one("SELECT * FROM payment_refunds WHERE order_id=? AND status='pending' ORDER BY id DESC",
                                   (order["id"],))
                if refund is not None:
                    available = _refundable_cents(store, order, refund["id"])
                else:
                    available = _refundable_cents(store, order)
                if amount > available:
                    raise PaymentError("退款金额超过可退余额", "refund_amount_exceeded", 409)
                action, adjustment = _refund_action(store, order, payload)
                now = time.time()
                if refund is None:
                    refund_no = _new_refund_no(store)
                    cursor = store.execute(
                        """INSERT INTO payment_refunds(refund_no, order_id, amount_cents, reason, status,
                           operator_user_id, created_at, updated_at)
                           VALUES(?,?,?,?,'pending',?,?,?)""",
                        (refund_no, order["id"], amount, reason, actor["id"], now, now))
                    refund = store.one("SELECT * FROM payment_refunds WHERE id=?", (cursor.lastrowid,))
                else:
                    store.execute("UPDATE payment_refunds SET amount_cents=?, reason=?, operator_user_id=?, updated_at=? WHERE id=?",
                                  (amount, reason, actor["id"], now, refund["id"]))
                    refund = store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],))
                adjustment_json = json.dumps({"action": action, "adjustment": adjustment,
                                              "amount_cents": amount, "provider_attempted": True},
                                             ensure_ascii=False, separators=(",", ":"))
                # 网络调用前持久化不确定预留；崩溃或 fencing 丢失也不能释放金额。
                uncertain_json = json.dumps({"action": action, "adjustment": adjustment,
                                             "amount_cents": amount, "uncertain": True,
                                             "uncertain_reason": "provider_call_pending",
                                             "provider_attempted": False},
                                            ensure_ascii=False, separators=(",", ":"))
                store.execute("UPDATE payment_refunds SET status='processing', updated_at=? WHERE id=?",
                              (now, refund["id"]))
                store.execute("UPDATE payment_orders SET status='refunding', updated_at=? WHERE id=?",
                              (now, order["id"]))
                adjustment_cursor = store.execute("""INSERT INTO payment_refund_adjustments(
                                   refund_id, action, payload_json, created_at) VALUES(?,?,?,?)""",
                                  (refund["id"], action, uncertain_json, now))
                adjustment_id = adjustment_cursor.lastrowid
                reservation.update(order=dict(order), refund=dict(refund),
                                   adjustment_id=adjustment_id, action=action,
                                   adjustment=adjustment)

            def mark_uncertain(error_type, message):
                uncertain_json = json.dumps({"action": action, "adjustment": adjustment,
                                             "amount_cents": amount, "uncertain": True,
                                             "uncertain_reason": error_type,
                                             "provider_attempted": True},
                                            ensure_ascii=False, separators=(",", ":"))
                with store.transaction():
                    _finish_refund_lease(store, lease)
                    store.execute("UPDATE payment_refunds SET status='processing', updated_at=? WHERE id=? AND status='processing'",
                                  (time.time(), refund["id"]))
                    store.execute("UPDATE payment_orders SET status='refunding', updated_at=? WHERE id=?",
                                  (time.time(), order["id"]))
                    store.execute("UPDATE payment_refund_adjustments SET payload_json=? WHERE id=?",
                                  (uncertain_json, adjustment_id))
                    result = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],)))
                    response = {"error": "refund_result_uncertain", "uncertain": True,
                                "refund": _safe_refund(result)}
                    # 104 使 API 重放返回"处理中"而不是 200 成功；原错误保留在响应头部记录中。
                    _save_replay(store, actor, scope, key, request_hash, response, 104)
                    _audit(store, actor, "payment_refund_uncertain", order["order_no"], ip,
                           {"refund_id": refund["id"], "amount_cents": amount,
                            "error_type": error_type,
                            "provider_attempted": True})
                raise PaymentError(message, "refund_result_uncertain", 502)

            if lost.is_set():
                raise PaymentError("退款操作租约已丢失，未发送退款请求，可重新发起",
                                   "refund_result_uncertain", 409)
            _renew_refund_lease(store, lease)
            if lost.is_set():
                raise PaymentError("退款操作租约已丢失，未发送退款请求，可重新发起",
                                   "refund_result_uncertain", 409)
            attempted_json = json.dumps(
                {"action": action, "adjustment": adjustment, "amount_cents": amount,
                 "uncertain": True, "uncertain_reason": "provider_call_in_flight",
                 "provider_attempted": True},
                ensure_ascii=False, separators=(",", ":"))
            with store.transaction():
                _renew_refund_lease(store, lease)
                store.execute("UPDATE payment_refund_adjustments SET payload_json=? WHERE id=?",
                              (attempted_json, adjustment_id))
            provider_attempted = True
            try:
                remote = provider.refund(order["order_no"], refund["refund_no"], amount, reason)
            except Exception as exc:
                mark_uncertain(type(exc).__name__, "退款结果尚未确认，请查询确认后再处理")
            if lost.is_set():
                raise PaymentError("退款操作租约已丢失，请查询确认", "refund_result_uncertain", 409)
            if not isinstance(remote, dict) or remote.get("ok") is not True:
                if isinstance(remote, dict) and remote.get("ok") is False and remote.get("definitive_failure") is True:
                    with store.transaction():
                        _finish_refund_lease(store, lease)
                        store.execute("UPDATE payment_refunds SET status='failed', updated_at=? WHERE id=? AND status='processing'",
                                      (time.time(), refund["id"]))
                        store.execute("UPDATE payment_orders SET status='delivered', updated_at=? WHERE id=?",
                                      (time.time(), order["id"]))
                        _save_replay(store, actor, scope, key, request_hash,
                                     {"error": "payment_provider_failed", "refund": _safe_refund(
                                         store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],)))}, 502)
                        _audit(store, actor, "payment_refund_provider_failed", order["order_no"], ip,
                               {"refund_id": refund["id"], "error_type": "provider_rejected"})
                    raise PaymentError("支付渠道明确拒绝退款，请核对后重试", "payment_provider_failed", 502)
                error_type = _text(remote.get("error_type"), 64) if isinstance(remote, dict) else ""
                mark_uncertain(error_type or "provider_not_definitive", "退款结果尚未确认，请查询确认后再处理")
            if remote.get("out_trade_no") not in (None, "", order["order_no"]) or remote.get("out_request_no") not in (None, "", refund["refund_no"]):
                mark_uncertain("provider_mismatch", "退款响应关联不匹配，请查询确认后再处理")
            with store.transaction():
                _finish_refund_lease(store, lease)
                changed = store.execute(
                    "UPDATE payment_refunds SET provider_refund_no=?, updated_at=? WHERE id=? AND status='processing'",
                    (_text(remote.get("trade_no"), 128) or None, time.time(), refund["id"]))
                if changed.rowcount != 1:
                    raise PaymentError("退款状态已变化，请查询确认", "refund_state_conflict", 409)
                store.execute("UPDATE payment_refund_adjustments SET payload_json=? WHERE id=?",
                              (adjustment_json, adjustment_id))
                result = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],)))
                response = {"refund": _safe_refund(result)}
                _save_replay(store, actor, scope, key, request_hash, response)
                _audit(store, actor, "payment_refund_processing", order["order_no"], ip,
                       {"refund_id": result["id"], "amount_cents": amount, "action": action})
            return dict(response, replayed=False)
    except PaymentError as exc:
        if not provider_attempted and reservation["adjustment_id"] is not None:
            _cancel_unsent_refund(store, actor, reservation, exc.code, ip)
        cached = store.idempotency_record(actor["id"], scope, key)
        if not provider_attempted and (cached is None or int(cached.get("status") or 200) in (102, 103)):
            store.delete_idempotency_record(actor["id"], scope, key)
        raise
    except Exception:
        if not provider_attempted and reservation["adjustment_id"] is not None:
            _cancel_unsent_refund(store, actor, reservation, "internal_error", ip)
        cached = store.idempotency_record(actor["id"], scope, key)
        if not provider_attempted and (cached is None or int(cached.get("status") or 200) in (102, 103)):
            store.delete_idempotency_record(actor["id"], scope, key)
        raise
    finally:
        with store.transaction():
            store.release_gateway_operation(lease)


def admin_mark_refund(store, provider, actor, order_id, payload, idempotency_key, request_hash, ip=""):
    """线下退款登记：用于不支持退款 API 的通道，直接写成功退款与权益调整。"""
    _admin_actor(actor)
    scope = "admin_payment_mark_refund"
    key, cached = _request_replay(store, actor, scope, idempotency_key, request_hash)
    if cached is not None:
        return dict(cached, replayed=True)
    if not isinstance(payload, dict):
        raise PaymentError("退款登记请求必须是 JSON 对象", "invalid_refund_request")
    amount = _refund_amount(payload.get("amount_cents"))
    reason = str(payload.get("reason") or "").strip()
    if not reason or len(reason) > 500:
        raise PaymentError("请填写退款原因", "invalid_refund_reason")
    provider_refund_no = str(payload.get("provider_refund_no") or "").strip()[:128]
    try:
        with store.transaction():
            order = store.one("SELECT * FROM payment_orders WHERE id=?", (int(order_id),))
            if order is None:
                raise PaymentError("订单不存在", "order_not_found", 404)
            if order["status"] not in ("delivered", "refunding"):
                raise PaymentError("仅已交付订单可登记退款", "refund_order_not_delivered", 409)
            pvd = _resolve_provider(provider, order)
            if pvd is not None and getattr(pvd, "supports_refund_api", True) is not False:
                raise PaymentError("该支付通道支持接口退款，请使用退款审核", "manual_refund_not_allowed", 409)
            if _has_uncertain_refund(store, order["id"]):
                raise PaymentError("该订单有结果待确认的退款，请先查询确认", "refund_in_progress", 409)
            pending = store.one(
                "SELECT * FROM payment_refunds WHERE order_id=? AND status='pending' ORDER BY id DESC",
                (order["id"],))
            available = _refundable_cents(store, order, pending["id"] if pending is not None else None)
            if amount > available:
                raise PaymentError("退款金额超过可退余额", "refund_amount_exceeded", 409)
            action, adjustment = _refund_action(store, order, payload)
            now = time.time()
            if pending is not None:
                store.execute(
                    """UPDATE payment_refunds SET amount_cents=?, reason=?, status='succeeded',
                       provider_refund_no=?, operator_user_id=?, updated_at=?, succeeded_at=? WHERE id=?""",
                    (amount, reason, provider_refund_no or None, actor["id"], now, now, pending["id"]))
                refund_id = pending["id"]
            else:
                cursor = store.execute(
                    """INSERT INTO payment_refunds(refund_no, order_id, amount_cents, reason, status,
                       provider_refund_no, operator_user_id, created_at, updated_at, succeeded_at)
                       VALUES(?,?,?,?,'succeeded',?,?,?,?,?)""",
                    (_new_refund_no(store), order["id"], amount, reason,
                     provider_refund_no or None, actor["id"], now, now, now))
                refund_id = cursor.lastrowid
            refund_row = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (refund_id,)))
            payload_json = json.dumps(
                {"action": action, "adjustment": adjustment, "amount_cents": amount, "manual": True},
                ensure_ascii=False, separators=(",", ":"))
            store.execute(
                """INSERT INTO payment_refund_adjustments(refund_id, action, payload_json, created_at)
                   VALUES(?,?,?,?)""", (refund_id, action, payload_json, now))
            applied = _apply_refund_adjustment(store, order, refund_row, action,
                                               {"action": action, "adjustment": adjustment}, now)
            if action == "none" and applied.get("tokens") is not None:
                posted_payload = {"action": action, "adjustment": adjustment,
                                  "amount_cents": amount, "manual": True,
                                  "refunded_tokens": int(applied["tokens"])}
                store.execute(
                    "UPDATE payment_refund_adjustments SET payload_json=? WHERE refund_id=? AND id=(SELECT MAX(id) FROM payment_refund_adjustments WHERE refund_id=?)",
                    (json.dumps(posted_payload, ensure_ascii=False, separators=(",", ":")),
                     refund_id, refund_id))
            succeeded_total = int(store.value(
                "SELECT COALESCE(SUM(amount_cents),0) FROM payment_refunds WHERE order_id=? AND status='succeeded'",
                (order["id"],)))
            order_status = "refunded" if succeeded_total >= int(order["amount_cents"]) else "delivered"
            store.execute(
                "UPDATE payment_orders SET status=?, updated_at=?, key_sync_status='pending' WHERE id=?",
                (order_status, now, order["id"]))
            response = {"refund": _safe_refund(refund_row), "applied": applied}
            _save_replay(store, actor, scope, key, request_hash, response)
            _audit(store, actor, "payment_refund_marked", order["order_no"], ip,
                   {"refund_id": refund_id, "amount_cents": amount, "action": action,
                    "manual": True})
    except Exception:
        cached = store.idempotency_record(actor["id"], scope, key)
        if cached is None or int(cached.get("status") or 200) in (102, 103):
            store.delete_idempotency_record(actor["id"], scope, key)
        raise
    return dict(response, replayed=False)


def _apply_refund_adjustment(store, order, refund, action, payload, now):
    """仅在退款查询确认的同一事务内执行权益回收。"""
    if order["product_type"] == "addon":
        if action != "none":
            return {"manual_required": True}
        purchase = store.one("SELECT * FROM addon_purchases WHERE order_id=?", (order["id"],))
        if purchase is None or int(purchase["remaining_tokens"]) <= 0:
            return {"tokens": 0}
        tokens = int(purchase["remaining_tokens"])
        balance = store.one("SELECT * FROM addon_balances WHERE user_id=?", (order["user_id"],))
        if balance is None or int(balance["balance_tokens"]) < tokens:
            raise PaymentError("加量包余额不足，需人工处理", "refund_manual_required", 409)
        store.execute("UPDATE addon_purchases SET remaining_tokens=0, refunded_tokens=refunded_tokens+?, status='refunded', updated_at=? WHERE id=?",
                      (tokens, now, purchase["id"]))
        store.execute("UPDATE addon_balances SET balance_tokens=balance_tokens-?, version=version+1, updated_at=? WHERE user_id=?",
                      (tokens, now, order["user_id"]))
        store.execute("""INSERT INTO addon_ledger(event_key, user_id, purchase_id, order_id, refund_id,
                          event_type, tokens, balance_after, created_at) VALUES(?,?,?,?,?,'refund',?,?,?)""",
                      ("refund:%d" % refund["id"], order["user_id"], purchase["id"], order["id"], refund["id"],
                       -tokens, int(balance["balance_tokens"]) - tokens, now))
        return {"tokens": tokens}
    if action == "revoke_period":
        store.execute("UPDATE user_plan_periods SET status='cancelled', updated_at=? WHERE source_order_id=? AND status='active'",
                      (now, order["id"]))
        store.execute("UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
                      (now, order["user_id"]))
        if store.one("SELECT 1 FROM user_plan_periods WHERE user_id=? AND status='active'", (order["user_id"],)) is not None:
            raise PaymentError("用户已有其他有效周期，需人工处理", "refund_manual_required", 409)
        user = store.user_by_id(order["user_id"])
        if user is not None and str(user["plan"] or "free") not in ("free", order["plan_id"]):
            raise PaymentError("当前付费权益不属于该订单周期，需人工处理", "refund_manual_required", 409)
        free = entitlements._free_plan(store)
        entitlements._set_user_plan(store, order["user_id"], "free",
                                    free["monthly_tokens"], free["concurrency_limit"], now)
    return {"manual_required": action in ("partial_keep", "manual")}


def _refund_by_id(store, refund_id):
    try:
        value = int(refund_id)
    except (TypeError, ValueError):
        value = 0
    row = store.one("SELECT * FROM payment_refunds WHERE id=?", (value,)) if value > 0 else None
    if row is None:
        row = store.one("SELECT * FROM payment_refunds WHERE refund_no=?", (str(refund_id or ""),))
    return row


def query_refund_and_finalize(store, provider, refund_id):
    """事务外查询退款；确认成功后原子写终态、回收权益和审计。"""
    refund = _refund_by_id(store, refund_id)
    if refund is None:
        return {"ok": False, "status": "refund_not_found"}
    if refund["status"] == "succeeded":
        return {"ok": True, "status": "succeeded", "refund": _safe_refund(refund)}
    if refund["status"] != "processing":
        return {"ok": False, "status": "refund_not_processing"}
    order = store.one("SELECT * FROM payment_orders WHERE id=?", (refund["order_id"],))
    try:
        provider = _resolve_provider(provider, order)
    except PaymentError as exc:
        return {"ok": False, "status": "provider_result_uncertain",
                "definitive_failure": False, "error_type": exc.code}
    if provider is None or getattr(provider, "supports_refund_api", True) is False:
        return {"ok": False, "status": "refund_not_processing"}
    try:
        result = provider.query_refund(order["order_no"], refund["refund_no"])
    except Exception as exc:
        return {"ok": False, "status": "provider_result_uncertain", "definitive_failure": False,
                "error_type": type(exc).__name__}
    if not isinstance(result, dict) or result.get("ok") is not True:
        if isinstance(result, dict) and result.get("ok") is False and result.get("definitive_failure") is True:
            return {"ok": False, "status": "provider_definitive_failure", "definitive_failure": True}
        return {"ok": False, "status": "provider_result_uncertain", "definitive_failure": False,
                "error_type": _text(result.get("error_type"), 64) if isinstance(result, dict) else "invalid_provider_response"}
    if (result.get("out_trade_no") != order["order_no"] or
            result.get("out_request_no") != refund["refund_no"] or
            not _matches_provider(provider, result)):
        return {"ok": False, "status": "provider_mismatch", "definitive_failure": False}
    amount = _amount_cents(result.get("refund_amount") or result.get("refund_fee"))
    if amount != int(refund["amount_cents"]) or result.get("refund_status") not in REFUND_SUCCESS_STATUSES:
        return {"ok": False, "status": "refund_not_confirmed"}
    try:
        with store.transaction():
            current = store.one("SELECT * FROM payment_refunds WHERE id=?", (refund["id"],))
            if current["status"] == "succeeded":
                return {"ok": True, "status": "succeeded", "refund": _safe_refund(current)}
            if current["status"] != "processing":
                return {"ok": False, "status": "refund_not_processing"}
            adjustment = store.one("SELECT * FROM payment_refund_adjustments WHERE refund_id=? ORDER BY id DESC",
                                   (refund["id"],))
            action = adjustment["action"] if adjustment is not None else "manual"
            try:
                payload = json.loads(adjustment["payload_json"] or "{}") if adjustment is not None else {}
            except (TypeError, ValueError):
                payload = {}
            now = time.time()
            applied = _apply_refund_adjustment(store, order, current, action, payload, now)
            if adjustment is not None and action == "none" and applied.get("tokens") is not None:
                updated_payload = dict(payload) if isinstance(payload, dict) else {}
                updated_payload["refunded_tokens"] = int(applied["tokens"])
                store.execute("UPDATE payment_refund_adjustments SET payload_json=? WHERE id=?",
                              (json.dumps(updated_payload, ensure_ascii=False,
                                          separators=(",", ":")), adjustment["id"]))
            store.execute("UPDATE payment_refunds SET status='succeeded', succeeded_at=?, updated_at=? WHERE id=?",
                          (now, now, current["id"]))
            succeeded_total = int(store.value(
                "SELECT COALESCE(SUM(amount_cents),0) FROM payment_refunds WHERE order_id=? AND status='succeeded'",
                (order["id"],)))
            if succeeded_total >= int(order["amount_cents"]):
                order_status = "refunded"
            elif store.one("SELECT 1 FROM payment_refunds WHERE order_id=? AND status IN ('pending','processing')",
                           (order["id"],)) is not None:
                order_status = "refunding"
            else:
                order_status = "delivered"
            store.execute("UPDATE payment_orders SET status=?, updated_at=?, key_sync_status='pending' WHERE id=?",
                          (order_status, now, order["id"]))
            result_row = dict(store.one("SELECT * FROM payment_refunds WHERE id=?", (current["id"],)))
            _audit(store, {"id": None, "email": ""}, "payment_refund_succeeded", order["order_no"],
                   detail={"refund_id": current["id"], "amount_cents": current["amount_cents"],
                           "action": action, "applied": applied})
    except PaymentError as exc:
        return {"ok": False, "status": exc.code, "message": exc.message}
    return {"ok": True, "status": "succeeded", "refund": _safe_refund(result_row)}


def admin_adjust_entitlement(store, actor, order_id, payload, idempotency_key, request_hash, ip=""):
    """独立的人工权益调整；不触发支付，不自动按天折算。"""
    _admin_actor(actor)
    if not isinstance(payload, dict):
        raise PaymentError("权益调整请求必须是 JSON 对象", "invalid_entitlement_adjustment")
    action = str(payload.get("action") or "").strip().lower()
    adjustment = str(payload.get("adjustment") or "").strip()
    if action not in ("revoke_period", "partial_keep", "manual", "revoke_addon") \
            or not adjustment or len(adjustment) > 1000:
        raise PaymentError("请选择权益处理方式并填写明确调整说明", "invalid_entitlement_adjustment")
    scope = "admin_payment_entitlement_adjustment"
    key, cached = _request_replay(store, actor, scope, idempotency_key, request_hash)
    if cached is not None:
        return dict(cached, replayed=True)
    with store.transaction():
        order = store.one("SELECT * FROM payment_orders WHERE id=?", (int(order_id),))
        if order is None:
            raise PaymentError("订单不存在", "order_not_found", 404)
        now = time.time()
        refund_id = None
        if action == "revoke_period":
            active = store.one("SELECT * FROM user_plan_periods WHERE user_id=? AND status='active' AND source_order_id=?",
                               (order["user_id"], order["id"]))
            if active is None:
                raise PaymentError("该订单没有可回收的有效周期", "refund_manual_required", 409)
            if int(active["end_at"]) <= now:
                raise PaymentError("该订单付费周期已到期，请先执行到期处理", "payment_period_expired", 409)
            user = store.user_by_id(order["user_id"])
            if user is not None and str(user["plan"] or "free") not in ("free", order["plan_id"]):
                raise PaymentError("当前付费权益不属于该订单周期，需人工处理", "refund_manual_required", 409)
            store.execute("UPDATE user_plan_periods SET status='cancelled', updated_at=? WHERE source_order_id=? AND status='active' AND end_at>?",
                          (now, order["id"], now))
            store.execute("UPDATE user_plan_changes SET status='cancelled', updated_at=? WHERE user_id=? AND status='scheduled'",
                          (now, order["user_id"]))
            free = entitlements._free_plan(store)
            entitlements._set_user_plan(store, order["user_id"], "free",
                                        free["monthly_tokens"], free["concurrency_limit"], now)
        elif action == "revoke_addon":
            purchase = None
            purchase_id = payload.get("purchase_id")
            if purchase_id is not None:
                if isinstance(purchase_id, bool):
                    raise PaymentError("加量包购买记录无效", "invalid_entitlement_adjustment")
                try:
                    purchase_id = int(purchase_id)
                except (TypeError, ValueError):
                    raise PaymentError("加量包购买记录无效", "invalid_entitlement_adjustment")
                purchase = store.one("SELECT * FROM addon_purchases WHERE id=?", (purchase_id,))
                if purchase is None or int(purchase["user_id"]) != int(order["user_id"]):
                    raise PaymentError("加量包购买记录不存在", "refund_manual_required", 409)
                if order["product_type"] == "addon" and int(purchase["order_id"]) != int(order["id"]):
                    raise PaymentError("加量包购买记录不属于该订单", "refund_manual_required", 409)
            else:
                purchase = store.one("SELECT * FROM addon_purchases WHERE order_id=?", (order["id"],))
                if purchase is None:
                    raise PaymentError("该订单没有可回收的加量包", "refund_manual_required", 409)
            remaining = int(purchase["remaining_tokens"])
            if remaining <= 0:
                raise PaymentError("加量包已无可回收余额", "refund_manual_required", 409)
            balance = store.one("SELECT * FROM addon_balances WHERE user_id=?", (order["user_id"],))
            if balance is None or int(balance["balance_tokens"]) < remaining:
                raise PaymentError("加量包余额不足，需人工核对后调整", "refund_manual_required", 409)
            store.execute(
                """UPDATE addon_purchases SET remaining_tokens=0,
                       refunded_tokens=refunded_tokens+?, status='refunded', updated_at=?
                   WHERE id=? AND remaining_tokens=?""",
                (remaining, now, purchase["id"], remaining))
            store.execute(
                """UPDATE addon_balances SET balance_tokens=balance_tokens-?,
                       version=version+1, updated_at=? WHERE user_id=? AND balance_tokens>=?""",
                (remaining, now, order["user_id"], remaining))
            revoke_payload = json.dumps({
                "adjustment": adjustment, "values": payload,
                "operation": "revoke_addon", "purchase_id": int(purchase["id"]),
                "order_id": int(order["id"]), "revoked_tokens": remaining,
            }, ensure_ascii=False, separators=(",", ":"))
            cursor = store.execute(
                "INSERT INTO payment_refund_adjustments(refund_id, action, payload_json, created_at) VALUES(?,?,?,?)",
                (None, "none", revoke_payload, now))
            adjustment_id = cursor.lastrowid
            store.execute(
                """INSERT INTO addon_ledger(event_key, user_id, purchase_id, order_id,
                       event_type, tokens, balance_after, created_at)
                   VALUES(?,?,?,?,'refund',?,?,?)""",
                ("revoke_addon:%s" % adjustment_id, order["user_id"], purchase["id"],
                 order["id"], -remaining, int(balance["balance_tokens"]) - remaining, now))
            store.execute("UPDATE payment_orders SET key_sync_status='pending', updated_at=? WHERE id=?",
                          (now, order["id"]))
            response = {"adjustment_id": adjustment_id, "action": action,
                        "revoked_tokens": remaining, "purchase_id": int(purchase["id"])}
            _save_replay(store, actor, scope, key, request_hash, response)
            _audit(store, actor, "payment_entitlement_adjusted", order["order_no"], ip,
                   {"adjustment_id": adjustment_id, "action": action, "adjustment": adjustment,
                    "revoked_tokens": remaining})
            return dict(response, replayed=False)
        elif action == "manual":
            allowed = {"quota_monthly_tokens", "concurrency_limit", "note"}
            unknown = set(payload) - allowed - {"action", "adjustment"}
            if unknown:
                raise PaymentError("权益调整包含不支持的字段", "invalid_entitlement_adjustment")
            active_period = store.one(
                "SELECT * FROM user_plan_periods WHERE user_id=? AND status='active' ORDER BY id DESC LIMIT 1",
                (order["user_id"],))
            if active_period is not None and int(active_period["end_at"]) <= now:
                raise PaymentError("当前付费周期已到期，请先执行到期处理", "payment_period_expired", 409)
            quota = payload.get("quota_monthly_tokens")
            concurrency = payload.get("concurrency_limit")
            if quota is not None and (isinstance(quota, bool) or not isinstance(quota, int) or quota < 0):
                raise PaymentError("月额度必须是非负整数", "invalid_entitlement_adjustment")
            if concurrency is not None and (isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency < 1):
                raise PaymentError("并发数必须是正整数", "invalid_entitlement_adjustment")
            if quota is None and concurrency is None:
                raise PaymentError("人工调整必须填写具体权益", "invalid_entitlement_adjustment")
            values = {}
            if quota is not None:
                values["quota_monthly_tokens"] = quota
            if concurrency is not None:
                values["concurrency_limit"] = concurrency
            if payload.get("note") is not None:
                values["note"] = str(payload["note"])[:500]
            if quota is not None:
                if active_period is not None:
                    if int(active_period["source_order_id"] or 0) != int(order["id"]):
                        raise PaymentError("当前活跃周期属于其他订单，需人工处理", "refund_manual_required", 409)
                    changed = store.execute(
                        "UPDATE user_plan_periods SET quota_tokens=?, updated_at=? WHERE id=? AND status='active' AND source_order_id=? AND end_at>?",
                        (quota, now, active_period["id"], order["id"], now))
                    if changed.rowcount != 1:
                        raise PaymentError("活跃付费周期已变化，需人工处理", "refund_manual_required", 409)
            store.update_user(order["user_id"], **values)
        cursor = store.execute(
            "INSERT INTO payment_refund_adjustments(refund_id, action, payload_json, created_at) VALUES(?,?,?,?)",
            (refund_id, action, json.dumps({"adjustment": adjustment, "values": payload},
                                          ensure_ascii=False, separators=(",", ":")), now))
        adjustment_id = cursor.lastrowid
        store.execute("UPDATE payment_orders SET key_sync_status='pending', updated_at=? WHERE id=?", (now, order["id"]))
        response = {"adjustment_id": adjustment_id, "action": action}
        _save_replay(store, actor, scope, key, request_hash, response)
        _audit(store, actor, "payment_entitlement_adjusted", order["order_no"], ip,
               {"adjustment_id": adjustment_id, "action": action, "adjustment": adjustment})
    return dict(response, replayed=False)


_EVENT_FIELDS = ("out_trade_no", "total_amount", "trade_status", "trade_no",
                 "gmt_payment", "app_id", "seller_id")


class _StoredProviderCheck(object):
    """事件重试时保留原始 app_id/seller_id 校验依据。"""
    supports_refund_api = True

    def __init__(self, provider, summary):
        self.name = provider
        self.app_id = summary.get("app_id")
        self.seller_id = summary.get("seller_id")


def _text(value, maximum=128):
    return value if isinstance(value, str) and 0 < len(value) <= maximum else ""


def _event_summary(result):
    return {field: _text(result.get(field), 256) for field in _EVENT_FIELDS
            if _text(result.get(field), 256)}


def _amount_cents(value):
    """只接受支付宝规范的两位小数 Yuan 字符串，禁止浮点金额比较。"""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}\.[0-9]{2}", value):
        return None
    yuan, fraction = value.split(".")
    return int(yuan) * 100 + int(fraction)


def _provider_name(provider):
    return _text(getattr(provider, "name", ""), 32) or "alipay"


def _event_key(prefix, result):
    raw = _text(result.get("notify_id"), 128) or _text(result.get("trade_no"), 128)
    if not raw:
        raw = hashlib.sha256(json.dumps(_event_summary(result), sort_keys=True).encode("utf-8")).hexdigest()
    key = prefix + raw
    if len(key) > 192:
        key = prefix + hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return key


def _record_event(store, provider_name, event_key, summary, verify_status,
                  process_status="received", event_type=""):
    """事件接收先独立提交；重复事件不覆盖已验证/已处理的记录。"""
    now = time.time()
    payload = json.dumps(summary, ensure_ascii=False, separators=(",", ":"))
    with store.transaction():
        store.execute(
            """INSERT OR IGNORE INTO payment_events(
                   provider, provider_event_key, order_no, event_type, verify_status,
                   summary_json, process_status, received_at, created_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (provider_name, event_key, _text(summary.get("out_trade_no"), 64),
             _text(event_type or summary.get("trade_status"), 64), verify_status,
             payload, process_status, now, now))
        if verify_status == "verified":
            store.execute(
                """UPDATE payment_events SET order_no=?, event_type=?, verify_status='verified',
                          summary_json=?, process_status='received', error='', processed_at=NULL
                   WHERE provider=? AND provider_event_key=?
                     AND process_status NOT IN ('processed','rejected','manual_review')""",
                (_text(summary.get("out_trade_no"), 64),
                 _text(summary.get("trade_status"), 64), payload, provider_name, event_key))


def _reject_event(store, provider_name, event_key, reason):
    with store.transaction():
        store.execute(
            """UPDATE payment_events SET process_status='rejected', error=?, processed_at=?
               WHERE provider=? AND provider_event_key=? AND process_status!='processed'""",
            (reason, time.time(), provider_name, event_key))


def _matches_provider(provider, result):
    for field, attr in (("app_id", "app_id"), ("seller_id", "seller_id")):
        expected = getattr(provider, attr, None)
        if expected is not None and result.get(field) not in (None, expected):
            return False
    return True


def _order_is_expired(order, now):
    expires = order.get("checkout_expires_at")
    if expires is None:
        expires = float(order.get("created_at") or 0) + ORDER_CHECKOUT_SECONDS
    return float(expires) <= now


def _queue_paid_review(store, provider_name, event_key, order, reason, now):
    """逾期/关闭订单的已验签支付进入人工审核队列（可操作工单）。"""
    store.execute(
        """UPDATE payment_events SET process_status='manual_review', error=?, processed_at=NULL
           WHERE provider=? AND provider_event_key=?""",
        (reason, provider_name, event_key))


def _deliver_verified(store, provider, provider_name, event_key, result, at=None,
                      allow_reopen=False):
    """在同一短事务内完成支付状态、权益和事件终态；失败仅保留 received 事件。"""
    now = time.time() if at is None else float(at)
    order_no = _text(result.get("out_trade_no"), 64)
    payment_confirmed = False
    try:
        with store.transaction():
            row = store.one("SELECT * FROM payment_orders WHERE order_no=?", (order_no,))
            order = dict(row) if row is not None else None
            if order is None:
                _reject_event(store, provider_name, event_key, "order_not_found")
                return {"ok": False, "status": "order_not_found"}
            if order["provider"] != provider_name or not _matches_provider(provider, result):
                _reject_event(store, provider_name, event_key, "provider_mismatch")
                return {"ok": False, "status": "provider_mismatch"}
            user = store.user_by_id(order["user_id"])
            if user is None:
                _reject_event(store, provider_name, event_key, "order_user_not_found")
                return {"ok": False, "status": "order_user_not_found"}
            amount = _amount_cents(result.get("total_amount"))
            if amount is None or amount != int(order["amount_cents"]):
                _reject_event(store, provider_name, event_key, "amount_mismatch")
                return {"ok": False, "status": "amount_mismatch"}
            if result.get("provider_status") == "refunded":
                if order["status"] == "pending":
                    store.execute(
                        """UPDATE payment_orders SET status='closed', updated_at=?
                           WHERE id=? AND status='pending'""", (now, order["id"]))
                    _audit(store, user, "payment_reconcile_discrepancy", order_no,
                           detail={"reason": "provider_refunded_local_pending",
                                   "local_status": order["status"],
                                   "provider_status": "refunded"})
                _reject_event(store, provider_name, event_key, "provider_refunded")
                return {"ok": False, "status": "provider_refunded"}
            if result.get("trade_status") not in SUCCESS_STATUSES:
                _reject_event(store, provider_name, event_key, "trade_not_successful")
                return {"ok": False, "status": "trade_not_successful"}
            if order["status"] == "delivered" or order["delivered_at"] is not None:
                store.execute(
                    """UPDATE payment_events SET process_status='processed', error='', processed_at=?
                       WHERE provider=? AND provider_event_key=?""", (now, provider_name, event_key))
                return {"ok": True, "status": "already_delivered"}
            local_status = order["status"]
            payment_confirmed = local_status == "paid"
            expired_pending = local_status == "pending" and _order_is_expired(order, now)
            if local_status == "closed" or expired_pending:
                reason = "paid_after_closed" if local_status == "closed" else "paid_after_expiry"
                if not allow_reopen:
                    _queue_paid_review(store, provider_name, event_key, order, reason, now)
                    _audit(store, user, "payment_reconcile_discrepancy", order_no,
                           detail={"reason": reason, "local_status": local_status,
                                   "provider_status": _text(result.get("trade_status"), 64),
                                   "amount_cents": int(order["amount_cents"])})
                    return {"ok": False, "status": "order_not_payable",
                            "manual_review": True, "reason": reason}
                changed = store.execute(
                    """UPDATE payment_orders SET status='paid', paid_at=COALESCE(paid_at,?),
                              updated_at=? WHERE id=? AND status=?""",
                    (now, now, order["id"], local_status))
                if changed.rowcount != 1:
                    raise ValueError("payment state changed during delivery")
                payment_confirmed = True
                _audit(store, user, "payment_order_reopened", order_no,
                       detail={"reason": reason, "previous_status": local_status,
                               "provider_status": _text(result.get("trade_status"), 64)})
                order["status"] = "paid"
                order["paid_at"] = order.get("paid_at") or now
            elif local_status not in ("pending", "paid"):
                _reject_event(store, provider_name, event_key, "order_not_payable")
                return {"ok": False, "status": "order_not_payable"}
            if local_status == "pending" and not expired_pending:
                changed = store.execute(
                    """UPDATE payment_orders SET status='paid', paid_at=?, updated_at=?
                       WHERE id=? AND status='pending'""", (now, now, order["id"]))
                if changed.rowcount != 1:
                    raise ValueError("payment state changed during delivery")
                payment_confirmed = True
            trade_no = _text(result.get("trade_no"), 128) or None
            provider_order_no = _text(result.get("provider_order_no"), 128) or trade_no
            if provider_order_no and not str(order.get("provider_order_no") or "").strip():
                store.execute(
                    "UPDATE payment_orders SET provider_order_no=?, updated_at=? WHERE id=?",
                    (provider_order_no, now, order["id"]))
            if trade_no:
                store.execute(
                    "UPDATE payment_orders SET provider_trade_no=?, updated_at=? WHERE id=?",
                    (trade_no, now, order["id"]))
            entitlements.deliver_order(store, order, at=now)
            store.execute(
                """UPDATE payment_events SET process_status='processed', error='', processed_at=?
                   WHERE provider=? AND provider_event_key=?""", (now, provider_name, event_key))
        return {"ok": True, "status": "delivered"}
    except Exception as exc:
        with store.transaction():
            # 支付已成功但权益交付失败时，回滚会撤销事务内的 paid 更新。
            # 在独立事务中保留可恢复的 paid 状态与支付时间，绝不伪装成未支付。
            if payment_confirmed and 'order' in locals() and order:
                store.execute(
                    """UPDATE payment_orders SET status='paid', paid_at=COALESCE(paid_at,?),
                           updated_at=? WHERE id=? AND delivered_at IS NULL
                         AND status IN ('pending','paid','closed')""",
                    (now, now, order["id"]))
            store.execute(
                """UPDATE payment_events SET process_status='received', error=?, processed_at=NULL
                   WHERE provider=? AND provider_event_key=?""",
                (type(exc).__name__[:64], provider_name, event_key))
        user = store.user_by_id(order["user_id"]) if 'order' in locals() and order else None
        _audit(store, user or {"id": None, "email": ""}, "payment_order_delivery_failed",
               order_no, detail={"error_type": type(exc).__name__})
        return {"ok": False, "status": "delivery_failed"}


def _notify_providers(store, provider, raw):
    """通道模式下按订单解析真实支付宝 Provider；找不到订单时遍历已配置通道。"""
    if not callable(getattr(provider, "for_order", None)):
        return [provider]
    order_no = _text(raw.get("out_trade_no"), 64)
    order = store.order_by_no(order_no) if order_no else None
    if order is not None:
        try:
            resolved = provider.for_order(order)
        except Exception as exc:
            logger.warning("payment_notify_provider_resolve_failed order=%s error_type=%s",
                           order_no, type(exc).__name__)
            resolved = None
        if resolved is not None and callable(getattr(resolved, "verify_notify", None)):
            return [resolved]
    candidates = []
    for row in store.payment_channels(only_enabled=True):
        parsed = payment_channels.parse_row(row)
        if parsed.get("provider") != "alipay" or not payment_channels.channel_configured(parsed):
            continue
        try:
            candidates.append(payment_channels.build_provider(None, parsed, ""))
        except Exception:
            continue
    if candidates:
        return candidates
    return [provider]


def handle_notify(store, provider, form, ip=""):
    """验签、独立接收事件、原子交付；只对外返回脱敏结果。"""
    raw = form if hasattr(form, "get") else {}
    default_name = _provider_name(provider)
    verified = None
    verified_provider = None
    for candidate in _notify_providers(store, provider, raw):
        try:
            result = candidate.verify_notify(form)
        except Exception as exc:
            result = {"ok": False, "error_type": type(exc).__name__}
        if isinstance(result, dict) and result.get("ok") is True:
            verified = result
            verified_provider = candidate
            break
    if verified is None:
        summary = _event_summary(raw)
        key = _event_key("notify:", raw)
        _record_event(store, default_name, key, summary, "failed", "rejected",
                      _text(raw.get("trade_status"), 64))
        _audit(store, {"id": None, "email": ""}, "payment_notify_rejected", key, ip,
               {"verify_status": "failed"})
        return {"ok": False, "status": "verify_failed"}

    provider_name = _provider_name(verified_provider) or default_name
    summary = _event_summary(verified)
    key = _event_key("notify:", verified)
    _record_event(store, provider_name, key, summary, "verified", "received",
                  _text(verified.get("trade_status"), 64))
    result = _deliver_verified(store, verified_provider, provider_name, key, verified)
    if not result["ok"]:
        _audit(store, {"id": None, "email": ""}, "payment_notify_rejected", key, ip,
               {"status": result["status"]})
    return result


def reject_zhiwei_webhook(store, raw_payload, headers, reason, ip=""):
    """记录未通过验签的智维 Webhook，不暴露签名细节。"""
    provider_name = "zhiweipay"
    payload = raw_payload if isinstance(raw_payload, dict) else {}
    order_id = _text(str(payload.get("order_id") or headers.get("X-ZhiweiPay-Order") or ""), 128)
    remote_no = _text(str(payload.get("remote_no") or ""), 64)
    key = "zhiwei-reject:" + hashlib.sha256(
        (order_id + "|" + remote_no + "|" + str(reason)).encode("utf-8")).hexdigest()[:96]
    summary = {"order_id": order_id, "remote_no": remote_no, "status": reason}
    _record_event(store, provider_name, key, summary, "failed", "rejected", reason)
    _audit(store, {"id": None, "email": ""}, "payment_notify_rejected", key, ip,
           {"provider": provider_name, "verify_status": "failed", "reason": reason})
    return {"ok": False, "status": "verify_failed", "reason": reason}


def accept_zhiwei_event(store, verified, ip=""):
    """写入已验签的智维事件，返回事件键；重复事件依赖键去重。"""
    provider_name = "zhiweipay"
    event_key = "zhiwei:" + str(verified.get("event_id") or "")[:160]
    summary = verified.get("summary") if isinstance(verified.get("summary"), dict) else {}
    status = str(summary.get("status") or verified.get("event_type") or "")[:64]
    _record_event(store, provider_name, event_key, summary, "verified", "received", status)
    _audit(store, {"id": None, "email": ""}, "payment_notify_received", event_key, ip,
           {"provider": provider_name, "event_type": verified.get("event_type")})
    return event_key


def _apply_zhiwei_refund_event(store, verified, event_key=None, ip=""):
    """将智维退款通知幂等入账为成功退款；权益由管理员人工调整。"""
    now = time.time()
    order_no = str(verified.get("order_no") or "")
    provider_order_no = str(verified.get("provider_order_no") or "")
    refund_no = str(verified.get("refund_no") or "")[:64]
    amount = int(verified.get("refund_amount_cents") or 0)
    with store.transaction():
        order = store.order_by_no(order_no)
        if order is None:
            if event_key:
                _reject_event(store, "zhiweipay", event_key, "order_not_found")
            return {"ok": False, "status": "order_not_found"}
        if order["provider"] != "zhiweipay":
            if event_key:
                _reject_event(store, "zhiweipay", event_key, "provider_mismatch")
            return {"ok": False, "status": "provider_mismatch"}
        stored_provider_order = str(order["provider_order_no"] or "")
        if stored_provider_order and provider_order_no and stored_provider_order != provider_order_no:
            if event_key:
                _reject_event(store, "zhiweipay", event_key, "order_mismatch")
            return {"ok": False, "status": "provider_mismatch"}
        existing = store.one(
            "SELECT * FROM payment_refunds WHERE order_id=? AND provider_refund_no=? AND status='succeeded'",
            (order["id"], refund_no))
        if existing is not None:
            if event_key:
                store.execute(
                    """UPDATE payment_events SET process_status='processed', error='', processed_at=?
                       WHERE provider='zhiweipay' AND provider_event_key=? AND process_status!='processed'""",
                    (now, event_key))
            return {"ok": True, "status": "already_refunded", "refund_id": existing["id"]}
        if amount <= 0:
            if event_key:
                _reject_event(store, "zhiweipay", event_key, "invalid_amount")
            return {"ok": False, "status": "invalid_amount"}
        succeeded_total = int(store.value(
            "SELECT COALESCE(SUM(amount_cents),0) FROM payment_refunds WHERE order_id=? AND status='succeeded'",
            (order["id"],), 0))
        if succeeded_total + amount > int(order["amount_cents"]):
            if event_key:
                _reject_event(store, "zhiweipay", event_key, "amount_mismatch")
            return {"ok": False, "status": "amount_mismatch"}
        if order["status"] == "pending":
            # 退款通知先于支付事件到达：保持 received 等待重试，不进入 rejected 终态。
            return {"ok": False, "status": "order_not_payable", "retry": True}
        if order["status"] not in ("delivered", "paid", "refunding", "refunded"):
            if event_key:
                _reject_event(store, "zhiweipay", event_key, "order_not_refundable")
            return {"ok": False, "status": "order_not_payable"}
        cursor = store.execute(
            """INSERT INTO payment_refunds(refund_no, order_id, amount_cents, reason, status,
               provider_refund_no, created_at, updated_at, succeeded_at)
               VALUES(?,?,?,?,'succeeded',?,?,?,?)""",
            (_new_refund_no(store), order["id"], amount, "智维退款通知", refund_no, now, now, now))
        refund_id = cursor.lastrowid
        store.execute(
            """INSERT INTO payment_refund_adjustments(refund_id, action, payload_json, created_at)
               VALUES(?, 'manual', ?, ?)""",
            (refund_id, json.dumps(
                {"action": "manual", "adjustment": "智维退款通知，待管理员人工调整权益",
                 "amount_cents": amount, "refund_no": refund_no, "source": "zhiweipay_notify"},
                ensure_ascii=False, separators=(",", ":")), now))
        total_refunded = succeeded_total + amount
        pending_refund = store.one(
            """SELECT 1 FROM payment_refunds WHERE order_id=?
               AND status IN ('pending','processing')""", (order["id"],))
        if total_refunded >= int(order["amount_cents"]):
            order_status = "refunded"
        elif pending_refund is not None:
            order_status = "refunding"
        else:
            order_status = "delivered"
        store.execute(
            "UPDATE payment_orders SET status=?, updated_at=?, key_sync_status='pending' WHERE id=?",
            (order_status, now, order["id"]))
        if event_key:
            store.execute(
                """UPDATE payment_events SET process_status='processed', error='', processed_at=?
                   WHERE provider='zhiweipay' AND provider_event_key=? AND process_status!='processed'""",
                (now, event_key))
        _audit(store, {"id": None, "email": ""}, "payment_refund_notified", order["order_no"], ip,
               {"provider": "zhiweipay", "refund_id": refund_id, "amount_cents": amount,
                "refund_no": refund_no})
    return {"ok": True, "status": "refunded", "refund_id": refund_id}


def process_zhiwei_events(store, provider, limit=100):
    """重试智维 received 事件：支付事件查单确认交付，退款事件幂等入账。"""
    try:
        limit = max(1, min(500, int(limit)))
    except (TypeError, ValueError):
        limit = 100
    rows = store.query(
        """SELECT * FROM payment_events
           WHERE provider='zhiweipay' AND verify_status='verified' AND process_status='received'
           ORDER BY id LIMIT ?""", (limit,))
    result = {"processed": 0, "pending": 0, "errors": 0}
    for event in rows:
        try:
            summary = json.loads(event["summary_json"] or "{}")
        except (TypeError, ValueError):
            summary = {}
        if not isinstance(summary, dict):
            summary = {}
        status = str(summary.get("status") or "").strip().lower()
        if status == "paid":
            order_no = str(summary.get("remote_no") or "")
            order = store.order_by_no(order_no) if order_no else None
            if order is None:
                _reject_event(store, "zhiweipay", event["provider_event_key"], "order_not_found")
                result["errors"] += 1
                continue
            if order["provider"] != "zhiweipay":
                _reject_event(store, "zhiweipay", event["provider_event_key"], "provider_mismatch")
                result["errors"] += 1
                continue
            if not str(order.get("provider_order_no") or "").strip():
                summary_order_id = str(summary.get("order_id") or "").strip()
                if (not ORDER_ID_PATTERN.match(summary_order_id) or
                        str(summary.get("remote_no") or "") != order["order_no"]):
                    _reject_event(store, "zhiweipay", event["provider_event_key"], "order_mismatch")
                    result["errors"] += 1
                    continue
                summary_amount = (_amount_cents(summary.get("amount"))
                                  if isinstance(summary.get("amount"), str) else None)
                if summary_amount is None or summary_amount != int(order["amount_cents"]):
                    _reject_event(store, "zhiweipay", event["provider_event_key"], "amount_mismatch")
                    result["errors"] += 1
                    continue
                with store.transaction():
                    changed = store.execute(
                        """UPDATE payment_orders SET provider_order_no=?, updated_at=?
                           WHERE id=? AND (provider_order_no IS NULL OR provider_order_no='')""",
                        (summary_order_id, time.time(), order["id"]))
                    if changed.rowcount == 1:
                        _audit(store, {"id": order["user_id"], "email": ""},
                               "payment_provider_order_backfilled", order["order_no"],
                               detail={"provider": "zhiweipay"})
                order = store.order_by_no(order_no)
            try:
                pvd = _resolve_provider(provider, order)
            except PaymentError as exc:
                logger.warning("zhiwei_event_provider_failed order=%s error_type=%s",
                               order_no, exc.code)
                pvd = None
            except Exception as exc:
                logger.warning("zhiwei_event_provider_failed order=%s error_type=%s",
                               order_no, type(exc).__name__)
                pvd = None
            if pvd is None:
                result["errors"] += 1
                result["pending"] += 1
                continue
            outcome = query_and_deliver(store, pvd, order_no)
            if outcome.get("ok") and outcome.get("status") in (
                    "delivered", "already_delivered", "refunding"):
                now = time.time()
                with store.transaction():
                    store.execute(
                        """UPDATE payment_events SET process_status='processed', error='', processed_at=?
                           WHERE provider='zhiweipay' AND provider_event_key=?""",
                        (now, event["provider_event_key"]))
                result["processed"] += 1
            elif outcome.get("manual_review"):
                # 事件已由交付路径标记 manual_review，等待人工查询处理。
                result["pending"] += 1
            elif outcome.get("status") in (
                    "order_not_found", "provider_mismatch", "amount_mismatch",
                    "order_not_payable", "provider_refunded"):
                _reject_event(store, "zhiweipay", event["provider_event_key"], outcome["status"])
                result["errors"] += 1
            else:
                result["pending"] += 1
        elif status == "refunded":
            verified = {
                "order_no": summary.get("remote_no") or "",
                "provider_order_no": summary.get("order_id") or "",
                "refund_no": summary.get("refund_no") or "",
                "refund_amount_cents": None,
            }
            amount_text = summary.get("refund_amount")
            verified["refund_amount_cents"] = _amount_cents(amount_text) if isinstance(amount_text, str) else None
            if not verified["refund_amount_cents"]:
                _reject_event(store, "zhiweipay", event["provider_event_key"], "invalid_amount")
                result["errors"] += 1
                continue
            outcome = _apply_zhiwei_refund_event(store, verified, event["provider_event_key"])
            if outcome.get("ok"):
                result["processed"] += 1
            elif outcome.get("retry"):
                result["pending"] += 1
            else:
                result["errors"] += 1
        else:
            _reject_event(store, "zhiweipay", event["provider_event_key"], "unsupported_event")
            result["errors"] += 1
    return result


def query_and_deliver(store, provider, order_no, allow_reopen=False):
    """事务外主动查单；确认支付后复用回调的原子交付路径。"""
    order = store.order_by_no(order_no)
    if order is None:
        return {"ok": False, "status": "order_not_found"}
    # 通道解析异常统一抛出 PaymentError，由服务层映射为可读错误。
    provider = _resolve_provider(provider, order)
    provider_name = _provider_name(provider)
    if order["status"] == "delivered":
        return {"ok": True, "status": "already_delivered"}
    allowed = order["status"] in ("pending", "paid") or (
        allow_reopen and order["status"] == "closed")
    if not allowed:
        return {"ok": False, "status": "order_not_payable"}
    try:
        result = _provider_query(provider, order)
    except Exception as exc:
        return {"ok": False, "status": "provider_failed", "error_type": type(exc).__name__}
    if not isinstance(result, dict) or result.get("ok") is not True:
        return {"ok": False, "status": "provider_failed"}
    if result.get("out_trade_no") != order["order_no"] or not _matches_provider(provider, result):
        return {"ok": False, "status": "provider_mismatch"}
    if result.get("provider_status") == "refunded":
        user = store.user_by_id(order["user_id"]) or {"id": None, "email": ""}
        if order["status"] == "pending":
            with store.transaction():
                changed = store.execute(
                    """UPDATE payment_orders SET status='closed', updated_at=?
                       WHERE id=? AND status='pending'""", (time.time(), order["id"]))
            if changed.rowcount == 1:
                _audit(store, user, "payment_reconcile_discrepancy", order["order_no"],
                       detail={"reason": "provider_refunded_local_pending",
                               "local_status": order["status"],
                               "provider_status": "refunded"})
        return {"ok": False, "status": "provider_refunded"}
    if result.get("provider_status") == "unknown" or result.get("trade_status") == "UNKNOWN":
        # 手册 §3：unknown 表示支付站尚未确认到账，应保留待核对稍后重查，不计为查询失败。
        return {"ok": True, "status": "pending", "provider_status": "unknown"}
    if result.get("trade_status") not in SUCCESS_STATUSES:
        return {"ok": False, "status": "trade_not_successful"}
    summary = _event_summary(result)
    key = _event_key("query:", result)
    _record_event(store, provider_name, key, summary, "verified", "received",
                  _text(result.get("trade_status"), 64))
    return _deliver_verified(store, provider, provider_name, key, result,
                             allow_reopen=allow_reopen)


def _reconcile_cursor(store):
    try:
        value = json.loads(store.setting("payment_reconcile_cursor", "{}") or "{}")
        created_at = float(value["created_at"])
        row_id = int(value["id"])
        if not isinstance(value, dict) or row_id <= 0:
            return None
        return {"created_at": created_at, "id": row_id}
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        return None


def _save_reconcile_cursor(store, order):
    if order is None:
        store.execute("DELETE FROM settings WHERE k='payment_reconcile_cursor'")
        return
    store.set_setting("payment_reconcile_cursor", {
        "created_at": float(order["created_at"]), "id": int(order["id"]),
    })


def _reconcile_delivered_due(store, now):
    try:
        last = float(store.setting("payment_reconcile_delivered_at", "0") or 0)
    except (TypeError, ValueError):
        last = 0.0
    return now - last >= DELIVERED_RECONCILE_INTERVAL


def reconcile_orders(store, provider, limit=100, max_orders=1000, time_budget=120):
    """分层对账：高频待支付/退款/近期关闭订单，低频巡检近期已交付订单。"""
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 100
    try:
        max_orders = max(1, min(10000, int(max_orders)))
    except (TypeError, ValueError):
        max_orders = 1000
    try:
        time_budget = max(0.0, float(time_budget))
    except (TypeError, ValueError):
        time_budget = 120.0
    now0 = time.time()
    cutoff = now0 - 90 * 86400
    closed_cutoff = max(cutoff, now0 - CLOSED_RECONCILE_WINDOW)
    deadline = time.monotonic() + time_budget
    cursor = _reconcile_cursor(store)
    processed_ids = set()
    result = {"scanned": 0, "delivered": 0, "discrepancies": 0, "errors": 0,
              "cursor_reset": False}
    while result["scanned"] < max_orders and time.monotonic() < deadline:
        args = [cutoff, closed_cutoff]
        where = ("((status IN ('pending','paid','refunding') AND created_at>=?) "
                 "OR (status='closed' AND created_at>=?))")
        if cursor is not None:
            where += " AND (created_at<? OR (created_at=? AND id<?))"
            args.extend((cursor["created_at"], cursor["created_at"], cursor["id"]))
        args.append(limit)
        rows = [dict(row) for row in store.query(
            """SELECT * FROM payment_orders WHERE %s
               ORDER BY created_at DESC, id DESC LIMIT ?""" % where, args)]
        if not rows:
            _save_reconcile_cursor(store, None)
            result["cursor_reset"] = True
            break
        processed = 0
        last_processed = None
        for order in rows:
            if result["scanned"] >= max_orders or time.monotonic() >= deadline:
                break
            now = time.time()
            result["scanned"] += 1
            processed += 1
            processed_ids.add(int(order["id"]))
            last_processed = order
            try:
                pvd = _resolve_provider(provider, order)
                # 订单号直查型通道（如智维支付）缺少渠道单号时无法查单，
                # 建单失败的残留订单不参与对账，避免周期性报错。
                if callable(getattr(pvd, "query_order", None)) \
                        and not str(order.get("provider_order_no") or "").strip():
                    continue
                remote = _provider_query(pvd, order)
            except Exception as exc:
                result["errors"] += 1
                logger.warning("payment_reconcile_query_failed order=%s error_type=%s",
                               order.get("order_no"), type(exc).__name__)
                continue
            # 前序查单可能耗时；过期与交付必须使用本次查单返回后的实时时钟。
            now = time.time()
            if not isinstance(remote, dict) or remote.get("ok") is not True:
                result["errors"] += 1
                continue
            amount = _amount_cents(remote.get("total_amount"))
            status = remote.get("trade_status")
            provider_status = str(remote.get("provider_status") or "").strip().lower()
            order_provider_status = provider_status
            amount_mismatch = amount is not None and amount != int(order["amount_cents"])
            user = store.user_by_id(order["user_id"]) or {"id": None, "email": ""}
            if provider_status == "refunded":
                if order["status"] == "pending":
                    with store.transaction():
                        store.execute(
                            """UPDATE payment_orders SET status='closed', updated_at=?
                               WHERE id=? AND status='pending'""", (now, order["id"]))
                _audit(store, user, "payment_reconcile_discrepancy", order["order_no"],
                       detail=json.dumps({"reason": "provider_refunded",
                                          "local_status": order["status"],
                                          "provider_status": "refunded",
                                          "amount_mismatch": amount_mismatch},
                                         ensure_ascii=False, separators=(",", ":")))
                result["discrepancies"] += 1
                continue
            if order["status"] in ("pending", "paid") and status in SUCCESS_STATUSES and not amount_mismatch:
                summary = _event_summary(remote)
                key = _event_key("query:", remote)
                _record_event(store, _provider_name(pvd), key, summary, "verified", "received",
                              _text(status, 64))
                delivered = _deliver_verified(store, pvd, _provider_name(pvd), key, remote, at=now)
                if delivered["ok"] and delivered["status"] == "delivered":
                    result["delivered"] += 1
                elif not delivered["ok"] and delivered["status"] == "delivery_failed":
                    result["errors"] += 1
                elif not delivered["ok"] and delivered["status"] == "order_not_payable":
                    result["discrepancies"] += 1
                continue
            if order["status"] == "closed" and status in SUCCESS_STATUSES and not amount_mismatch:
                summary = _event_summary(remote)
                key = _event_key("query:", remote)
                _record_event(store, _provider_name(pvd), key, summary, "verified", "received",
                              _text(status, 64))
                delivered = _deliver_verified(store, pvd, _provider_name(pvd), key, remote,
                                              at=now, allow_reopen=True)
                if delivered["ok"] and delivered["status"] == "delivered":
                    result["delivered"] += 1
                elif not delivered["ok"] and delivered["status"] == "delivery_failed":
                    result["errors"] += 1
                else:
                    result["discrepancies"] += 1
                continue
            provider_status_lower = str(order_provider_status or "").strip().lower()
            discrepancy = amount_mismatch or (
                order["status"] in ("delivered", "refunding") and status not in SUCCESS_STATUSES
                and provider_status_lower != "unknown")
            if discrepancy:
                _audit(store, user, "payment_reconcile_discrepancy", order["order_no"],
                       detail=json.dumps({"local_status": order["status"],
                                          "provider_status": _text(status, 64),
                                          "amount_mismatch": amount_mismatch},
                                         ensure_ascii=False, separators=(",", ":")))
                result["discrepancies"] += 1
        _save_reconcile_cursor(store, last_processed)
        if processed < len(rows):
            break
        if len(rows) < limit:
            _save_reconcile_cursor(store, None)
            result["cursor_reset"] = True
            break
        cursor = {"created_at": float(last_processed["created_at"]), "id": int(last_processed["id"])}
    # 低频已交付巡检：仅近期窗口，且按间隔节流，避免每轮逐笔扫描 90 天 delivered。
    if (time.monotonic() < deadline and result["scanned"] < max_orders
            and _reconcile_delivered_due(store, time.time())):
        delivered_cutoff = max(cutoff, time.time() - DELIVERED_RECONCILE_WINDOW)
        result["delivered_checked"] = 0
        rows = [dict(row) for row in store.query(
            """SELECT * FROM payment_orders WHERE status='delivered' AND created_at>=?
               ORDER BY created_at DESC, id DESC LIMIT ?""",
            (delivered_cutoff, min(limit, max_orders)))]
        for order in rows:
            if result["scanned"] >= max_orders or time.monotonic() >= deadline:
                break
            if int(order["id"]) in processed_ids:
                continue
            processed_ids.add(int(order["id"]))
            result["scanned"] += 1
            result["delivered_checked"] += 1
            try:
                pvd = _resolve_provider(provider, order)
                if callable(getattr(pvd, "query_order", None)) \
                        and not str(order.get("provider_order_no") or "").strip():
                    continue
                remote = _provider_query(pvd, order)
            except Exception as exc:
                result["errors"] += 1
                logger.warning("payment_reconcile_query_failed order=%s error_type=%s",
                               order.get("order_no"), type(exc).__name__)
                continue
            if not isinstance(remote, dict) or remote.get("ok") is not True:
                result["errors"] += 1
                continue
            amount = _amount_cents(remote.get("total_amount"))
            status = remote.get("trade_status")
            provider_status = str(remote.get("provider_status") or "").strip().lower()
            amount_mismatch = amount is not None and amount != int(order["amount_cents"])
            discrepancy = amount_mismatch or status not in SUCCESS_STATUSES or provider_status == "refunded"
            if discrepancy:
                user = store.user_by_id(order["user_id"]) or {"id": None, "email": ""}
                _audit(store, user, "payment_reconcile_discrepancy", order["order_no"],
                       detail=json.dumps({"local_status": order["status"],
                                          "provider_status": _text(status, 64),
                                          "amount_mismatch": amount_mismatch},
                                         ensure_ascii=False, separators=(",", ":")))
                result["discrepancies"] += 1
        try:
            store.set_setting("payment_reconcile_delivered_at", str(time.time()))
        except Exception as exc:
            logger.warning("payment_reconcile_setting_failed error_type=%s", type(exc).__name__)
    try:
        result["events"] = process_zhiwei_events(store, provider)
    except Exception as exc:
        result["errors"] += 1
        result["events"] = {"processed": 0, "pending": 0, "errors": 1,
                            "error_type": type(exc).__name__}
    return result


def reconcile_refunds(store, provider, limit=100, time_budget=120):
    """有界查询 pending/processing 退款；仅 processing 调用渠道，原退款号复用原子终态。"""
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 100
    try:
        time_budget = max(0.0, float(time_budget))
    except (TypeError, ValueError):
        time_budget = 120.0
    deadline = time.monotonic() + time_budget
    result = {"scanned": 0, "confirmed": 0, "pending": 0, "discrepancies": 0, "errors": 0}
    rows = store.query(
        """SELECT * FROM payment_refunds WHERE status IN ('pending','processing')
           ORDER BY CASE status WHEN 'processing' THEN 0 ELSE 1 END, updated_at, id LIMIT ?""", (limit,))
    for refund in rows:
        if time.monotonic() >= deadline:
            break
        result["scanned"] += 1
        order = store.one("SELECT * FROM payment_orders WHERE id=?", (refund["order_id"],))
        order_no = order["order_no"] if order is not None else str(refund["order_id"])
        user = (store.user_by_id(order["user_id"]) or {"id": None, "email": ""}) if order is not None else {"id": None, "email": ""}
        try:
            outcome = query_refund_and_finalize(store, provider, refund["id"])
        except Exception as exc:
            result["errors"] += 1
            _audit(store, user, "payment_refund_reconcile_error", order_no,
                   detail={"refund_id": refund["id"], "error_type": type(exc).__name__})
            continue
        status = outcome.get("status")
        if status == "succeeded":
            result["confirmed"] += 1
        elif status == "refund_not_processing":
            result["pending"] += 1
        elif status in ("provider_result_uncertain", "provider_definitive_failure", "provider_mismatch"):
            result["errors"] += 1
            _audit(store, user, "payment_refund_reconcile_error", order_no,
                   detail={"refund_id": refund["id"], "status": status,
                           "error_type": outcome.get("error_type", "")})
        else:
            result["discrepancies"] += 1
            _audit(store, user, "payment_refund_reconcile_discrepancy", order_no,
                   detail={"refund_id": refund["id"], "status": status})
    return result


def retry_pending_deliveries(store, at=None):
    """重试已验签但未交付的事件；保留 app_id/seller_id 校验依据。"""
    rows = store.query(
        """SELECT * FROM payment_events
           WHERE verify_status='verified' AND process_status='received'
             AND provider <> 'zhiweipay'
           ORDER BY id LIMIT 100""")
    delivered = 0
    for event in rows:
        try:
            summary = json.loads(event["summary_json"] or "{}")
        except (TypeError, ValueError):
            summary = {}
        if not isinstance(summary, dict):
            summary = {}
        order_no = _text(event["order_no"], 64) or _text(summary.get("out_trade_no"), 64)
        order = store.order_by_no(order_no) if order_no else None
        provider = None
        if order is not None:
            try:
                channel = payment_channels.resolve_for_order(store, order)
                provider = payment_channels.build_provider(None, channel, "")
            except Exception:
                provider = None
        if provider is None:
            if event["provider"] == "alipay":
                app_id = summary.get("app_id")
                seller_id = summary.get("seller_id")
                if not (isinstance(app_id, str) and app_id.strip()
                        and isinstance(seller_id, str) and seller_id.strip()):
                    logger.warning("payment_retry_missing_provider_identity event=%s",
                                   event["provider_event_key"])
                    continue
            provider = _StoredProviderCheck(event["provider"], summary)
        result = _deliver_verified(store, provider, event["provider"],
                                   event["provider_event_key"], summary, at=at)
        if result["ok"] and result["status"] == "delivered":
            delivered += 1
    return {"retried": len(rows), "delivered": delivered}
