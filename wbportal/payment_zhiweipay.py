"""智维支付 REST v1 客户端：纯标准库，按对接手册 v0.1.0 实现。

覆盖建单、查单与 Webhook/退款通知验签；不包含退款申请 API（手册未开放）。
所有异常信息不包含 API Key、签名或原始响应体。
"""

import hashlib
import hmac
import json
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
from decimal import Decimal
import urllib.parse
import urllib.request

from wbportal.payment_alipay import PaymentProviderError


ORDERS_PATH = "/wp-json/zhiweipay/v1/orders"
AMOUNT_RE = re.compile(r"^[0-9]{1,10}\.[0-9]{2}$")
ORDER_ID_RE = re.compile(r"^[A-Za-z0-9]+$")
REMOTE_NO_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PROVIDER_CODE_RE = re.compile(r"[^a-z0-9_]")
STATUS_RE = re.compile(r"^[a-z0-9_]{1,32}$")
FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
ALIPAY_GATEWAYS = (
    "https://openapi.alipay.com/gateway.do",
    "https://openapi-sandbox.dl.alipaydev.com/gateway.do",
)
RATE_LIMIT_SECONDS = 60
_RATE_LIMIT_LOCK = threading.Lock()
_RATE_LIMIT_UNTIL = {}


class ZhiweiPayProviderError(PaymentProviderError):
    """携带结构化错误属性，供 payments.py 映射为 PaymentError。"""

    def __init__(self, message, code="payment_provider_failed", http_status=502,
                 retryable=True, provider_code=""):
        super(ZhiweiPayProviderError, self).__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status
        self.status = http_status
        self.retryable = bool(retryable)
        self.provider_code = provider_code if isinstance(provider_code, str) else ""


def _reject_constant(value):
    raise ValueError("invalid JSON constant")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _clean_provider_code(value):
    if not isinstance(value, str):
        return ""
    cleaned = PROVIDER_CODE_RE.sub("", value.lower())[:64]
    return cleaned


def _rate_limit_key(base_url, api_key):
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:24]
    return (base_url, digest)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """不跟随跳转，避免把签名请求头带到未经确认的地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _yuan_string(amount_cents):
    cents = int(amount_cents)
    if cents < 0:
        raise ValueError("amount_cents must be non-negative")
    return "%d.%02d" % (cents // 100, cents % 100)


def _amount_to_cents(value):
    """统一金额解析：接受正整数分/元字符串/安全 Decimal，拒绝原生 Python float。"""
    if isinstance(value, bool) or isinstance(value, float):
        return None
    if isinstance(value, int):
        if value <= 0 or value > 9999999999:
            return None
        return value * 100
    if isinstance(value, Decimal):
        if not value.is_finite() or value <= 0:
            return None
        scaled = value * 100
        if scaled != scaled.to_integral_value():
            return None
        cents = int(scaled)
        return cents if 0 < cents <= 999999999999 else None
    if isinstance(value, str):
        if not AMOUNT_RE.fullmatch(value):
            return None
        whole, fraction = value.split(".", 1)
        cents = int(whole) * 100 + int(fraction)
        return cents if cents > 0 else None
    return None


def validate_alipay_qr_form(form, order, expires_at):
    """严格校验智维返回的 alipay_qr_form；不合法时返回 None（静默忽略）。"""
    try:
        if not isinstance(form, dict):
            return None
        gateway = form.get("gateway")
        if gateway not in ALIPAY_GATEWAYS:
            return None
        fields = form.get("fields")
        if not isinstance(fields, dict) or not (1 <= len(fields) <= 40):
            return None
        for key, value in fields.items():
            if not isinstance(key, str) or not FIELD_NAME_RE.fullmatch(key):
                return None
            if not isinstance(value, str) or len(value.encode("utf-8")) > 8192:
                return None
        if "return_url" in fields:
            return None
        if (fields.get("method") != "alipay.trade.page.pay"
                or fields.get("sign_type") != "RSA2"):
            return None
        biz_raw = fields.get("biz_content")
        if not isinstance(biz_raw, str):
            return None
        biz = json.loads(biz_raw, parse_float=Decimal,
                         parse_constant=_reject_constant,
                         object_pairs_hook=_unique_object)
        if not isinstance(biz, dict):
            return None
        order_id = str((order or {}).get("provider_order_no") or "").strip()
        if not order_id or biz.get("out_trade_no") != order_id:
            return None
        expected_cents = int((order or {}).get("amount_cents") or 0)
        if _amount_to_cents(biz.get("total_amount")) != expected_cents:
            return None
        if "qr_pay_mode" in biz and biz.get("qr_pay_mode") != "4":
            return None
        return {"gateway": gateway, "fields": dict(fields)}
    except (ValueError, TypeError, OverflowError):
        return None


def _base_url(value):
    if not isinstance(value, str):
        raise ValueError("智维支付站点地址必须是字符串")
    value = value.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password
            or parsed.query or parsed.fragment or any(ch.isspace() for ch in value)):
        raise ValueError("智维支付站点地址必须是规范 HTTPS 地址")
    import wbportal.security as security
    security.validate_outbound_host(parsed.hostname, allow_private=False)
    return value


class ZhiweiPayProvider(object):
    name = "zhiweipay"
    label = "智维支付"
    supports_refund_api = False

    def __init__(self, base_url, api_key, callback_url="", timeout_seconds=15,
                 previous_secret=""):
        self.base_url = _base_url(base_url)
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("智维支付 API Key 不能为空")
        self.api_key = api_key.strip()
        if previous_secret and (not isinstance(previous_secret, str)
                                or not previous_secret.strip()):
            raise ValueError("旧验签密钥格式无效")
        # previous_secret 约定传入旧 API Key 原文，内部计算 sha256(old_key) 的 hex ASCII。
        self.previous_secret = previous_secret.strip() if previous_secret else ""
        if callback_url:
            if not isinstance(callback_url, str):
                raise ValueError("回调地址必须是字符串")
            callback_url = callback_url.strip()
            parsed = urllib.parse.urlsplit(callback_url)
            if parsed.scheme != "https" or not parsed.netloc or len(callback_url.encode("utf-8")) > 100:
                raise ValueError("回调地址必须是 HTTPS 且不超过 100 字节")
            self.callback_url = callback_url
        else:
            self.callback_url = ""
        try:
            timeout = float(timeout_seconds)
        except (TypeError, ValueError):
            raise ValueError("无效的支付超时时间")
        if timeout <= 0 or timeout > 120:
            raise ValueError("无效的支付超时时间")
        self.timeout_seconds = timeout
        self.return_url = ""
        self.notify_url = ""
        self._rate_limited_until = 0.0

    # ------------------------------------------------------------ 签名
    def _secret_bytes(self):
        return hashlib.sha256(self.api_key.encode("utf-8")).hexdigest().encode("ascii")

    def _previous_secret_bytes(self):
        if not self.previous_secret:
            return b""
        return hashlib.sha256(self.previous_secret.encode("utf-8")).hexdigest().encode("ascii")

    def sign_headers(self, method, url, body=b""):
        parsed = urllib.parse.urlsplit(url)
        uri = parsed.path or "/"
        if parsed.query:
            uri += "?" + parsed.query
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        body_hash = hashlib.sha256(body or b"").hexdigest()
        canonical = "\n".join([str(method).upper(), uri, timestamp, nonce, body_hash])
        signature = hmac.new(self._secret_bytes(), canonical.encode("utf-8"),
                             hashlib.sha256).hexdigest()
        return {
            "X-ZhiweiPay-Key": self.api_key,
            "X-ZhiweiPay-Timestamp": timestamp,
            "X-ZhiweiPay-Nonce": nonce,
            "X-ZhiweiPay-Signature": signature,
        }

    # ------------------------------------------------------------ 限频冷却
    def _cooldown_remaining(self):
        key = _rate_limit_key(self.base_url, self.api_key)
        now = time.monotonic()
        with _RATE_LIMIT_LOCK:
            until = _RATE_LIMIT_UNTIL.get(key, 0.0)
            if until <= now:
                _RATE_LIMIT_UNTIL.pop(key, None)
                return 0.0
            self._rate_limited_until = until
            return until - now

    def _start_cooldown(self):
        until = time.monotonic() + RATE_LIMIT_SECONDS
        key = _rate_limit_key(self.base_url, self.api_key)
        with _RATE_LIMIT_LOCK:
            _RATE_LIMIT_UNTIL[key] = until
        self._rate_limited_until = until

    # ------------------------------------------------------------ HTTP
    def _request(self, method, path, body_bytes=None, extra_headers=None):
        import wbportal.security as security
        try:
            security.validate_outbound_host(
                urllib.parse.urlsplit(self.base_url).hostname, allow_private=False)
        except ValueError as exc:
            raise ZhiweiPayProviderError(
                "智维支付网关地址被拒绝：%s" % exc,
                code="payment_provider_rejected", http_status=502, retryable=False) from exc
        url = self.base_url + path
        headers = {"Accept": "application/json", "User-Agent": "WorkBuddy2API-Hub-Portal/1.0"}
        headers.update(self.sign_headers(method, url, body_bytes or b""))
        if extra_headers:
            headers.update(extra_headers)
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        opener = urllib.request.build_opener(
            _NoRedirect,
            urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        try:
            with opener.open(request, timeout=self.timeout_seconds) as response:
                raw = response.read(2 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            http_status = exc.code if isinstance(exc.code, int) else 502
            try:
                err_raw = exc.read(4096)
            except Exception:
                err_raw = b""
            finally:
                exc.close()
            provider_code = ""
            try:
                err_obj = json.loads(err_raw.decode("utf-8", errors="replace"))
                if isinstance(err_obj, dict):
                    provider_code = _clean_provider_code(err_obj.get("code"))
            except (ValueError, TypeError):
                provider_code = ""
            raise self._http_error(http_status, provider_code) from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", None)
            is_timeout = (isinstance(reason, (socket.timeout, TimeoutError))
                          or "timed out" in str(reason or exc).lower())
            raise ZhiweiPayProviderError(
                "智维支付服务暂时不可用，请稍后重试",
                code="payment_provider_timeout" if is_timeout else "payment_provider_failed",
                http_status=502, retryable=True) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise ZhiweiPayProviderError(
                "智维支付服务暂时不可用，请稍后重试",
                code="payment_provider_timeout", http_status=502, retryable=True) from exc
        except (OSError, ValueError) as exc:
            raise ZhiweiPayProviderError(
                "智维支付服务暂时不可用，请稍后重试",
                code="payment_provider_failed", http_status=502, retryable=True) from exc
        try:
            payload = json.loads(raw.decode("utf-8"), parse_float=Decimal,
                                 parse_constant=_reject_constant,
                                 object_pairs_hook=_unique_object)
        except (ValueError, UnicodeError) as exc:
            raise ZhiweiPayProviderError(
                "智维支付返回了无效响应", code="payment_provider_failed",
                http_status=502, retryable=True) from exc
        if not isinstance(payload, dict):
            raise ZhiweiPayProviderError(
                "智维支付返回了无效响应", code="payment_provider_failed",
                http_status=502, retryable=True)
        return payload

    def _http_error(self, http_status, provider_code):
        if http_status == 429:
            if provider_code == "itzpay_replay_dup":
                return ZhiweiPayProviderError(
                    "智维支付请求重复，正在重新签名",
                    code="payment_provider_failed", http_status=429,
                    retryable=True, provider_code=provider_code)
            self._start_cooldown()
            return ZhiweiPayProviderError(
                "智维支付请求过于频繁，请稍后重试",
                code="payment_rate_limited", http_status=429,
                retryable=True, provider_code=provider_code)
        if http_status in (400, 401, 403, 404):
            return ZhiweiPayProviderError(
                "智维支付拒绝了请求，请检查配置或联系管理员",
                code="payment_provider_rejected", http_status=http_status,
                retryable=False, provider_code=provider_code)
        if http_status == 409:
            return ZhiweiPayProviderError(
                "智维支付拒绝了请求，请检查配置或联系管理员",
                code="payment_provider_rejected", http_status=409,
                retryable=False, provider_code=provider_code)
        return ZhiweiPayProviderError(
            "智维支付服务暂时不可用，请稍后重试",
            code="payment_provider_failed", http_status=502,
            retryable=True, provider_code=provider_code)

    # ------------------------------------------------------------ 建单
    def _order_body(self, order, notify_url):
        amount = _yuan_string(int(order.get("amount_cents") or 0))
        subject = str(order.get("title") or "支付订单").strip()
        subject = subject[:128].strip() or "支付订单"
        while len(subject.encode("utf-8")) > 128:
            subject = subject[:-1]
        remote_no = str(order.get("order_no") or "").strip()
        if not REMOTE_NO_RE.match(remote_no):
            raise ZhiweiPayProviderError(
                "订单号格式无效", code="payment_provider_rejected",
                http_status=400, retryable=False)
        callback = self.callback_url or str(notify_url or "").strip()
        parts = [
            '"amount":' + amount,
            '"subject":' + json.dumps(subject, ensure_ascii=False),
            '"remote_no":' + json.dumps(remote_no, ensure_ascii=False),
        ]
        if callback:
            if len(callback.encode("utf-8")) > 100:
                raise ZhiweiPayProviderError(
                    "回调地址过长", code="payment_provider_rejected",
                    http_status=400, retryable=False)
            parts.append('"callback_url":' + json.dumps(callback, ensure_ascii=False))
        return ("{" + ",".join(parts) + "}").encode("utf-8")

    def create_payment(self, order, return_url, notify_url, want_qr=False):
        order = dict(order or {})
        # 若 order 带 provider_order_no 且 order["_resume"] is True，仍只按 remote_no 复用建单。
        remaining = self._cooldown_remaining()
        if remaining > 0:
            raise ZhiweiPayProviderError(
                "智维支付建单过于频繁，请稍后重试",
                code="payment_rate_limited", http_status=429, retryable=True)
        body = self._order_body(order, notify_url)
        extra_headers = {"X-ZhiweiPay-Checkout": "alipay_page_qr"} if want_qr else None
        payload = None
        for attempt in range(2):
            try:
                payload = self._request("POST", ORDERS_PATH, body,
                                        extra_headers=extra_headers)
                break
            except ZhiweiPayProviderError as exc:
                if exc.provider_code == "itzpay_replay_dup" and attempt == 0:
                    continue
                raise
        order_id = payload.get("order_id")
        pay_url = payload.get("pay_url")
        expires_at = payload.get("expires_at")
        reused = payload.get("reused", False)
        if not isinstance(order_id, str) or not ORDER_ID_RE.match(order_id):
            raise ZhiweiPayProviderError("智维支付建单响应无效")
        if not isinstance(pay_url, str):
            raise ZhiweiPayProviderError("智维支付建单响应无效")
        parsed = urllib.parse.urlsplit(pay_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ZhiweiPayProviderError("智维支付建单响应无效")
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)) or expires_at <= 0:
            raise ZhiweiPayProviderError("智维支付建单响应无效")
        result = {
            "method": "GET",
            "url": pay_url,
            "pay_url": pay_url,
            "provider_order_no": order_id,
            "expires_at": int(expires_at),
            "reused": bool(reused),
            "qr_url": self.base_url + "/index.php?zpay_qrimg=" + urllib.parse.quote(order_id, safe=""),
        }
        if want_qr and "alipay_qr_form" in payload:
            form = validate_alipay_qr_form(payload.get("alipay_qr_form"), {
                "provider_order_no": order_id,
                "amount_cents": int(order.get("amount_cents") or 0),
            }, int(expires_at))
            if form is not None:
                result["alipay_qr_form"] = form
                result["qr_expires_at"] = int(expires_at)
        return result

    # ------------------------------------------------------------ 查单
    def query_order(self, order, want_qr=False):
        order = dict(order or {})
        order_id = str(order.get("provider_order_no") or "").strip()
        if not order_id or not ORDER_ID_RE.match(order_id):
            raise ZhiweiPayProviderError("缺少智维支付订单号")
        extra_headers = {"X-ZhiweiPay-Checkout": "alipay_page_qr"} if want_qr else None
        payload = self._request(
            "GET", ORDERS_PATH + "/" + urllib.parse.quote(order_id, safe=""),
            extra_headers=extra_headers)
        if payload.get("order_id") != order_id:
            raise ZhiweiPayProviderError("智维支付查单响应不匹配")
        raw_status = payload.get("status")
        if not isinstance(raw_status, str) or len(raw_status) > 32:
            raise ZhiweiPayProviderError("智维支付查单状态无效")
        status = raw_status.strip().lower()
        mapping = {
            "pending": "WAIT_BUYER_PAY",
            "paid": "TRADE_SUCCESS",
            "closed": "TRADE_CLOSED",
            "refunded": "TRADE_CLOSED",
            "unknown": "UNKNOWN",
        }
        if status in mapping:
            trade_status = mapping[status]
        elif STATUS_RE.fullmatch(status):
            trade_status = "UNKNOWN"
        else:
            raise ZhiweiPayProviderError("智维支付查单状态无效")
        amount_cents = _amount_to_cents(payload.get("amount"))
        if amount_cents is None:
            raise ZhiweiPayProviderError("智维支付查单金额无效")
        result = {
            "ok": True,
            "out_trade_no": str(order.get("order_no") or ""),
            "provider_order_no": order_id,
            "provider_status": status,
            "trade_status": trade_status,
            "trade_no": str(payload.get("trade_no") or ""),
            "total_amount": _yuan_string(amount_cents),
            "gmt_payment": payload.get("paid_at") or "",
        }
        if want_qr and status == "pending" and "alipay_qr_form" in payload:
            form = validate_alipay_qr_form(payload.get("alipay_qr_form"), {
                "provider_order_no": order_id,
                "amount_cents": amount_cents,
            }, payload.get("expires_at"))
            if form is not None:
                result["alipay_qr_form"] = form
        return result

    def query_payment(self, order_or_no):
        if not isinstance(order_or_no, dict):
            raise ZhiweiPayProviderError("智维支付查单需要订单对象")
        return self.query_order(order_or_no)

    def refund(self, out_trade_no, out_request_no, amount_cents, reason):
        raise ZhiweiPayProviderError("智维支付不支持接口退款，请在支付站后台办理并登记",
                                     code="payment_provider_rejected", retryable=False)

    def query_refund(self, out_trade_no, out_request_no):
        raise ZhiweiPayProviderError("智维支付不支持退款查询",
                                     code="payment_provider_rejected", retryable=False)

    # ------------------------------------------------------------ Webhook
    def _header(self, headers, name):
        if not hasattr(headers, "get"):
            return ""
        value = headers.get(name)
        if value is None:
            lowered = name.lower()
            for key, item in headers.items():
                if str(key).lower() == lowered:
                    value = item
                    break
        return str(value or "").strip()

    def verify_webhook(self, raw_body, headers):
        """验证智维 Webhook 原始正文并返回归一化事件（允许 48h 重试沿用原签名/nonce）。"""
        if isinstance(raw_body, str):
            raw = raw_body.encode("utf-8")
        elif isinstance(raw_body, (bytes, bytearray)):
            raw = bytes(raw_body)
        else:
            return {"ok": False, "error_type": "invalid_body"}
        signature = self._header(headers, "X-ZhiweiPay-Signature")
        if not signature:
            return {"ok": False, "error_type": "missing_signature"}
        received = signature.encode("utf-8")
        matched = hmac.compare_digest(
            hmac.new(self._secret_bytes(), raw, hashlib.sha256).hexdigest().encode("ascii"),
            received)
        prev_secret = self._previous_secret_bytes()
        if not matched and prev_secret:
            matched = hmac.compare_digest(
                hmac.new(prev_secret, raw, hashlib.sha256).hexdigest().encode("ascii"),
                received)
        if not matched:
            return {"ok": False, "error_type": "invalid_signature"}
        timestamp = self._header(headers, "X-ZhiweiPay-Timestamp")
        nonce = self._header(headers, "X-ZhiweiPay-Nonce")
        if timestamp and not re.fullmatch(r"[0-9]{1,12}", timestamp):
            return {"ok": False, "error_type": "invalid_timestamp"}
        if nonce and not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", nonce):
            return {"ok": False, "error_type": "invalid_nonce"}
        try:
            payload = json.loads(raw.decode("utf-8"), parse_float=Decimal,
                                 parse_constant=_reject_constant,
                                 object_pairs_hook=_unique_object)
        except (ValueError, UnicodeError):
            return {"ok": False, "error_type": "invalid_json"}
        if not isinstance(payload, dict):
            return {"ok": False, "error_type": "invalid_body"}
        header_order = self._header(headers, "X-ZhiweiPay-Order")
        order_id = str(payload.get("order_id") or "").strip()
        remote_no = str(payload.get("remote_no") or "").strip()
        status = str(payload.get("status") or "").strip().lower()
        if not ORDER_ID_RE.match(order_id) or not REMOTE_NO_RE.match(remote_no):
            return {"ok": False, "error_type": "invalid_order"}
        if header_order and header_order != order_id:
            return {"ok": False, "error_type": "order_header_mismatch"}
        if status == "paid":
            amount_cents = _amount_to_cents(payload.get("amount"))
            if amount_cents is None:
                return {"ok": False, "error_type": "invalid_amount"}
            return {
                "ok": True, "event_type": "paid", "order_no": remote_no,
                "provider_order_no": order_id, "amount_cents": amount_cents,
                "trade_no": str(payload.get("trade_no") or ""),
                "paid_at": str(payload.get("paid_at") or ""),
                "event_id": "%s:paid" % order_id,
                "summary": {
                    "order_id": order_id, "remote_no": remote_no, "status": "paid",
                    "amount": _yuan_string(amount_cents),
                    "trade_no": str(payload.get("trade_no") or "")[:128],
                    "paid_at": str(payload.get("paid_at") or "")[:64],
                    "ts": payload.get("ts"),
                },
            }
        if status == "refunded":
            refund_cents = _amount_to_cents(payload.get("refund_amount"))
            refund_no = str(payload.get("refund_no") or "").strip()
            if refund_cents is None or not refund_no or len(refund_no) > 64:
                return {"ok": False, "error_type": "invalid_refund"}
            return {
                "ok": True, "event_type": "refunded", "order_no": remote_no,
                "provider_order_no": order_id, "refund_no": refund_no,
                "refund_amount_cents": refund_cents,
                "trade_no": str(payload.get("trade_no") or ""),
                "refunded_at": str(payload.get("refunded_at") or ""),
                "event_id": "%s:refunded:%s" % (order_id, refund_no),
                "summary": {
                    "order_id": order_id, "remote_no": remote_no, "status": "refunded",
                    "refund_amount": _yuan_string(refund_cents),
                    "refund_no": refund_no,
                    "trade_no": str(payload.get("trade_no") or "")[:128],
                    "refunded_at": str(payload.get("refunded_at") or "")[:64],
                    "ts": payload.get("ts"),
                },
            }
        return {"ok": False, "error_type": "unsupported_event"}
