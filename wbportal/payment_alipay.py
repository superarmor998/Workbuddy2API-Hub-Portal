"""支付宝网站支付与纯 Python RSA2（PKCS#1 v1.5 / SHA-256）。

仅使用标准库。密钥只从调用方传入，错误不包含密钥、原始响应或异常细节。
"""
import base64
import binascii
import hashlib
import html
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


BRAND = "饕鬄API"
RSA2 = "RSA2"
RSA_MIN_BITS = 2048
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_ORIGINAL_URLOPEN = urllib.request.urlopen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """不跟随 3xx 跳转，防止签名请求被导向未确认地址或内网。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PaymentProviderError(Exception):
    """对外统一的脱敏支付异常。"""


def _der_length(raw):
    length = len(raw)
    if length < 128:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((128 + len(encoded),)) + encoded


def _der_integer(value):
    if not isinstance(value, int) or value < 0:
        raise ValueError("invalid RSA integer")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_tlv(tag, raw):
    return bytes((tag,)) + _der_length(raw) + raw


def _der_sequence(raw):
    return _der_tlv(0x30, raw)


def _der_read(raw, offset=0):
    if offset + 2 > len(raw):
        raise ValueError("truncated DER")
    tag = raw[offset]
    length = raw[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(raw):
            raise ValueError("invalid DER length")
        length = int.from_bytes(raw[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(raw):
        raise ValueError("truncated DER value")
    return tag, raw[offset:end], end


def _der_sequence_values(raw):
    tag, body, end = _der_read(raw)
    if tag != 0x30 or end != len(raw):
        raise ValueError("invalid DER sequence")
    values = []
    offset = 0
    while offset < len(body):
        tag, value, offset = _der_read(body, offset)
        values.append((tag, value))
    return values


def _pem_bytes(pem, label):
    try:
        if isinstance(pem, str):
            pem = pem.encode("ascii")
        if not isinstance(pem, bytes):
            raise ValueError("invalid PEM")
        lines = [line.strip() for line in pem.splitlines() if line.strip()]
        if len(lines) < 3 or lines[0] != b"-----BEGIN " + label + b"-----":
            raise ValueError("invalid PEM")
        if lines[-1] != b"-----END " + label + b"-----":
            raise ValueError("invalid PEM")
        return base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except (UnicodeError, binascii.Error) as exc:
        raise ValueError("invalid PEM") from exc


def _positive_integer(item):
    tag, raw = item
    if tag != 0x02 or not raw or raw[0] & 0x80:
        raise ValueError("invalid DER integer")
    value = int.from_bytes(raw, "big")
    if value <= 0:
        raise ValueError("invalid DER integer")
    return value


def _public_numbers(public_key_pem):
    try:
        spki = _der_sequence_values(_pem_bytes(public_key_pem, b"PUBLIC KEY"))
        if len(spki) != 2 or spki[0][0] != 0x30 or spki[1][0] != 0x03:
            raise ValueError("invalid public key")
        bit_string = spki[1][1]
        if not bit_string or bit_string[0] != 0:
            raise ValueError("invalid public key")
        values = _der_sequence_values(bit_string[1:])
        if len(values) != 2:
            raise ValueError("invalid public key")
        n, e = _positive_integer(values[0]), _positive_integer(values[1])
    except ValueError:
        try:
            values = _der_sequence_values(_pem_bytes(public_key_pem, b"RSA PUBLIC KEY"))
            if len(values) != 2:
                raise ValueError("invalid public key")
            n, e = _positive_integer(values[0]), _positive_integer(values[1])
        except ValueError as exc:
            raise ValueError("invalid RSA public key") from exc
    if n.bit_length() < RSA_MIN_BITS or n.bit_length() % 8 or e != 65537:
        raise ValueError("invalid RSA public key")
    return n, e


def _private_numbers(private_key_pem):
    try:
        values = _der_sequence_values(_pem_bytes(private_key_pem, b"RSA PRIVATE KEY"))
        if len(values) < 9 or values[0] != (0x02, b"\x00"):
            raise ValueError("invalid private key")
        numbers = [_positive_integer(value) for value in values[1:9]]
        n, e, d, p, q, dp, dq, qinv = numbers
    except ValueError:
        try:
            outer = _der_sequence_values(_pem_bytes(private_key_pem, b"PRIVATE KEY"))
            if len(outer) != 3 or outer[1][0] != 0x04:
                raise ValueError("invalid private key")
            values = _der_sequence_values(outer[2][1])
            if len(values) < 9 or values[0] != (0x02, b"\x00"):
                raise ValueError("invalid private key")
            numbers = [_positive_integer(value) for value in values[1:9]]
            n, e, d, p, q, dp, dq, qinv = numbers
        except ValueError as exc:
            raise ValueError("invalid RSA private key") from exc
    if (n != p * q or e != 65537 or n.bit_length() < RSA_MIN_BITS or n.bit_length() % 8 or
            min(p, q) <= 1 or d <= 1 or dp != d % (p - 1) or dq != d % (q - 1) or
            qinv != pow(q, -1, p)):
        raise ValueError("invalid RSA private key")
    return n, e, d, p, q, dp, dq, qinv


def canonical_query(params):
    """支付宝参数规范化：剔除签名/空值，按名称排序并做 RFC3986 编码。"""
    if not hasattr(params, "items"):
        raise ValueError("invalid payment parameters")
    pairs = []
    for name, value in params.items():
        if name in ("sign", "sign_type") or value is None or value == "":
            continue
        if isinstance(value, (dict, list, tuple, set)) or isinstance(value, bytes) and not value:
            raise ValueError("invalid payment parameter")
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        pairs.append((str(name), str(value)))
    pairs.sort(key=lambda pair: pair[0])
    return "&".join("%s=%s" % (urllib.parse.quote(name, safe="-_.~", encoding="utf-8"),
                               urllib.parse.quote(value, safe="-_.~", encoding="utf-8"))
                    for name, value in pairs)


def _encoded_message(params):
    message = canonical_query(params).encode("utf-8")
    return SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()


def sign_params(params, private_key_pem):
    """返回 base64 编码的 RSA2 签名；不修改调用方参数。"""
    n, _e, _d, p, q, dp, dq, qinv = _private_numbers(private_key_pem)
    size = (n.bit_length() + 7) // 8
    digest_info = _encoded_message(params)
    padding_length = size - len(digest_info) - 3
    if padding_length < 8:
        raise ValueError("RSA key too small")
    encoded = b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info
    m1 = pow(int.from_bytes(encoded, "big"), dp, p)
    m2 = pow(int.from_bytes(encoded, "big"), dq, q)
    h = (m1 - m2) * qinv % p
    signature = (m2 + q * h).to_bytes(size, "big")
    return base64.b64encode(signature).decode("ascii")


def _verify_message(message, signature, public_key_pem):
    try:
        if not isinstance(signature, str) or not signature:
            return False
        n, e = _public_numbers(public_key_pem)
        raw = base64.b64decode(signature.encode("ascii"), validate=True)
        size = (n.bit_length() + 7) // 8
        if len(raw) != size or int.from_bytes(raw, "big") >= n:
            return False
        digest_info = SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()
        expected = (b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) +
                    b"\x00" + digest_info)
        recovered = pow(int.from_bytes(raw, "big"), e, n).to_bytes(size, "big")
        # 完整比较 EMSA-PKCS1-v1_5，避免仅检查可被截断攻击利用的前后缀。
        return recovered == expected
    except (ValueError, TypeError, KeyError, UnicodeError, binascii.Error):
        return False


def verify_params(params, public_key_pem):
    """严格验签；格式错误、错误密钥或任何参数篡改均返回 False。"""
    try:
        signature = params.get("sign")
        if not isinstance(signature, str) or not signature or params.get("sign_type") != RSA2:
            return False
        return _verify_message(canonical_query(params).encode("utf-8"), signature, public_key_pem)
    except (ValueError, TypeError, KeyError, UnicodeError, binascii.Error):
        return False


def _verify_api_response(payload, public_key_pem):
    """兼容旧网关样本：验证移除顶层 sign 后的紧凑 JSON。"""
    try:
        if (not isinstance(payload, dict) or "sign_type" in payload and
                payload["sign_type"] != RSA2):
            return False
        unsigned = {name: value for name, value in payload.items() if name != "sign"}
        message = json.dumps(unsigned, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        return _verify_message(message, payload.get("sign"), public_key_pem)
    except (ValueError, TypeError, UnicodeError):
        return False


def _response_node_text(raw_text, key):
    """在原始响应文本中截取顶层 key 对应的值子串（保留原始转义/空白/键序）。"""
    length = len(raw_text)
    index = 0
    decoder = json.JSONDecoder()

    def skip_ws(position):
        while position < length and raw_text[position] in " \t\r\n":
            position += 1
        return position

    index = skip_ws(0)
    if index >= length or raw_text[index] != "{":
        raise ValueError("invalid JSON object")
    index = skip_ws(index + 1)
    while True:
        if index < length and raw_text[index] == "}":
            return None
        name, end = decoder.raw_decode(raw_text, index)
        if not isinstance(name, str):
            raise ValueError("invalid JSON key")
        index = skip_ws(end)
        if index >= length or raw_text[index] != ":":
            raise ValueError("invalid JSON object")
        index = skip_ws(index + 1)
        value_start = index
        _value, end = decoder.raw_decode(raw_text, index)
        if name == key:
            return raw_text[value_start:end]
        index = skip_ws(end)
        if index < length and raw_text[index] == ",":
            index = skip_ws(index + 1)
            continue
        return None


def _verify_api_response_raw(payload, raw_text, key, public_key_pem):
    """优先按原始响应节点子串做 RSA2 验签，再兼容旧整包紧凑签名样本。"""
    try:
        if (not isinstance(payload, dict) or "sign_type" in payload and
                payload["sign_type"] != RSA2):
            return False
        signature = payload.get("sign")
        if not isinstance(signature, str) or not signature:
            return False
        node_text = _response_node_text(raw_text, key)
        if node_text is not None:
            if _verify_message(node_text.encode("utf-8"), signature, public_key_pem):
                return True
        return _verify_api_response(payload, public_key_pem)
    except (ValueError, TypeError, UnicodeError):
        return False


def _amount_yuan(amount_cents):
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int) or amount_cents <= 0:
        raise ValueError("支付金额必须为正整数分")
    return "%d.%02d" % divmod(amount_cents, 100)


def _unique_json_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON key")
        result[name] = value
    return result


def _reject_json_constant(value):
    raise ValueError("invalid JSON constant")


def _safe_error_code(value):
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        return value
    return None


def _required_text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("缺少%s" % field)
    return value


class AlipayProvider(object):
    name = "alipay"
    label = "支付宝直连"
    supports_refund_api = True
    QUERY_FIELDS = ("out_trade_no", "trade_no", "trade_status", "total_amount",
                    "buyer_pay_amount", "gmt_payment")
    REFUND_FIELDS = ("out_trade_no", "trade_no", "out_request_no", "refund_fee",
                     "fund_change", "gmt_refund_pay")
    REFUND_QUERY_FIELDS = ("out_trade_no", "trade_no", "out_request_no",
                           "refund_amount", "refund_status")
    NOTIFY_FIELDS = ("app_id", "seller_id", "out_trade_no", "total_amount",
                     "trade_status", "trade_no", "gmt_payment")

    def __init__(self, app_id, seller_id, private_key_pem, alipay_public_key_pem,
                 gateway_url="https://openapi.alipay.com/gateway.do", timeout_seconds=15):
        self.app_id = _required_text(app_id, "支付宝应用 ID")
        self.seller_id = _required_text(seller_id, "商户号")
        parsed = urllib.parse.urlsplit(gateway_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.query or parsed.fragment:
            raise ValueError("支付宝网关必须为无参数的 HTTPS 地址")
        import wbportal.security as security
        security.validate_outbound_host(parsed.hostname, allow_private=False)
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("无效的支付超时时间")
        try:
            _private_numbers(private_key_pem)
            _public_numbers(alipay_public_key_pem)
        except ValueError as exc:
            raise ValueError("无效的 RSA 密钥") from exc
        self._private_key_pem = private_key_pem
        self._alipay_public_key_pem = alipay_public_key_pem
        self.gateway_url = gateway_url
        self.timeout_seconds = timeout_seconds

    def _base_params(self, method):
        return {"app_id": self.app_id, "method": method, "format": "JSON",
                "charset": "utf-8", "sign_type": RSA2, "version": "1.0"}

    def create_payment(self, order, return_url, notify_url):
        order = dict(order)
        params = self._base_params("alipay.trade.page.pay")
        params["notify_url"] = _required_text(notify_url, "异步通知地址")
        params["return_url"] = _required_text(return_url, "同步返回地址")
        title = str(order.get("title") or "支付订单")
        biz = {"out_trade_no": _required_text(order.get("order_no"), "订单号"),
               "total_amount": _amount_yuan(order.get("amount_cents")),
               "subject": "%s - %s" % (BRAND, title), "product_code": "FAST_INSTANT_TRADE_PAY"}
        expires_at = order.get("checkout_expires_at")
        if expires_at is not None:
            try:
                remaining = float(expires_at) - time.time()
            except (TypeError, ValueError):
                remaining = 0
            if remaining > 0:
                minutes = max(1, int(math.ceil(remaining / 60.0)))
                biz["timeout_express"] = "%dm" % minutes
        params["biz_content"] = json.dumps(biz, ensure_ascii=False)
        params["sign"] = sign_params(params, self._private_key_pem)
        encoded = urllib.parse.urlencode(params, quote_via=urllib.parse.quote, safe="")
        url = self.gateway_url + "?" + encoded
        inputs = "".join('<input type="hidden" name="%s" value="%s">' %
                         (html.escape(name, quote=True), html.escape(value, quote=True))
                         for name, value in params.items())
        form_html = ('<!doctype html><html><head><meta charset="utf-8"><title>正在跳转支付宝</title></head>'
                     '<body><form id="alipay-pay" method="get" action="%s">%s</form>'
                     '<script>document.getElementById("alipay-pay").submit();</script></body></html>' %
                     (html.escape(self.gateway_url, quote=True), inputs))
        return {"method": "GET", "url": url, "form_html": form_html}

    def _post(self, method, biz):
        import wbportal.security as security
        try:
            security.validate_outbound_host(
                urllib.parse.urlsplit(self.gateway_url).hostname, allow_private=False)
        except ValueError as exc:
            raise PaymentProviderError("支付宝网关地址被拒绝：%s" % exc)
        params = self._base_params(method)
        params["biz_content"] = json.dumps(biz, ensure_ascii=False)
        params["sign"] = sign_params(params, self._private_key_pem)
        request = urllib.request.Request(
            self.gateway_url, data=urllib.parse.urlencode(params).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
            method="POST")
        try:
            tls_context = ssl.create_default_context()
            if urllib.request.urlopen is not _ORIGINAL_URLOPEN:
                response_ctx = urllib.request.urlopen(
                    request, timeout=self.timeout_seconds, context=tls_context)
            else:
                opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=tls_context), _NoRedirectHandler())
                response_ctx = opener.open(request, timeout=self.timeout_seconds)
            with response_ctx as response:
                status = getattr(response, "status", None)
                if status is not None:
                    if 300 <= int(status) < 400:
                        raise PaymentProviderError("支付宝返回了重定向响应，已拒绝")
                    if not 200 <= int(status) < 300:
                        raise PaymentProviderError("支付宝服务暂时不可用，请稍后重试")
                headers = getattr(response, "headers", None)
                if headers is not None and hasattr(headers, "get"):
                    content_type = str(headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                    if content_type and content_type not in ("application/json", "text/json"):
                        raise PaymentProviderError("支付宝返回了非 JSON 响应")
                try:
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
                except TypeError:
                    raw = response.read()
            if isinstance(raw, (bytes, bytearray)) and len(raw) > MAX_RESPONSE_BYTES:
                raise PaymentProviderError("支付宝返回响应过大")
            raw_text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
            payload = json.loads(raw_text, object_pairs_hook=_unique_json_object,
                                 parse_constant=_reject_json_constant)
        except PaymentProviderError:
            raise
        except (urllib.error.URLError, OSError, ValueError, UnicodeError) as exc:
            raise PaymentProviderError("支付宝服务暂时不可用，请稍后重试") from exc
        if not isinstance(payload, dict):
            return {"ok": False, "definitive_failure": False, "error_type": "invalid_response"}
        key = method.replace(".", "_") + "_response"
        if not _verify_api_response_raw(payload, raw_text, key, self._alipay_public_key_pem):
            return {"ok": False, "definitive_failure": False, "error_type": "invalid_signature"}
        body = payload.get(key)
        if not isinstance(body, dict):
            return {"ok": False, "definitive_failure": False, "error_type": "incomplete_response"}
        out_trade_no = body.get("out_trade_no")
        if not isinstance(out_trade_no, str) or not out_trade_no.strip():
            return {"ok": False, "definitive_failure": False, "error_type": "incomplete_response"}
        if out_trade_no != biz["out_trade_no"]:
            return {"ok": False, "definitive_failure": False, "error_type": "association_mismatch"}
        if method in ("alipay.trade.refund", "alipay.trade.fastpay.refund.query"):
            out_request_no = body.get("out_request_no")
            if not isinstance(out_request_no, str) or not out_request_no.strip():
                return {"ok": False, "definitive_failure": False, "error_type": "incomplete_response"}
            if out_request_no != biz["out_request_no"]:
                return {"ok": False, "definitive_failure": False, "error_type": "association_mismatch"}
        code = body.get("code")
        if not isinstance(code, str) or _safe_error_code(code) is None:
            return {"ok": False, "definitive_failure": False, "error_type": "incomplete_response"}
        if code != "10000":
            sub_code = _safe_error_code(body.get("sub_code"))
            # 只有已验证的交易不存在错误可证明未发生资金变化；系统/未知错误
            # 必须按结果未知处理，查询接口尤其不能据错误码推断资金终态。
            definitive = (method == "alipay.trade.refund" and code == "40004" and
                          sub_code == "ACQ.TRADE_NOT_EXIST")
            result = {"ok": False, "definitive_failure": definitive,
                      "error_code": _safe_error_code(code)}
            if sub_code:
                result["sub_code"] = sub_code
            return result
        required_success_fields = {
            "alipay.trade.query": ("trade_status", "total_amount"),
            "alipay.trade.refund": ("refund_fee",),
            "alipay.trade.fastpay.refund.query": ("refund_amount", "refund_status"),
        }.get(method, ())
        for field in required_success_fields:
            value = body.get(field)
            if not isinstance(value, str) or not value.strip():
                return {"ok": False, "definitive_failure": False, "error_type": "incomplete_response"}
        return {"ok": True, **{field: body[field] for field in self._response_fields(method)
                               if field in body}}

    @staticmethod
    def _response_fields(method):
        if method == "alipay.trade.query":
            return AlipayProvider.QUERY_FIELDS
        if method == "alipay.trade.refund":
            return AlipayProvider.REFUND_FIELDS
        return AlipayProvider.REFUND_QUERY_FIELDS

    def query_payment(self, out_trade_no):
        if isinstance(out_trade_no, dict):
            out_trade_no = out_trade_no.get("order_no")
        return self._post("alipay.trade.query", {
            "out_trade_no": _required_text(out_trade_no, "订单号")})

    def refund(self, out_trade_no, out_request_no, amount_cents, reason):
        return self._post("alipay.trade.refund", {
            "out_trade_no": _required_text(out_trade_no, "订单号"),
            "out_request_no": _required_text(out_request_no, "退款请求号"),
            "refund_amount": _amount_yuan(amount_cents),
            "refund_reason": str(reason or "")[:256]})

    def query_refund(self, out_trade_no, out_request_no):
        return self._post("alipay.trade.fastpay.refund.query", {
            "out_trade_no": _required_text(out_trade_no, "订单号"),
            "out_request_no": _required_text(out_request_no, "退款请求号")})

    def verify_notify(self, form):
        try:
            if not hasattr(form, "get") or not verify_params(form, self._alipay_public_key_pem):
                return {"ok": False}
            if form.get("app_id") != self.app_id or form.get("seller_id") != self.seller_id:
                return {"ok": False}
            if form.get("trade_status") not in ("TRADE_SUCCESS", "TRADE_FINISHED"):
                return {"ok": False}
            out_trade_no = form.get("out_trade_no")
            total_amount = form.get("total_amount")
            if (not isinstance(out_trade_no, str) or not out_trade_no.strip() or
                    len(out_trade_no) > 64 or not isinstance(total_amount, str) or
                    not re.fullmatch(r"[0-9]{1,10}\.[0-9]{2}", total_amount) or
                    total_amount == "0.00"):
                return {"ok": False}
            result = {"ok": True}
            result.update({field: form[field] for field in self.NOTIFY_FIELDS if field in form})
            return result
        except (ValueError, TypeError, KeyError, UnicodeError):
            return {"ok": False}
