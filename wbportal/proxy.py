"""门户自计量代理：把 /v1/* 流式转发到启用的网关，并从响应中解析 usage 记账。

设计要点
--------
* 门户只旁路“看”一次响应，不缓存 SSE；读到一块立即写给客户端。
* 只有带 ``Authorization: Bearer <key>`` / ``x-api-key`` 且能匹配门户 Key 摘要的请求
  才记账；其他 Key（如网关上的历史 Key）原样转发，由网关自行鉴权。
* 上游网关按「网关连接」里的权重做平滑加权轮询；健康网关优先，连接失败自动换下一个
  网关（不健康网关排在后面而不是直接丢弃）。
* 请求体有大小上限与严格 chunked 解析；门户会话 Cookie/CSRF 头绝不转发上游。
* 用量写入走 ``Portal.record_proxy_usage``（source=portal），不再读取网关账本。
"""

import collections
import http.client
import inspect
import json
import posixpath
import re
import select
import socket
import ssl
import threading
import time
import urllib.parse

from wbportal import plans, rate_limit, security, usage_ledger
from wbportal.gateway import gateway_verify_tls


_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    "accept-encoding",
}
_SSE_PREFIX = "text/event-stream"
_DROP_RESPONSE_HEADERS = {
    "server", "date", "content-type", "set-cookie", "set-cookie2",
    "x-panel-token", "x-csrf-token", "authorization", "www-authenticate",
}
# 转发请求头采用白名单，显式杜绝 Cookie / X-CSRF-Token / 门户内部头泄露给上游。
_FORWARD_REQUEST_HEADERS = {
    "authorization", "x-api-key", "content-type", "accept", "accept-language",
    "user-agent", "openai-organization", "openai-project", "openai-beta",
    "anthropic-version", "anthropic-beta", "anthropic-dangerous-direct-browser-access",
    "x-request-id", "idempotency-key", "x-stainless-lang",
    "x-stainless-package-version", "x-stainless-os", "x-stainless-arch",
    "x-stainless-runtime", "x-stainless-runtime-version",
    "x-stainless-retry-count", "x-stainless-timeout",
}
MAX_BODY_BYTES = 32 * 1024 * 1024
MAX_RESPONSE_JSON_BYTES = 16 * 1024 * 1024
_BODY_READ_TIMEOUT = 30
_UPSTREAM_READ_TIMEOUT = 600
_CONNECT_TIMEOUT = 3
_STATE_LOCK = threading.Lock()
_CHUNK_HEX_RE = re.compile(rb"^[0-9a-fA-F]+$")


class ProxyRequestError(Exception):
    def __init__(self, status, message, code="bad_request"):
        Exception.__init__(self, message)
        self.status = int(status)
        self.message = message
        self.code = code


class _WeightedSelector(object):
    """平滑加权轮询；状态挂在 Portal 实例上，进程内共享。"""

    def __init__(self):
        self._lock = threading.Lock()

    def pick(self, state, gateways):
        rows = [g for g in gateways if int(g.get("enabled", 1) or 0)]
        if not rows:
            return None
        with self._lock:
            total = 0
            for g in rows:
                weight = max(1, int(g.get("weight") or 1))
                total += weight
                state[g["id"]] = state.get(g["id"], 0) + weight
            best = max(rows, key=lambda g: state.get(g["id"], 0))
            state[best["id"]] = state.get(best["id"], 0) - total
            return dict(best)

    def stateless_order(self, state, gateways):
        """不修改主轮询 state 的确定性加权排列，用于故障转移顺序。"""
        remaining = [dict(g) for g in gateways if int(g.get("enabled", 1) or 0)]
        if len(remaining) <= 1:
            return remaining
        local = dict(state or {})
        ordered = []
        while remaining:
            total = 0
            for item in remaining:
                weight = max(1, int(item.get("weight") or 1))
                total += weight
                local[item["id"]] = local.get(item["id"], 0) + weight
            best_index = 0
            best_value = local.get(remaining[0]["id"], 0)
            for index in range(1, len(remaining)):
                value = local.get(remaining[index]["id"], 0)
                if value > best_value:
                    best_index, best_value = index, value
            chosen = remaining.pop(best_index)
            local[chosen["id"]] = local.get(chosen["id"], 0) - total
            ordered.append(chosen)
        return ordered


_SELECTOR = _WeightedSelector()


class _RateLimiter(object):
    """按 Key 的滑动窗口限流桶（进程内共享，配置可调）。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._buckets = {}

    def allow(self, key, limit, window=60.0):
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            return True
        if limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = collections.deque()
                self._buckets[key] = bucket
            while bucket and now - bucket[0] >= window:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            if len(self._buckets) > 10000:
                stale = [k for k, q in self._buckets.items()
                         if not q or now - q[-1] >= window]
                for stale_key in stale[:5000]:
                    self._buckets.pop(stale_key, None)
            return True


_RATE_LIMITER = _RateLimiter()


def _int_or_none(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _config_value(api, keys, default=None):
    cfg = getattr(api, "cfg", None)
    if not isinstance(cfg, dict):
        return default
    for section in ("proxy", "gateway_proxy", "gateway"):
        sub = cfg.get(section)
        if isinstance(sub, dict):
            for key in keys:
                if key in sub and sub[key] is not None:
                    return sub[key]
    for key in keys:
        if key in cfg and cfg[key] is not None:
            return cfg[key]
    return default


def _max_body_bytes(api):
    value = _config_value(api, ("max_body_bytes", "max_request_bytes"), MAX_BODY_BYTES)
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return MAX_BODY_BYTES


def _rate_limit_allowed(api, client_ip, token_digest, known_key=True):
    ip_limit = _config_value(
        api, ("ip_rate_limit_per_minute", "rate_limit_per_minute",
              "rate_limit_ip_per_minute"), 600)
    key_limit = _config_value(
        api, ("key_rate_limit_per_minute", "rate_limit_per_key_minute",
              "rate_limit_key_per_minute"), 600)
    client = client_ip or "unknown"
    # 匿名/未知 Key 使用独立桶，避免与已知 Key 的 IP/Key 桶互相消耗，
    # 也避免空 Key 绕过 IP 限流。
    if not token_digest or not known_key:
        return _RATE_LIMITER.allow(("anon", client), ip_limit)
    if not _RATE_LIMITER.allow(("ip", client), ip_limit):
        return False
    if not _RATE_LIMITER.allow(("key", token_digest), key_limit):
        return False
    return True


def _validate_proxy_path(path):
    """拒绝点段/反斜杠路径，确保请求只能落在 /v1 命名空间内。"""
    raw = str(path or "")
    if not (raw == "/v1" or raw.startswith("/v1/")):
        raise ProxyRequestError(400, "请求路径无效", "bad_path")
    decoded = raw
    for _ in range(3):
        next_decoded = urllib.parse.unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    for candidate in (raw, decoded):
        if chr(0) in candidate or "\\" in candidate:
            raise ProxyRequestError(400, "请求路径无效", "bad_path")
        if any(part in (".", "..") for part in candidate.split("/")):
            raise ProxyRequestError(400, "请求路径无效", "bad_path")
    normalized = posixpath.normpath(decoded)
    if normalized != "/v1" and not normalized.startswith("/v1/"):
        raise ProxyRequestError(400, "请求路径无效", "bad_path")
    return raw


def normalize_usage(raw):
    """把 OpenAI Chat / Anthropic Messages / Responses 的 usage 归一化为门户口径。"""
    if not isinstance(raw, dict):
        return None
    prompt = _int_or_none(raw.get("prompt_tokens"))
    completion = _int_or_none(raw.get("completion_tokens"))
    if prompt is None:
        prompt = _int_or_none(raw.get("input_tokens"))
    if completion is None:
        completion = _int_or_none(raw.get("output_tokens"))
    total = _int_or_none(raw.get("total_tokens"))
    if prompt is None and completion is None and total is None:
        return None
    prompt = prompt or 0
    completion = completion or 0
    if total is None:
        total = prompt + completion
    cache_read = None
    details = raw.get("prompt_tokens_details") or raw.get("input_tokens_details")
    if isinstance(details, dict):
        cache_read = _int_or_none(details.get("cached_tokens"))
    if cache_read is None:
        cache_read = _int_or_none(raw.get("cache_read_input_tokens"))
    cache_write = _int_or_none(raw.get("cache_creation_input_tokens"))
    reasoning = None
    cdetails = raw.get("completion_tokens_details") or raw.get("output_tokens_details")
    if isinstance(cdetails, dict):
        reasoning = _int_or_none(cdetails.get("reasoning_tokens"))
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": total, "cache_read_tokens": cache_read,
            "cache_write_tokens": cache_write, "reasoning_tokens": reasoning}


def _usage_in_object(obj):
    if not isinstance(obj, dict):
        return None
    for key in ("usage",):
        found = normalize_usage(obj.get(key))
        if found:
            return found
    message = obj.get("message")
    if isinstance(message, dict):
        found = normalize_usage(message.get("usage"))
        if found:
            return found
    response = obj.get("response")
    if isinstance(response, dict):
        found = normalize_usage(response.get("usage"))
        if found:
            return found
    return None


def _content_text_bytes(value):
    """计算生成文本的 UTF-8 字节数，兼容字符串与多模态 content 列表。"""
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, list):
        return sum(_content_text_bytes(item) for item in value)
    if isinstance(value, dict):
        if "text" in value:
            return _content_text_bytes(value.get("text"))
        if "content" in value:
            return _content_text_bytes(value.get("content"))
    return 0


def _generated_text_bytes(payload):
    """提取已生成文本，仅用于上游完全未返回 usage 时的防零扣减估算。"""
    if not isinstance(payload, dict):
        return 0
    total = 0
    choices = payload.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            message = choice.get("message")
            if isinstance(delta, dict) and ("content" in delta or "text" in delta):
                total += _content_text_bytes(
                    delta.get("content") if "content" in delta else delta.get("text"))
            elif isinstance(message, dict):
                total += _content_text_bytes(message.get("content"))
            elif "text" in choice:
                total += _content_text_bytes(choice.get("text"))
    event_type = str(payload.get("type") or "")
    if event_type == "content_block_delta":
        delta = payload.get("delta")
        if isinstance(delta, dict):
            total += _content_text_bytes(delta.get("text"))
    elif event_type == "content_block_start":
        block = payload.get("content_block")
        if isinstance(block, dict):
            total += _content_text_bytes(block.get("text"))
    elif event_type == "response.output_text.delta":
        total += _content_text_bytes(payload.get("delta"))
    elif "content" in payload and not choices:
        # 非流式 Anthropic Messages 的顶层 content；流式事件不会在顶层重复携带全文。
        total += _content_text_bytes(payload.get("content"))
    return total


class UsageAccumulator(object):
    """按事件流累积 usage；同名 token 取最大值，兼容分段上报（如 Anthropic）。"""

    FIELDS = ("prompt_tokens", "completion_tokens", "total_tokens",
              "cache_read_tokens", "cache_write_tokens", "reasoning_tokens")

    def __init__(self):
        self._max = {name: None for name in self.FIELDS}
        self._buffer = b""
        self._generated_bytes = 0

    def _merge(self, usage):
        if not usage:
            return
        for name in self.FIELDS:
            value = usage.get(name)
            if value is None:
                continue
            current = self._max[name]
            if current is None or value > current:
                self._max[name] = value

    def _observe(self, payload):
        self._merge(_usage_in_object(payload))
        self._generated_bytes += _generated_text_bytes(payload)

    def feed_json(self, payload):
        self._observe(payload)

    def feed_bytes(self, chunk):
        """解析 SSE 文本块：支持 data: {...} 多行事件与跨块拆分。"""
        self._buffer += chunk
        while True:
            index = self._buffer.find(b"\n")
            if index < 0:
                break
            line = self._buffer[:index].strip()
            self._buffer = self._buffer[index + 1:]
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if not data or data == b"[DONE]":
                continue
            try:
                payload = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            self._observe(payload)

    def estimated_completion_tokens(self, response_bytes=0):
        if self._generated_bytes:
            return max(1, (self._generated_bytes + 3) // 4)
        # 未识别的事件格式也不能退化成零扣减；已有响应体时至少计一个输出 Token。
        return 1 if response_bytes else 0

    def result(self):
        prompt = self._max["prompt_tokens"]
        completion = self._max["completion_tokens"]
        total = self._max["total_tokens"]
        if prompt is None and completion is None and total is None:
            return None
        prompt = prompt or 0
        completion = completion or 0
        if total is None:
            total = prompt + completion
        elif total < prompt + completion:
            total = prompt + completion
        return {"prompt_tokens": prompt, "completion_tokens": completion,
                "total_tokens": total,
                "cache_read_tokens": self._max["cache_read_tokens"],
                "cache_write_tokens": self._max["cache_write_tokens"],
                "reasoning_tokens": self._max["reasoning_tokens"]}


def _estimate_missing_usage(request_body, accumulator, response_bytes):
    """上游忽略 usage 选项时的保守兜底，避免成功生成请求以 standard_tokens=0 入账。"""
    request_bytes = len(request_body or b"")
    prompt = (request_bytes + 3) // 4 if request_bytes else 0
    completion = accumulator.estimated_completion_tokens(response_bytes)
    if prompt + completion <= 0:
        completion = 1
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": prompt + completion, "cache_read_tokens": None,
            "cache_write_tokens": None, "reasoning_tokens": None}


def _validated_socket_info(host, port, allow_private=False):
    """校验主机与实际连接解析结果，返回可直接 connect、不再触发 DNS 的 socket 信息。"""
    normalized_host = security.validate_outbound_host(host, allow_private=allow_private)
    try:
        infos = socket.getaddrinfo(normalized_host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise ValueError("网关目标地址解析失败：%s" % exc)
    validated = []
    for info in infos or []:
        if len(info) < 5:
            continue
        family, socktype, proto, canonname, sockaddr = info[:5]
        if family not in (socket.AF_INET, socket.AF_INET6) or not sockaddr:
            continue
        # 第一次主机校验与实际解析之间即使发生 rebinding，这里也会 fail closed。
        address = security.validate_outbound_host(sockaddr[0], allow_private=allow_private)
        normalized_sockaddr = (address, sockaddr[1]) + tuple(sockaddr[2:])
        validated.append((family, socktype, proto, canonname, normalized_sockaddr))
    if not validated:
        raise ValueError("网关目标地址没有可用的已校验解析结果")
    return normalized_host, validated[0]


def _pin_connection_socket(conn, socket_info):
    """让 HTTPConnection.connect 使用固定地址；保留 conn.host 供 HTTPS SNI/证书校验。"""
    family, socktype, proto, _canonname, sockaddr = socket_info

    def create_pinned_connection(_address, timeout, source_address):
        sock = socket.socket(family, socktype, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            # 直接使用已校验的数字地址，禁止 HTTPConnection 对原主机名做第二次连接解析。
            sock.connect(sockaddr)
            return sock
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            raise

    conn._create_connection = create_pinned_connection


def _gateway_connection(row, timeout=5, allow_private=False):
    parts = urllib.parse.urlsplit(str(row.get("base_url") or ""))
    scheme = (parts.scheme or "http").lower()
    host = parts.hostname
    if not host:
        raise ValueError("网关地址无效")
    port = parts.port or (443 if scheme == "https" else 80)
    host, socket_info = _validated_socket_info(host, port, allow_private=allow_private)
    if scheme == "https":
        context = ssl.create_default_context()
        if not gateway_verify_tls(row):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    _pin_connection_socket(conn, socket_info)
    prefix = (parts.path or "").rstrip("/")
    return conn, prefix


# ---------------------------------------------------------------------------
# 网关连接复用（keep-alive）
#
# 每次请求都新建 TCP + TLS 握手会让首 token 多出几百毫秒；响应完整读完且上游
# 没有要求关闭时，把连接放回进程内空闲池，下一次同网关请求直接复用。空闲连接
# 取出前先做一次非阻塞 peek 判活，判不活就丢弃，避免把请求发进已关闭的连接。
# ---------------------------------------------------------------------------
_IDLE_LOCK = threading.Lock()
_IDLE_CONNS = {}
_IDLE_TTL_DEFAULT = 30.0
_IDLE_MAX_DEFAULT = 8


def _safe_close(conn):
    try:
        if conn is not None:
            conn.close()
    except Exception:
        pass


def _pool_key(row, allow_private):
    parts = urllib.parse.urlsplit(str(row.get("base_url") or ""))
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return (scheme, host, port, bool(gateway_verify_tls(row)), bool(allow_private))


def _connection_alive(conn):
    """空闲连接判活：可读即视为不可用（对端已关闭或残留数据），不可读才复用。

    用 select 而不是 recv(MSG_PEEK)：Windows 没有 MSG_DONTWAIT，且 TLS 连接上
    peek 语义不可靠。
    """
    sock = getattr(conn, "sock", None)
    if sock is None:
        return False
    try:
        readable, _writable, _errored = select.select([sock], [], [], 0)
    except (OSError, ValueError, TypeError):
        return False
    return not readable


def _take_idle(key, ttl):
    now = time.time()
    with _IDLE_LOCK:
        bucket = _IDLE_CONNS.get(key) or []
        while bucket:
            conn, stamp = bucket.pop()
            alive = False
            try:
                alive = (now - stamp <= ttl) and _connection_alive(conn)
            except Exception:
                alive = False
            if alive:
                return conn
            _safe_close(conn)
        _IDLE_CONNS.pop(key, None)
    return None


def _store_idle(key, conn, max_idle):
    with _IDLE_LOCK:
        bucket = _IDLE_CONNS.setdefault(key, [])
        while len(bucket) >= max(1, int(max_idle)):
            old, _stamp = bucket.pop(0)
            _safe_close(old)
        bucket.append((conn, time.time()))


def _keepalive_enabled(api):
    value = _config_value(api, ("gateway_keepalive", "keepalive"), True)
    if isinstance(value, str):
        return value.strip().lower() not in ("0", "false", "no", "off", "")
    return bool(value)


def _idle_ttl(api):
    value = _config_value(api, ("gateway_keepalive_idle_seconds",), _IDLE_TTL_DEFAULT)
    try:
        return max(1.0, float(value))
    except (TypeError, ValueError, OverflowError):
        return _IDLE_TTL_DEFAULT


def _idle_max(api):
    value = _config_value(api, ("gateway_keepalive_max_idle",), _IDLE_MAX_DEFAULT)
    try:
        return max(1, int(value))
    except (TypeError, ValueError, OverflowError):
        return _IDLE_MAX_DEFAULT


def _acquire_gateway(row, api, allow_private):
    """返回 (conn, prefix, pool_key, reused)。"""
    if not _keepalive_enabled(api):
        conn, prefix = _gateway_connection(
            row, timeout=_CONNECT_TIMEOUT, allow_private=allow_private)
        conn.connect()
        return conn, prefix, None, False
    key = _pool_key(row, allow_private)
    conn = _take_idle(key, _idle_ttl(api))
    if conn is not None:
        return conn, (urllib.parse.urlsplit(str(row.get("base_url") or "")).path or "").rstrip("/"), key, True
    conn, prefix = _gateway_connection(
        row, timeout=_CONNECT_TIMEOUT, allow_private=allow_private)
    conn.connect()
    return conn, prefix, key, False


def _send_upstream(conn, row, method, path, query, forward_headers, request_body):
    try:
        conn.sock.settimeout(_UPSTREAM_READ_TIMEOUT)
    except (AttributeError, OSError):
        pass
    parts = urllib.parse.urlsplit(str(row.get("base_url") or ""))
    target_path = (parts.path or "").rstrip("/") + path + (("?" + query) if query else "")
    headers = dict(forward_headers)
    headers["Host"] = _host_header(row)
    conn.request(method, target_path,
                 body=request_body if request_body else None, headers=headers)
    return conn.getresponse()


def _preferred_gateway_ids(api, rows):
    """配置里点名的优先网关（id 或 name）；只影响排序，不改变健康判断。"""
    raw = _config_value(api, ("prefer_gateways", "prefer_gateway_ids"), None)
    if isinstance(raw, str):
        items = [item.strip() for item in raw.split(",") if item.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(item).strip() for item in raw if str(item).strip()]
    else:
        return set()
    ids = set()
    for item in items:
        for row in rows:
            if str(row.get("id")) == item or str(row.get("name") or "") == item:
                ids.add(row["id"])
    return ids


def _read_exact(stream, size):
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_request_body(handler, max_bytes=None):
    limit = MAX_BODY_BYTES if max_bytes is None else int(max_bytes)
    encoding = (handler.headers.get("Transfer-Encoding") or "").lower()
    if "chunked" in encoding:
        chunks = []
        total = 0
        while True:
            line = handler.rfile.readline(65537)
            if not line:
                raise ProxyRequestError(400, "请求体分块格式错误：缺少分块长度", "bad_chunked")
            if len(line) > 65536:
                raise ProxyRequestError(400, "请求体分块长度行过长", "bad_chunked")
            raw = line.strip()
            if not raw:
                raise ProxyRequestError(400, "请求体分块格式错误：空长度行", "bad_chunked")
            size_part = raw.split(b";", 1)[0].strip()
            if not _CHUNK_HEX_RE.match(size_part):
                raise ProxyRequestError(400, "请求体分块长度无效", "bad_chunked")
            size = int(size_part, 16)
            if size == 0:
                while True:
                    trailer = handler.rfile.readline(65537)
                    if not trailer:
                        raise ProxyRequestError(400, "请求体分块 trailer 不完整", "bad_chunked")
                    if len(trailer) > 65536:
                        raise ProxyRequestError(400, "请求体分块 trailer 过长", "bad_chunked")
                    if trailer in (b"\r\n", b"\n") or not trailer.strip():
                        break
                break
            if limit and total + size > limit:
                raise ProxyRequestError(
                    413, "请求体超过大小上限（%d 字节）" % limit, "payload_too_large")
            data = _read_exact(handler.rfile, size)
            if len(data) != size:
                raise ProxyRequestError(400, "请求体分块数据不完整", "bad_chunked")
            total += size
            chunks.append(data)
            ending = handler.rfile.readline(3)
            if ending not in (b"\r\n", b"\n"):
                raise ProxyRequestError(400, "请求体分块结束符无效", "bad_chunked")
        return b"".join(chunks)
    length_header = handler.headers.get("Content-Length")
    if length_header is None or str(length_header).strip() == "":
        return b""
    try:
        length = int(str(length_header).strip())
    except (TypeError, ValueError, OverflowError):
        raise ProxyRequestError(400, "Content-Length 无效", "bad_request")
    if length < 0:
        raise ProxyRequestError(400, "Content-Length 无效", "bad_request")
    if limit and length > limit:
        raise ProxyRequestError(
            413, "请求体超过大小上限（%d 字节）" % limit, "payload_too_large")
    if length == 0:
        return b""
    data = _read_exact(handler.rfile, length)
    if len(data) != length:
        raise ProxyRequestError(400, "请求体不完整", "bad_request")
    return data


def _extract_token(headers):
    auth = headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    key = headers.get("x-api-key") or ""
    return key.strip()


def _decoded_api_path(path):
    decoded = str(path or "")
    for _ in range(3):
        next_decoded = urllib.parse.unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    return decoded.rstrip("/")


def _is_chat_completions_path(path):
    return _decoded_api_path(path) == "/v1/chat/completions"


def _is_generation_path(path):
    return _decoded_api_path(path) in (
        "/v1/chat/completions", "/v1/completions", "/v1/messages", "/v1/responses")


def _prepare_streaming_chat_body(path, request_body, payload):
    """为流式 Chat Completions 请求上游 usage，同时保留客户端其他选项。"""
    if not isinstance(payload, dict) or not payload.get("stream"):
        return request_body
    if not _is_chat_completions_path(path):
        return request_body
    original_options = payload.get("stream_options")
    if original_options is None:
        options = {}
    elif isinstance(original_options, dict):
        if original_options.get("include_usage") is True:
            return request_body
        options = dict(original_options)
    else:
        raise ProxyRequestError(
            400, "stream_options 必须是 JSON 对象", "invalid_stream_options")
    # 客户端显式 false 也必须改为 true，否则门户无法完成自计量；其他合理选项原样保留。
    options["include_usage"] = True
    updated = dict(payload)
    updated["stream_options"] = options
    return json.dumps(updated, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _error_payload(message, code="gateway_unavailable", error_type="server_error"):
    return json.dumps({"error": {"message": message, "type": error_type,
                                 "code": code}}, ensure_ascii=False).encode("utf-8")


def _send_json(handler, status, payload, extra_headers=None):
    try:
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(payload)))
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Cache-Control", "no-store")
        if getattr(handler, "close_connection", False):
            handler.send_header("Connection", "close")
        for name, value in (extra_headers or {}).items():
            handler.send_header(name, value)
        handler.end_headers()
        try:
            handler.wfile.write(payload)
            handler.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        pass


def _set_socket_timeout(handler, seconds):
    try:
        handler.connection.settimeout(seconds)
    except (AttributeError, OSError):
        pass


def _record_proxy_usage(portal, key_row, gateway_id, model, path, status, usage,
                        elapsed_ms, ttft_ms, outcome="completed", error_type="",
                        usage_missing=False):
    if not key_row:
        return None
    if not usage_ledger.is_inference_endpoint(path):
        # /v1/models、/v1/me、/v1/usage 等控制面请求不是推理，不写入用量账本。
        return None
    kwargs = {"outcome": outcome, "error_type": error_type}
    supports_flag = False
    try:
        params = inspect.signature(portal.record_proxy_usage).parameters
        supports_flag = "usage_missing" in params
        if supports_flag:
            kwargs["usage_missing"] = bool(usage_missing)
    except (TypeError, ValueError):
        supports_flag = False
    if usage_missing and not supports_flag and not error_type:
        # 兼容尚未支持 usage_missing 字段的落库实现：用 error_type 留下可观测标记。
        kwargs["error_type"] = "usage_missing"
    try:
        return portal.record_proxy_usage(
            key_row, gateway_id, model, path, status, usage, elapsed_ms, ttft_ms, **kwargs)
    except Exception:
        try:
            return portal.record_proxy_usage(
                key_row, gateway_id, model, path, status, usage, elapsed_ms, ttft_ms,
                outcome=outcome, error_type=kwargs.get("error_type", error_type))
        except Exception:
            return None


def _is_healthy_row(row):
    return row.get("last_health_ok") not in (0, False, "0")


def _forward_request_headers(handler, body_length):
    headers = {}
    for name, value in handler.headers.items():
        lower = name.lower()
        if lower in _HOP_BY_HOP or lower.startswith("proxy-"):
            continue
        if lower in ("cookie", "x-csrf-token") or lower.startswith(
                ("x-wb-", "x-portal-", "x-forwarded-", "sec-")):
            continue
        if lower not in _FORWARD_REQUEST_HEADERS:
            continue
        headers[name] = value
    headers["Accept-Encoding"] = "identity"
    headers["Connection"] = "close"
    headers["Content-Length"] = str(body_length)
    return headers


def _host_header(row):
    parts = urllib.parse.urlsplit(str(row.get("base_url") or ""))
    netloc = parts.netloc or ""
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]
    return netloc


def handle(handler, method, parsed, api):
    """处理 /v1/* 请求；任何异常都映射为 JSON 错误响应而不是裸抛。"""
    # Handler 会在 keep-alive 连接上复用；必须在校验路径等任何提前返回之前重置。
    try:
        handler._wb_proxy_started = False
    except Exception:
        pass
    try:
        return _handle(handler, method, parsed, api)
    except ProxyRequestError as exc:
        handler.close_connection = True
        if not getattr(handler, "_wb_proxy_started", False):
            _send_json(handler, exc.status,
                       _error_payload(exc.message, exc.code, "invalid_request_error"))
        return
    except Exception as exc:
        try:
            api.log("门户代理处理失败：%s" % exc, level="WARN")
        except Exception:
            pass
        handler.close_connection = True
        if not getattr(handler, "_wb_proxy_started", False):
            _send_json(handler, 502,
                       _error_payload("上游网关请求处理失败", "gateway_proxy_error"))
        return


def _handle(handler, method, parsed, api):
    portal = api.portal
    started = time.time()
    path = parsed.path
    query = parsed.query
    _validate_proxy_path(path)
    _set_socket_timeout(handler, _BODY_READ_TIMEOUT)

    token = _extract_token(handler.headers)
    token_digest = security.token_digest(token) if token else ""
    key_row = None
    if token_digest:
        try:
            key_row = portal.store.api_key_by_digest(token_digest)
        except Exception:
            key_row = None
    peer = ""
    try:
        peer = handler.client_address[0] if handler.client_address else ""
    except Exception:
        peer = ""
    trusted_nets = getattr(api, "trusted_nets", None)
    if trusted_nets is None:
        try:
            trusted_nets = security.parse_networks(
                (getattr(api, "cfg", None) or {}).get("trusted_proxies") or [])
        except Exception:
            trusted_nets = []
    client_ip = security.client_ip(peer, handler.headers.get("X-Forwarded-For"),
                                   trusted_nets)
    if not _rate_limit_allowed(api, client_ip, token_digest,
                               known_key=key_row is not None):
        handler.close_connection = True
        _send_json(handler, 429,
                   _error_payload("请求过于频繁，请稍后重试", "rate_limited",
                                  "rate_limit_error"),
                   extra_headers={"Retry-After": "60"})
        _record_proxy_usage(portal, key_row, 0, "", path, 429, None,
                            int((time.time() - started) * 1000), None,
                            outcome="failed", error_type="rate_limited")
        return

    request_body = _read_request_body(handler, _max_body_bytes(api))
    original_request_body = request_body
    _set_socket_timeout(handler, _UPSTREAM_READ_TIMEOUT)
    model = ""
    if request_body:
        try:
            payload = json.loads(request_body.decode("utf-8"))
            if isinstance(payload, dict):
                model = str(payload.get("model") or "")
                request_body = _prepare_streaming_chat_body(path, request_body, payload)
        except (ValueError, UnicodeDecodeError):
            payload = None

    all_rows = []
    for item in portal.store.list_gateways():
        if int(item.get("enabled", 0) or 0) and item.get("base_url"):
            all_rows.append(dict(item))
    if not all_rows:
        _send_json(handler, 502, _error_payload("没有可用的网关节点"))
        _record_proxy_usage(portal, key_row, 0, model, path, 502, None,
                            int((time.time() - started) * 1000), None,
                            outcome="failed", error_type="gateway_unavailable")
        return
    healthy_rows = [item for item in all_rows if _is_healthy_row(item)]
    unhealthy_rows = [item for item in all_rows if not _is_healthy_row(item)]
    # 健康网关排前、不健康网关排后；全部不健康时仍逐个尝试。
    ordered_rows = healthy_rows + unhealthy_rows
    with _STATE_LOCK:
        state = getattr(portal, "_proxy_rr_state", None)
        if not isinstance(state, dict):
            state = {}
            try:
                portal._proxy_rr_state = state
            except Exception:
                pass
    primary_pool = healthy_rows or ordered_rows
    preferred_ids = _preferred_gateway_ids(api, healthy_rows)
    if preferred_ids:
        # 配置点名的网关（例如与门户同机的节点）健康时优先，主选只从它们里挑；
        # 其余网关仍保留在故障转移顺序里。
        preferred_rows = [item for item in healthy_rows if item["id"] in preferred_ids]
        if preferred_rows:
            primary_pool = preferred_rows
            ordered_rows = (preferred_rows +
                            [item for item in healthy_rows if item["id"] not in preferred_ids] +
                            unhealthy_rows)
    primary = _SELECTOR.pick(state, primary_pool)
    if primary is None:
        _send_json(handler, 502, _error_payload("没有可用的网关节点"))
        _record_proxy_usage(portal, key_row, 0, model, path, 502, None,
                            int((time.time() - started) * 1000), None,
                            outcome="failed", error_type="gateway_unavailable")
        return
    if not healthy_rows:
        try:
            api.log("门户代理：所有网关健康检查均未通过，降级逐个尝试", level="WARN")
        except Exception:
            pass
    remaining = [row for row in ordered_rows if row["id"] != primary["id"]]
    remaining_healthy = [row for row in remaining if _is_healthy_row(row)]
    remaining_unhealthy = [row for row in remaining if not _is_healthy_row(row)]
    failover = (_SELECTOR.stateless_order(state, remaining_healthy) +
                _SELECTOR.stateless_order(state, remaining_unhealthy))
    attempt_picks = [primary] + failover
    attempts = []
    for pick in attempt_picks:
        try:
            full = portal.store.gateway(pick["id"]) or pick
        except Exception:
            full = pick
        attempts.append((full, pick))

    forward_headers = _forward_request_headers(handler, len(request_body))
    if _keepalive_enabled(api):
        # 连接复用要求上游别关连接：去掉原来固定发送的 Connection: close，
        # 空闲连接的生命周期由门户自己的空闲池（判活 + TTL）管理。
        forward_headers.pop("Connection", None)
    cfg = getattr(api, "cfg", None)
    if not isinstance(cfg, dict):
        cfg = {}
    allow_private = bool((cfg.get("security") or {}).get("allow_private_targets", False))
    conn = None
    upstream = None
    last_error = ""
    target = None
    pool_key = None
    for full, pick in attempts:
        conn = None
        upstream = None
        try:
            conn, prefix, pool_key, reused = _acquire_gateway(full, api, allow_private)
        except Exception as exc:
            last_error = str(exc)
            pool_key = None
            try:
                api.log("门户代理：网关 %s 连接失败：%s" % (pick.get("id"), exc), level="WARN")
            except Exception:
                pass
            continue
        for attempt in range(2):
            try:
                upstream = _send_upstream(conn, full, method, path, query,
                                          forward_headers, request_body)
                target = pick
                break
            except Exception as exc:
                last_error = str(exc)
                try:
                    api.log("门户代理：网关 %s 连接失败：%s" % (pick.get("id"), exc), level="WARN")
                except Exception:
                    pass
                _safe_close(conn)
                conn = None
                if attempt == 0 and reused:
                    # 复用的空闲连接可能已被对端关闭：同一网关换新连接再试一次。
                    try:
                        conn, prefix = _gateway_connection(
                            full, timeout=_CONNECT_TIMEOUT, allow_private=allow_private)
                        conn.connect()
                        pool_key = _pool_key(full, allow_private)
                        continue
                    except Exception as exc2:
                        last_error = str(exc2)
                        pool_key = None
                        try:
                            api.log("门户代理：网关 %s 重连失败：%s"
                                    % (pick.get("id"), exc2), level="WARN")
                        except Exception:
                            pass
                        conn = None
                break
        if upstream is not None:
            if not _is_healthy_row(pick):
                try:
                    api.log("门户代理：已回退到不健康网关 %s" % pick.get("id"), level="WARN")
                except Exception:
                    pass
            break
        pool_key = None
    if upstream is None or target is None:
        try:
            api.log("门户代理：所有网关均不可达：%s" % last_error, level="WARN")
        except Exception:
            pass
        _send_json(handler, 502, _error_payload("上游网关不可达"))
        _record_proxy_usage(portal, key_row, 0, model, path, 502, None,
                            int((time.time() - started) * 1000), None,
                            outcome="failed", error_type="gateway_unavailable")
        return

    status = upstream.status
    content_type = upstream.getheader("Content-Type") or ""
    is_sse = content_type.lower().startswith(_SSE_PREFIX)
    raw_length = upstream.getheader("Content-Length")
    upstream_length = _int_or_none(raw_length)
    if upstream_length is not None and upstream_length < 0:
        upstream_length = None
    no_body = method == "HEAD" or status in (204, 304) or 100 <= status < 200
    streaming = (not no_body) and (is_sse or upstream_length is None)
    usage = UsageAccumulator()
    parsed_json_body = bytearray()
    json_bytes = 0
    json_overflow = False
    response_bytes = 0

    handler.send_response(status)
    try:
        handler._wb_proxy_started = True
    except Exception:
        pass
    handler.send_header("Content-Type", content_type or "application/octet-stream")
    for name, value in upstream.getheaders():
        lower = name.lower()
        if lower in _HOP_BY_HOP or lower.startswith("proxy-"):
            continue
        if lower in _DROP_RESPONSE_HEADERS:
            continue
        handler.send_header(name, value)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Cache-Control", "no-store")
    if streaming:
        handler.send_header("Transfer-Encoding", "chunked")
    elif not no_body:
        handler.send_header("Content-Length", str(upstream_length or 0))
    handler.end_headers()

    def collect_json(chunk):
        nonlocal json_bytes, json_overflow
        if json_overflow:
            return
        if json_bytes + len(chunk) <= MAX_RESPONSE_JSON_BYTES:
            parsed_json_body.extend(chunk)
            json_bytes += len(chunk)
        else:
            json_overflow = True

    ttft_ms = None
    outcome = "completed"
    error_type = ""
    client_gone = False
    response_complete = False
    try:
        if no_body:
            response_complete = True
        elif streaming:
            while True:
                # read() 会尽量攒满 8192 字节；read1() 最多做一次底层读取，
                # 因而上游刚写出的首个 SSE 事件可以立即转发，ttft 也不再等同于总耗时。
                chunk = upstream.read1(8192)
                if not chunk:
                    break
                response_bytes += len(chunk)
                if ttft_ms is None:
                    ttft_ms = int((time.time() - started) * 1000)
                if is_sse:
                    usage.feed_bytes(chunk)
                else:
                    collect_json(chunk)
                try:
                    handler.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                    handler.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    client_gone = True
                    outcome = "client_aborted"
                    handler.close_connection = True
                    break
            if not client_gone:
                response_complete = True
                try:
                    handler.wfile.write(b"0\r\n\r\n")
                    handler.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    outcome = "client_aborted"
                    handler.close_connection = True
        else:
            remaining = upstream_length or 0
            while remaining > 0:
                chunk = upstream.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                if ttft_ms is None:
                    ttft_ms = int((time.time() - started) * 1000)
                collect_json(chunk)
                try:
                    handler.wfile.write(chunk)
                    handler.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    client_gone = True
                    outcome = "client_aborted"
                    handler.close_connection = True
                    break
            if remaining > 0 and not client_gone:
                outcome = "upstream_aborted"
                error_type = "upstream_incomplete"
                handler.close_connection = True
                try:
                    api.log("门户代理：上游提前关闭连接，剩余 %d 字节" % remaining,
                            level="WARN")
                except Exception:
                    pass
            else:
                response_complete = True
    except Exception as exc:
        try:
            api.log("门户代理转发中断：%s" % exc, level="WARN")
        except Exception:
            pass
        outcome = "upstream_aborted"
        error_type = "upstream_incomplete"
        try:
            handler.close_connection = True
        except Exception:
            pass

    if not is_sse and parsed_json_body and not json_overflow:
        body_obj = None
        try:
            body_obj = json.loads(bytes(parsed_json_body).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            body_obj = None
        if isinstance(body_obj, dict):
            usage.feed_json(body_obj)
            if body_obj.get("model"):
                model = model or str(body_obj.get("model") or "")
            if status >= 400:
                error = body_obj.get("error")
                if isinstance(error, dict):
                    error_type = str(error.get("code") or
                                     error.get("type") or "upstream_error")
                elif isinstance(error, str) and error:
                    error_type = "upstream_error"
        elif status >= 400:
            error_type = error_type or ("http_%d" % status)
    if status >= 400:
        outcome = "failed" if outcome == "completed" else outcome
        if not error_type:
            error_type = "http_%d" % status
    usage_result = usage.result()
    generation_missing = (
        usage_result is None and 200 <= status < 300 and not no_body and
        _is_generation_path(path))
    if generation_missing:
        # 流式响应已经无法事后阻断；以请求与已转发文本估算，绝不能再用 0 Token 免费入账。
        usage_result = _estimate_missing_usage(
            original_request_body, usage, response_bytes)
        usage_missing = True
    else:
        usage_missing = usage_result is None and outcome == "completed"
    elapsed_ms = int((time.time() - started) * 1000)
    try:
        if conn is not None:
            reusable = (pool_key is not None and response_complete and not client_gone
                        and outcome != "upstream_aborted"
                        and not getattr(upstream, "will_close", True))
            if reusable:
                try:
                    conn.sock.settimeout(_CONNECT_TIMEOUT)
                except (AttributeError, OSError):
                    pass
                _store_idle(pool_key, conn, _idle_max(api))
            else:
                _safe_close(conn)
    except Exception:
        _safe_close(conn)

    _record_proxy_usage(portal, key_row, target["id"], model, path, status, usage_result,
                        elapsed_ms, ttft_ms, outcome=outcome, error_type=error_type,
                        usage_missing=usage_missing)
