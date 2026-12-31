"""用量事件规范化、稳定指纹与门户 Key 归属映射。"""

import datetime
import hashlib
import json
import math
import time
import urllib.parse

from wbportal import credit_rates


UTC8_OFFSET_SECONDS = 8 * 3600
SQLITE_INT64_MIN = -(1 << 63)
SQLITE_INT64_MAX = (1 << 63) - 1
# 会计入用量的推理端点白名单。控制面/查询类端点（/v1/models、/v1/me、
# /v1/usage 等）不是推理请求，不写入 usage_events，也不计入请求数与缓存覆盖率。
INFERENCE_ENDPOINTS = frozenset((
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/messages",
    "/v1/responses",
    "/v1/embeddings",
    "/v1/rerank",
    "/v1/moderations",
    "/v1/images/generations",
    "/v1/images/edits",
    "/v1/audio/transcriptions",
    "/v1/audio/translations",
    "/v1/audio/speech",
    "/v1/videos/generations",
))


def normalize_endpoint(endpoint):
    """把代理路径归一为不带查询串、解码后的绝对路径。"""
    raw = str(endpoint or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlsplit(raw)
    path = parsed.path if (parsed.scheme or parsed.netloc) else raw.split("?", 1)[0].split("#", 1)[0]
    for _ in range(3):
        decoded = urllib.parse.unquote(path)
        if decoded == path:
            break
        path = decoded
    path = path.rstrip("/") or "/"
    return path


def is_inference_endpoint(endpoint):
    """判断端点是否属于推理请求（只对非空端点有意义）。"""
    return normalize_endpoint(endpoint) in INFERENCE_ENDPOINTS
TOKEN_FIELDS = (
    "prompt_tokens", "completion_tokens", "total_tokens",
    "cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
)


def _optional_int(value):
    if value is None or value == "":
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if SQLITE_INT64_MIN <= number <= SQLITE_INT64_MAX else None


def valid_token_numbers(row):
    """拒绝会产生负配额或 SQLite 整数溢出的来源 Token 数值。

    无法解析的可选指标仍沿用原有的 ``None``（未采集）语义；但能够解析为
    负整数或 int64 外整数的字段必须整行拒绝，避免事件与旧配额走出两套结果。
    """
    parsed = {}
    for field in TOKEN_FIELDS:
        value = row.get(field)
        if value in (None, ""):
            continue
        try:
            number = int(value)
        except (TypeError, ValueError, OverflowError):
            continue
        if number < 0 or number > SQLITE_INT64_MAX:
            return False
        parsed[field] = number
    if "total_tokens" not in parsed and row.get("total_tokens") in (None, ""):
        if "prompt_tokens" in parsed and "completion_tokens" in parsed:
            if parsed["prompt_tokens"] + parsed["completion_tokens"] > SQLITE_INT64_MAX:
                return False
    return True


def derived_integers_fit(row, request_count, standard_tokens=None):
    """校验事件日汇总会执行的整数乘积，避免合法单字段在存储时溢出。"""
    if request_count < 1 or request_count > SQLITE_INT64_MAX:
        return False
    for field in TOKEN_FIELDS:
        value = _optional_int(row.get(field))
        if value is not None and (value < 0 or value > SQLITE_INT64_MAX // request_count):
            return False
    if standard_tokens is not None:
        if standard_tokens < 0 or standard_tokens > SQLITE_INT64_MAX // request_count:
            return False
    retry_count = _optional_int(row.get("retry_count"))
    if retry_count is not None:
        product = retry_count * request_count
        if product < SQLITE_INT64_MIN or product > SQLITE_INT64_MAX:
            return False
    return True


def _optional_float(value):
    if value is None or value == "":
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _text(value):
    return "" if value is None else str(value)


def business_day(at):
    """把 Unix 时间戳映射为统一业务日（UTC+8），与周期/legacy 日界保持一致。"""
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(float(at) + UTC8_OFFSET_SECONDS))
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def business_month(at):
    day = business_day(at)
    return day[:7] if day else ""


def day_from_iso(iso):
    """从网关 iso 文本推导 UTC+8 业务日；带偏移时换算，非法/歧义返回空串。"""
    text = str(iso or "").strip()
    if len(text) < 10 or text[4] != "-" or text[7] != "-":
        return ""
    try:
        datetime.date(int(text[:4]), int(text[5:7]), int(text[8:10]))
    except (TypeError, ValueError, OverflowError):
        return ""
    if len(text) == 10:
        return text[:10]
    normalized = text.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(normalized)
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        # 网关本地时间默认按门户业务时区 UTC+8 解释。
        return text[:10]
    return business_day(parsed.timestamp())


def normalize_event(row, source, source_event_key, user_id, weight_resolver, gateway_id=0):
    """把来源记录规范化为 ``usage_events`` 行；无效时间/Token 返回 ``None``。"""
    at = _optional_float(row.get("at"))
    if at is None or not valid_token_numbers(row):
        return None
    day = business_day(at)
    if not day:
        return None

    served_model = str(row.get("model") or "unknown")
    fallback_present = "fallback_from" in row
    fallback_from = row.get("fallback_from") if fallback_present else None
    if fallback_from is not None:
        fallback_from = str(fallback_from)
    requested_model = fallback_from or ""

    prompt_tokens = _optional_int(row.get("prompt_tokens"))
    completion_tokens = _optional_int(row.get("completion_tokens"))
    total_tokens = _optional_int(row.get("total_tokens"))
    if total_tokens is None and prompt_tokens is not None and completion_tokens is not None:
        total_tokens = prompt_tokens + completion_tokens
    if total_tokens is not None and total_tokens > SQLITE_INT64_MAX:
        return None

    try:
        request_count = max(1, int(row.get("n") or 1))
    except (TypeError, ValueError, OverflowError):
        request_count = 1
    if request_count > SQLITE_INT64_MAX:
        return None

    standard_tokens = 0
    if total_tokens is not None:
        standard_tokens = total_tokens
        if weight_resolver is not None:
            try:
                resolved = weight_resolver(served_model, at)
                if isinstance(resolved, dict):
                    rates = resolved.get("rates")
                    if isinstance(rates, dict):
                        multiplier = resolved.get("multiplier", 1.0)
                        if prompt_tokens is None and completion_tokens is None:
                            fallback = float(resolved.get("fallback") or 0.0)
                            weighted = int(round(total_tokens * max(0.0, fallback)))
                        else:
                            cache_read = _optional_int(row.get("cache_read_tokens")) or 0
                            weighted = credit_rates.compute_standard_tokens(
                                served_model, prompt_tokens or 0, completion_tokens or 0,
                                cache_read, multiplier)
                        if weighted is not None and 0 <= weighted <= SQLITE_INT64_MAX:
                            standard_tokens = weighted
                    else:
                        fallback = float(resolved.get("fallback") or 0.0)
                        weighted = int(round(total_tokens * max(0.0, fallback)))
                        if 0 <= weighted <= SQLITE_INT64_MAX:
                            standard_tokens = weighted
                else:
                    weight = float(resolved)
                    if not math.isfinite(weight) or weight < 0:
                        standard_tokens = total_tokens
                    else:
                        weighted = int(round(total_tokens * weight))
                        if 0 <= weighted <= SQLITE_INT64_MAX:
                            standard_tokens = weighted
            except (OverflowError, ValueError, TypeError):
                # 权重数值本身非法（如溢出/非有限值）时按未加权原值回退，与历史无效权重语义一致
                standard_tokens = total_tokens
            except Exception:
                standard_tokens = min(total_tokens, max(0, int(round(total_tokens * 0.003186))))
    if not derived_integers_fit(row, request_count, standard_tokens):
        return None

    return {
        "gateway_id": int(gateway_id or 0),
        "source": source,
        "source_event_key": source_event_key,
        "event_hash": event_fingerprint(row),
        "user_id": user_id,
        "caller_key_id": _text(row.get("caller_key_id") or row.get("key")
                               or row.get("gateway_key_id")),
        "requested_model": requested_model,
        "requested_model_known": int(bool(requested_model)),
        "served_model": served_model,
        "fallback_from": fallback_from,
        "fallback_known": int(fallback_present),
        "outcome": _text(row.get("outcome")),
        "status": _optional_int(row.get("status")),
        "error_type": _text(row.get("error_type")),
        "endpoint": _text(row.get("endpoint")),
        "session_id": _text(row.get("session_id")),
        "at": at,
        "day": day,
        "request_count": request_count,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "standard_tokens": standard_tokens,
        "cache_read_tokens": _optional_int(row.get("cache_read_tokens")),
        "cache_write_tokens": _optional_int(row.get("cache_write_tokens")),
        "reasoning_tokens": _optional_int(row.get("reasoning_tokens")),
        "credit": _optional_float(row.get("credit")),
        "cost_cny": _optional_float(row.get("cost_cny")),
        "elapsed_ms": _optional_float(row.get("elapsed_ms")),
        "ttft_ms": _optional_float(row.get("ttft_ms")),
        "retry_count": _optional_int(row.get("retry_count")),
        "created_at": time.time(),
    }


def stored_standard_tokens(store, identities):
    """按事件身份读取已提交标准 Token；无对应事件时不在映射中返回。"""
    unique = []
    seen = set()
    for gateway_id, source, source_event_key in identities:
        identity = (int(gateway_id or 0), source, source_event_key)
        if identity not in seen:
            seen.add(identity)
            unique.append(identity)
    stored = {}
    for start in range(0, len(unique), 200):
        chunk = unique[start:start + 200]
        clauses = " OR ".join(
            "(gateway_id = ? AND source = ? AND source_event_key = ?)" for _ in chunk)
        args = [value for identity in chunk for value in identity]
        for row in store.query(
                "SELECT gateway_id, source, source_event_key, standard_tokens "
                "FROM usage_events WHERE " + clauses, args):
            identity = (int(row["gateway_id"]), row["source"], row["source_event_key"])
            stored[identity] = int(row["standard_tokens"])
    return stored


def preserve_stored_standard_tokens(store, events):
    """仅为内容未变化的已入库身份保留标准 Token 快照。

    文件截断或 SQLite 替换可能复用来源身份但改变事件内容；此时旧权重快照
    不再有效，必须按新内容重新计算，事件与旧配额也使用同一组保留映射。
    """
    unique = []
    seen = set()
    for event in events:
        identity = (int(event.get("gateway_id") or 0), event["source"],
                    event["source_event_key"])
        if identity not in seen:
            seen.add(identity)
            unique.append(identity)
    stored = {}
    for start in range(0, len(unique), 200):
        chunk = unique[start:start + 200]
        clauses = " OR ".join(
            "(gateway_id = ? AND source = ? AND source_event_key = ?)" for _ in chunk)
        args = [value for identity in chunk for value in identity]
        for row in store.query(
                "SELECT gateway_id, source, source_event_key, standard_tokens, event_hash "
                "FROM usage_events WHERE " + clauses, args):
            identity = (int(row["gateway_id"]), row["source"], row["source_event_key"])
            stored[identity] = (int(row["standard_tokens"]), row["event_hash"] or "")

    preserved = {}
    for event in events:
        identity = (int(event.get("gateway_id") or 0), event["source"],
                    event["source_event_key"])
        snapshot = stored.get(identity)
        if snapshot is None:
            continue
        standard, old_hash = snapshot
        # 很旧的事件可能没有指纹，保留其历史兼容行为；有指纹时必须内容一致。
        if old_hash and old_hash != (event.get("event_hash") or ""):
            continue
        event["standard_tokens"] = standard
        preserved[identity] = standard
    return preserved


def event_fingerprint(row):
    payload = json.dumps(row, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def key_user_map(store):
    """返回网关 Key 到用户 ID 的映射，并兼容旧 ``users.key_id``。"""
    mapping = {}
    for row in store.query("SELECT gateway_key_id, user_id FROM api_keys"):
        key_id = row["gateway_key_id"]
        if key_id:
            mapping[str(key_id)] = int(row["user_id"])
    for row in store.query("SELECT key_id, id FROM users"):
        key_id = row["key_id"]
        if key_id:
            mapping.setdefault(str(key_id), int(row["id"]))
    return mapping
