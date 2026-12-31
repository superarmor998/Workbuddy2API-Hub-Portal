"""网关管理面复用的payload校验与连通性检测 helpers。"""

from copy import deepcopy
import json
import os
import re
from urllib.parse import quote, quote_plus, urlsplit

from wbportal import security
from wbportal.gateway import GatewayClient, gateway_verify_tls


_FIELDS = (
    "name", "base_url", "public_base_url", "panel_password", "realm",
    "weight", "usage_dir", "enabled", "verify_tls", "sort",
)
_DEFAULTS = {
    "public_base_url": "",
    "panel_password": "",
    "realm": "",
    "weight": 1,
    "usage_dir": "",
    "enabled": True,
    "verify_tls": True,
    "sort": 0,
}
_REALMS = ("", "intl", "cn", "codearts")
_SENSITIVE_TOKENS = {
    "password", "passwd", "secret", "token", "credential", "credentials",
    "authorization", "cookie", "cookies",
}


_MAX_URL_LENGTH = 2048


def sanitize_gateway_url(value):
    """移除 URL 中的凭证、查询参数与片段，用于公开视图与审计详情。"""
    if value is None:
        return ""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    netloc = host + (":%d" % port if port else "")
    return "%s://%s%s" % (parsed.scheme, netloc, parsed.path or "")


def _http_url(value, field, allow_empty=False, allow_private=False):
    if not isinstance(value, str):
        raise ValueError("%s 必须是字符串" % field)
    value = value.strip()
    if allow_empty and not value:
        return ""
    if not value or any(char.isspace() for char in value):
        raise ValueError("%s 必须是有效的 HTTP/HTTPS URL" % field)
    if len(value) > _MAX_URL_LENGTH:
        raise ValueError("%s 长度不能超过 %d" % (field, _MAX_URL_LENGTH))
    if "?" in value or "#" in value:
        raise ValueError("%s 不能包含查询参数或片段" % field)
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError:
        raise ValueError("%s 必须是有效的 HTTP/HTTPS URL" % field)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("%s 必须是有效的 HTTP/HTTPS URL" % field)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("%s 不能包含用户名或密码等认证信息" % field)
    if parsed.query or parsed.fragment:
        raise ValueError("%s 不能包含查询参数或片段" % field)
    try:
        security.validate_outbound_host(parsed.hostname, allow_private=allow_private)
    except ValueError as exc:
        raise ValueError("%s %s" % (field, exc))
    return value


def normalize_usage_dir(value, base_dir=None):
    """统一 usage_dir 归一化（大小写/符号链接/相对路径），供比较与保存共用。"""
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if base_dir and not os.path.isabs(text):
        text = os.path.join(base_dir, text)
    return os.path.normcase(os.path.realpath(os.path.abspath(text)))


def _validate_field(field, value, base_dir=None, allow_private=False):
    if field == "name":
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 60:
            raise ValueError("name 长度必须为 1–60")
        return value.strip()
    if field == "base_url":
        return _http_url(value, field, allow_private=allow_private).rstrip("/")
    if field == "public_base_url":
        return _http_url(value, field, allow_empty=True, allow_private=allow_private)
    if field == "panel_password":
        if not isinstance(value, str):
            raise ValueError("panel_password 必须是字符串")
        return value
    if field == "realm":
        if not isinstance(value, str) or value not in _REALMS:
            raise ValueError("realm 取值不正确")
        return value
    if field == "weight":
        if type(value) is not int or not 1 <= value <= 1000:
            raise ValueError("weight 必须是 1 到 1000 的整数")
        return value
    if field == "usage_dir":
        if not isinstance(value, str):
            raise ValueError("usage_dir 必须是字符串")
        return normalize_usage_dir(value, base_dir)
    if field == "enabled":
        if not isinstance(value, bool):
            raise ValueError("enabled 必须是布尔值")
        return value
    if field == "verify_tls":
        if not isinstance(value, bool):
            raise ValueError("verify_tls 必须是布尔值")
        return value
    if type(value) is not int:
        raise ValueError("sort 必须是整数")
    return value


def normalize_gateway_payload(payload, partial=False, current=None, base_dir=None,
                              allow_private=False):
    """校验网关管理字段并返回干净字典，不写数据库。

    部分更新只返回提交的字段；空 ``panel_password`` 回退到 ``current`` 的值，
    若当前值也为空则省略。完整更新必须提供名称和地址，可选字段优先取提交值，
    其次取 ``current``，最后使用默认值；空口令同样遵循回退规则。
    相对 ``usage_dir`` 以 ``base_dir`` 为基准，未提供时保持进程 CWD 行为。
    ``allow_private`` 为 False 时拒绝回环/私网地址；链路本地、组播、未指定与
    保留地址始终拒绝。
    """
    if not isinstance(payload, dict):
        raise ValueError("网关配置必须是对象")
    if current is not None and not isinstance(current, dict):
        raise ValueError("当前网关配置必须是对象")
    unknown = set(payload) - set(_FIELDS)
    if unknown:
        raise ValueError("未知网关字段：%s" % ", ".join(sorted(unknown)))
    if not partial:
        for field in ("name", "base_url"):
            if field not in payload:
                raise ValueError("%s 为必填字段" % field)

    clean = {}
    for field in _FIELDS:
        if field in payload:
            value = payload[field]
        elif partial:
            continue
        elif current is not None and field in current:
            value = current[field]
        elif field in _DEFAULTS:
            value = _DEFAULTS[field]
        else:
            continue
        if field == "panel_password" and value == "":
            value = (current or {}).get("panel_password", "")
            if value == "":
                continue
        clean[field] = _validate_field(field, value, base_dir=base_dir,
                                       allow_private=allow_private)
    return clean


def _is_sensitive_health_field(name):
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name or ""))
    tokens = [part for part in re.split(r"[^a-z0-9]+", text.lower()) if part]
    return any(token in _SENSITIVE_TOKENS for token in tokens) or (
        bool(tokens) and tokens[-1] == "key")


def _sanitize_health(value):
    if isinstance(value, dict):
        return {
            key: "[redacted]" if _is_sensitive_health_field(key) else _sanitize_health(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_health(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_health(item) for item in value)
    return value


_SENSITIVE_FIELD_NAMES = (
    r"panel[_-]?password|password|passwd|token|access[_-]?token|refresh[_-]?token|"
    r"secret|client[_-]?secret|api[_-]?key|authorization|cookie"
)
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"(?is)([\"']?(?:" + _SENSITIVE_FIELD_NAMES + r")[\"']?\s*[:=]\s*)"
    r"(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|(?:(?:bearer|basic)\s+)?[^\s,;&]+)"
)
_URL_RE = re.compile(r"(?i)https?://[^\s<>\"']+")
_URL_USERINFO_RE = re.compile(r"(?i)^(https?://)[^/@\s]+@")
_URL_SECRET_RE = re.compile(
    r"(?i)([?&#](?:" + _SENSITIVE_FIELD_NAMES + r")=)[^&#\s]*"
)


def _mask_assignment(match):
    prefix, value = match.groups()
    if len(value) >= 2 and value[0] in ("\"", "'") and value[-1] == value[0]:
        return prefix + value[0] + "***" + value[0]
    return prefix + "***"


def _mask_url(match):
    url = _URL_USERINFO_RE.sub(r"\1***@", match.group(0))
    return _URL_SECRET_RE.sub(r"\1***", url)


def redact_gateway_error(message, secrets=None):
    """递归脱敏网关异常文本、已知口令、敏感字段和 URL 片段。"""
    if secrets is None:
        secret_values = []
    elif isinstance(secrets, str):
        secret_values = [secrets]
    else:
        secret_values = list(secrets)
    variants = set()
    for secret in secret_values:
        if not isinstance(secret, str) or not secret:
            continue
        variants.update((secret, quote(secret, safe=""), quote_plus(secret)))
        try:
            variants.add(json.dumps(secret, ensure_ascii=False)[1:-1])
            ascii_escaped = json.dumps(secret, ensure_ascii=True)[1:-1]
            variants.add(ascii_escaped)
            variants.add(re.sub(
                r"\\u[0-9a-fA-F]{4}",
                lambda match: match.group(0).upper(), ascii_escaped))
        except (TypeError, ValueError):
            pass
        try:
            import html
            variants.add(html.escape(secret))
            variants.add(html.escape(secret, quote=True))
        except Exception:
            pass
    ordered_secrets = sorted(variants, key=len, reverse=True)
    short_secret_patterns = []
    for secret in ordered_secrets:
        if len(secret) < 4:
            short_secret_patterns.append(re.compile(
                r"(?<![A-Za-z0-9_./\\-])%s(?![A-Za-z0-9_./\\-])" % re.escape(secret)))

    def redact_string(value):
        for secret in ordered_secrets:
            if len(secret) < 4:
                continue
            value = value.replace(secret, "***")
        for pattern in short_secret_patterns:
            value = pattern.sub("***", value)
        value = _SENSITIVE_ASSIGNMENT_RE.sub(_mask_assignment, value)
        value = _URL_RE.sub(_mask_url, value)
        # 多行响应正文整体折叠，避免仅首行被脱敏而泄露后续内容。
        value = re.sub(r"(?is)(\b(?:response|body|payload)\b\s*[:=]\s*).*$",
                       r"\1[redacted]", value)
        return value

    def redact(value):
        if isinstance(value, dict):
            return {
                key: "***" if _is_sensitive_health_field(key) else redact(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, tuple):
            return tuple(redact(item) for item in value)
        if isinstance(value, BaseException):
            return redact_string(str(value) or value.__class__.__name__)
        if isinstance(value, str):
            return redact_string(value)
        return value

    return redact(message)


def _redact_error(error, secrets):
    return redact_gateway_error(error, secrets)


def test_gateway_connection(cfg, gateway_row, log=None):
    """检测网关健康状态和 Key 列表；所有异常转为不含口令的错误结果。"""
    result = {"ok": False, "health": None, "key_count": 0, "error": ""}
    secrets = []
    if isinstance(cfg, dict) and isinstance(cfg.get("gateway"), dict):
        secrets.append(cfg["gateway"].get("panel_password"))
    if isinstance(gateway_row, dict):
        secrets.append(gateway_row.get("panel_password"))
    try:
        security_cfg = (cfg or {}).get("security") or {}
        parsed = urlsplit(str(gateway_row["base_url"]))
        security.validate_outbound_host(
            parsed.hostname, allow_private=bool(security_cfg.get("allow_private_targets", False)))
        client_cfg = deepcopy(cfg)
        gateway_cfg = client_cfg.setdefault("gateway", {})
        gateway_cfg.update({
            "base_url": gateway_row["base_url"],
            "panel_password": gateway_row["panel_password"],
            "realm": gateway_row.get("realm", gateway_cfg.get("realm", "")),
            "verify_tls": gateway_verify_tls(gateway_row),
        })
        gateway_cfg.setdefault("timeout_seconds", 15)
        gateway_cfg.setdefault("service_key_name", "")
        client = GatewayClient(client_cfg, store=None, log=log)
        result["health"] = _sanitize_health(client.health())
        result["key_count"] = len(client.list_keys())
        result["ok"] = True
    except Exception as exc:
        result["error"] = _redact_error(exc, secrets)
    return result
