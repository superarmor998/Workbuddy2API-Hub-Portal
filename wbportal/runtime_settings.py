"""运行时设置：管理员在网页里修改，存 SQLite，重启后仍然生效。

配置文件只负责“怎么启动”（监听地址、端口、数据库、用量目录）；
这里列出的参数都可以在管理后台修改，保存后立即生效。
"""

import copy
import ipaddress
import json
import re
import threading

from wbportal import config as config_module
from wbportal import plans, security

PREFIX = "runtime:"
_UPDATE_LOCK = threading.RLock()

SCHEMA = {
    "site_name": {"type": "str", "min": 1, "max": 60},
    "site_tagline": {"type": "str", "min": 0, "max": 120},

    "registration.enabled": {"type": "bool"},
    "registration.max_accounts_per_ip": {"type": "int", "min": 0, "max": 1000},
    "registration.max_accounts_per_fp": {"type": "int", "min": 0, "max": 1000},
    "registration.window_days": {"type": "int", "min": 1, "max": 3650},
    "registration.default_monthly_tokens": {"type": "int", "min": 0, "max": 10 ** 15},
    "registration.invite_code_required": {"type": "bool"},
    "registration.invite_code": {"type": "str", "min": 0, "max": 200},
    "registration.blocked_email_domains": {"type": "domain_list", "max": 500},
    "registration.allowed_email_domains": {"type": "domain_list", "max": 500},

    "invite_reward_enabled": {"type": "bool"},
    "invite_reward_tokens": {"type": "int", "min": 0, "max": 10 ** 15},
    "invitee_reward_tokens": {"type": "int", "min": 0, "max": 10 ** 15},
    "invite_reward_expire_days": {"type": "int", "min": 1, "max": 365},

    "security.password_min_length": {"type": "int", "min": 8, "max": 128},
    "security.session_ttl_hours": {"type": "int", "min": 1, "max": 24 * 30},
    "security.session_idle_minutes": {"type": "int", "min": 5, "max": 24 * 60},
    "security.login_max_per_minute": {"type": "int", "min": 1, "max": 1000},
    "security.login_max_per_hour_per_email": {"type": "int", "min": 1, "max": 10000},
    "security.register_max_per_hour_per_ip": {"type": "int", "min": 1, "max": 10000},
    "security.admin_totp_required": {"type": "bool"},

    "quota.enforce": {"type": "bool"},
    "quota.sync_seconds": {"type": "int", "min": 15, "max": 3600},
    "quota.default_concurrency": {"type": "int", "min": 0, "max": 1000},

    "models.sync_seconds": {"type": "int", "min": 60, "max": 86400},
    "models.enforce_visibility": {"type": "bool"},
    "models.new_models_visible": {"type": "bool"},
    "models.new_models_tier": {"type": "enum", "choices": list(plans.PLAN_ORDER)},

    "smtp.backend": {"type": "enum", "choices": ["console", "file", "smtp"]},
    "smtp.host": {"type": "str", "min": 0, "max": 255},
    "smtp.port": {"type": "int", "min": 1, "max": 65535},
    "smtp.tls": {"type": "enum", "choices": ["ssl", "starttls", "none"]},
    "smtp.username": {"type": "str", "min": 0, "max": 255},
    "smtp.password": {"type": "secret", "min": 0, "max": 1000},
    "smtp.from_address": {"type": "str", "min": 0, "max": 254},
    "smtp.from_name": {"type": "str", "min": 0, "max": 120},

    "gateway.base_url": {"type": "url", "min": 1, "max": 500},
    "gateway.panel_password": {"type": "secret", "min": 0, "max": 500},
    "gateway.realm": {"type": "enum", "choices": ["", "intl", "cn", "codearts"]},
    "public_gateway_path": {"type": "str", "min": 1, "max": 100},
}


class RuntimeSettingsError(Exception):
    pass


def _get(cfg, dotted):
    node = cfg
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _set(cfg, dotted, value):
    parts = dotted.split(".")
    node = cfg
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def _check_text(text, dotted):
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise RuntimeSettingsError("%s 不能包含控制字符" % dotted)


_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


def _validate_domain_list(dotted, value, maximum):
    if isinstance(value, str):
        raw_items = re.split(r"[\r\n,;，；]+", value)
    elif isinstance(value, (list, tuple)):
        raw_items = value
    else:
        raise RuntimeSettingsError("%s 必须是域名列表或换行/逗号分隔的字符串" % dotted)
    result = []
    seen = set()
    for raw in raw_items:
        if raw is None:
            continue
        item = str(raw).strip().lstrip("@").lower()
        if item.endswith("."):
            item = item[:-1]
        if not item:
            continue
        labels = item.split(".")
        is_ip = False
        try:
            ipaddress.ip_address(item)
            is_ip = True
        except ValueError:
            pass
        if (not (1 <= len(item) <= 253) or "." not in item or is_ip
                or any(len(lbl) < 1 or len(lbl) > 63 or not _DOMAIN_LABEL_RE.match(lbl)
                       for lbl in labels)):
            clean_item = "".join(ch for ch in item if 0x20 <= ord(ch) != 0x7F)[:64]
            raise RuntimeSettingsError("邮箱域名格式不正确：%s" % clean_item)
        if item not in seen:
            seen.add(item)
            result.append(item)
    if len(result) > maximum:
        raise RuntimeSettingsError("%s 域名数量超过上限（%d）" % (dotted, maximum))
    return result


def _validate(dotted, value):
    spec = SCHEMA[dotted]
    kind = spec["type"]
    if kind == "domain_list":
        return _validate_domain_list(dotted, value, spec.get("max", 500))
    if kind == "bool":
        if not isinstance(value, bool):
            raise RuntimeSettingsError("%s 必须是布尔值" % dotted)
        return value
    if kind == "int":
        if isinstance(value, bool):
            raise RuntimeSettingsError("%s 必须是整数" % dotted)
        if isinstance(value, float):
            if not value.is_integer():
                raise RuntimeSettingsError("%s 必须是整数" % dotted)
            number = int(value)
        elif isinstance(value, int):
            number = value
        elif isinstance(value, str):
            text = value.strip()
            if not text or not (text.isdigit() or (text.startswith("-") and text[1:].isdigit())):
                raise RuntimeSettingsError("%s 必须是整数" % dotted)
            number = int(text)
        else:
            raise RuntimeSettingsError("%s 必须是整数" % dotted)
        if number < spec["min"] or number > spec["max"]:
            raise RuntimeSettingsError("%s 超出允许范围（%d~%d）"
                                       % (dotted, spec["min"], spec["max"]))
        return number
    if kind == "enum":
        if not isinstance(value, str):
            raise RuntimeSettingsError("%s 取值不正确" % dotted)
        value = value.strip()
        if dotted == "models.new_models_tier":
            value = plans.normalize_plan_id(value)
        if value not in spec["choices"]:
            raise RuntimeSettingsError("%s 取值不正确" % dotted)
        return value
    if not isinstance(value, str):
        raise RuntimeSettingsError("%s 必须是字符串" % dotted)
    if kind != "secret":
        _check_text(value, dotted)
        if dotted in ("site_name", "site_tagline", "smtp.from_name") and "\\" in value:
            raise RuntimeSettingsError("%s 不能包含反斜杠" % dotted)
    else:
        _check_text(value, dotted)
    value = value if kind == "secret" else value.strip()
    if len(value) < spec.get("min", 0) or len(value) > spec.get("max", 1000):
        raise RuntimeSettingsError("%s 长度不正确" % dotted)
    if kind == "url":
        try:
            value = config_module._validate_http_url(value, dotted, allow_empty=False)
        except config_module.ConfigError as exc:
            raise RuntimeSettingsError(str(exc)) from exc
    if dotted == "smtp.from_address" and value and not security.normalize_email(value):
        raise RuntimeSettingsError("smtp.from_address 必须是有效邮箱")
    if dotted == "public_gateway_path":
        try:
            value = config_module.normalize_public_gateway_path(value)
        except config_module.ConfigError as exc:
            raise RuntimeSettingsError(str(exc)) from exc
    return value


def apply(cfg, store, defaults=None):
    """应用 DB 运行时设置；给定 defaults 时先重建部署基线。

    恢复旧快照必须使用该模式：快照缺失的键回退部署配置，而不是保留
    恢复前内存中的值。秘密键不在快照中，因此同样回退部署配置/环境值。
    """
    if defaults is not None:
        for dotted in SCHEMA:
            value = _get(defaults, dotted)
            if value is not None:
                _set(cfg, dotted, copy.deepcopy(value))
    for dotted in SCHEMA:
        raw = store.setting(PREFIX + dotted)
        if raw is None:
            continue
        try:
            value = json.loads(raw)
            _set(cfg, dotted, _validate(dotted, value))
        except (ValueError, RuntimeSettingsError):
            # 单条损坏不应阻止启动；保留配置文件里的值
            continue


def public_values(cfg):
    """返回给前端的数据；secret 只给“是否已设置”，绝不回显明文。"""
    out = {}
    for dotted, spec in SCHEMA.items():
        value = _get(cfg, dotted)
        if spec["type"] == "secret":
            out[dotted] = ""
            out[dotted + "__set"] = bool(value)
        else:
            out[dotted] = value
    return out


def _effective(cfg, clean, dotted):
    if dotted in clean:
        return clean[dotted]
    return _get(cfg, dotted)


def validate_cross_fields(cfg, clean):
    """依赖多条设置的联合校验；调用方必须持有 _UPDATE_LOCK。"""
    backend = _effective(cfg, clean, "smtp.backend")
    if ("smtp.backend" in clean and backend != "smtp"
            and _get(cfg, "security.allow_console_otp") is not True):
        raise RuntimeSettingsError(
            "邮箱 OTP 已启用，不能把 smtp.backend 切换为 %s；请配置 SMTP，"
            "或仅在显式开发部署中设置 security.allow_console_otp=true" % backend)
    effective_backend = backend
    host = _effective(cfg, clean, "smtp.host")
    sender = _effective(cfg, clean, "smtp.from_address")
    if effective_backend == "smtp" or (
            _get(cfg, "smtp.backend") == "smtp"
            and any(key in clean for key in ("smtp.host", "smtp.from_address"))):
        if not host or not sender:
            raise RuntimeSettingsError("使用 SMTP 后端时必须填写 SMTP 主机和发件人邮箱")
    if sender and not security.normalize_email(sender):
        raise RuntimeSettingsError("smtp.from_address 必须是有效邮箱")
    tls = _effective(cfg, clean, "smtp.tls")
    username = _effective(cfg, clean, "smtp.username")
    password = _effective(cfg, clean, "smtp.password")
    if (tls == "none" and any(key in clean for key in
                              ("smtp.tls", "smtp.username", "smtp.password", "smtp.backend"))
            and (username or password)
            and _get(cfg, "security.allow_insecure_smtp") is not True):
        raise RuntimeSettingsError(
            "smtp.tls=none 且配置了认证凭据会明文传输密码；请改用 ssl/starttls，"
            "或显式设置 security.allow_insecure_smtp=true")
    invite_required = _effective(cfg, clean, "registration.invite_code_required") is True
    invite_code = str(_effective(cfg, clean, "registration.invite_code") or "").strip()
    if invite_required and not invite_code:
        raise RuntimeSettingsError(
            "开启 registration.invite_code_required 时必须同时填写 registration.invite_code")
    # 邮箱域名黑白名单无额外联合约束：白名单非空时仅放行白名单域名，且黑名单优先拦截。
    return clean


def normalize_updates(cfg, updates):
    """校验设置更新，返回可提交的干净字典，不写数据库也不改内存。"""
    if not isinstance(updates, dict):
        raise RuntimeSettingsError("设置必须是对象")
    clean = {}
    for dotted, value in updates.items():
        if dotted not in SCHEMA:
            raise RuntimeSettingsError("未知设置：%s" % dotted)
        spec = SCHEMA[dotted]
        if spec["type"] == "secret":
            if value is None:
                # 显式 null 表示清空该秘密；空字符串仍表示“保持不变”。
                clean[dotted] = ""
                continue
            if value == "":
                continue
        clean[dotted] = _validate(dotted, value)
    return validate_cross_fields(cfg, clean)


def apply_values(cfg, clean):
    """把已校验的设置应用到内存配置。"""
    for dotted, value in clean.items():
        _set(cfg, dotted, value)


def update(cfg, store, updates, clean=None):
    """先持久化，提交成功后再改内存；任一步失败都不留下半更新状态。"""
    with _UPDATE_LOCK:
        if clean is None:
            clean = normalize_updates(cfg, updates)
        else:
            validate_cross_fields(cfg, clean)
        with store.transaction():
            for dotted, value in clean.items():
                store.set_setting(PREFIX + dotted, json.dumps(value, ensure_ascii=False))
        apply_values(cfg, clean)
    return clean
