"""门户配置：JSON 文件 + 环境变量，缺失项按内置默认值补齐。

设计取舍
--------
* 只依赖标准库（与仓库「纯 Python 标准库 / Python 3.9」的口径一致）。
* 密码、SMTP 口令这类机密优先从环境变量读取；配置文件里的明文仅作兼容回退，
  并在加载时记录 WARN。这样配置文件可以进版本库、可以贴进 issue。
* 相对路径一律相对**配置文件所在目录**解析，从任何工作目录启动结果一致。
"""

import copy
import ipaddress
import json
import logging
import os
from urllib.parse import urlsplit

import wbportal.plans as plans

logger = logging.getLogger(__name__)

SECTION_NAMES = ("gateway", "smtp", "registration", "security", "quota", "models",
                 "usage", "bootstrap", "growth")
LIST_SECTIONS = {
    None: ("allowed_hosts", "trusted_proxies"),
    "registration": ("blocked_email_domains", "allowed_email_domains", "exempt_ips"),
}

DEFAULTS = {
    "site_name": "饕鬄API",
    "site_tagline": "一个 Key，连接你的模型工作流",
    "home_tagline": "",
    "models_public": False,
    "docs_url": "",
    "contact_info": "",
    # 默认只监听回环：由 Nginx / Caddy 反代对外，避免门户外裸奔。
    "listen_host": "127.0.0.1",
    "listen_port": 8090,
    # 反代后对外地址由请求头推导（见 security.public_origin）。这里只在
    # 需要强制固定一个对外域名时填写，例如 "https://api.example.com"。
    "public_url": "",
    # 为空表示不做主机名白名单；公网部署建议填 ["api.example.com"]。
    "allowed_hosts": [],
    # 只有来自这些地址的 X-Forwarded-* 才被采信，否则一律忽略。
    "trusted_proxies": ["127.0.0.1", "::1"],
    "gateway": {
        "base_url": "http://127.0.0.1:8788",
        "panel_password": "",
        "panel_password_env": "WB_PANEL_PASSWORD",
        "service_key_name": "portal-service（门户自动创建）",
        "realm": "",
        "timeout_seconds": 15,
        "verify_tls": True,
        # 只覆盖“展示给用户的网关 API 地址”，不影响站点 Origin / CSRF / Cookie。
        # 本机直连（门户 8090、网关 8788）时填 http://127.0.0.1:8788/v1；
        # 同域反代部署留空，地址会随访问域名自动推导。
        "public_base_url": "",
    },
    # 门户展示给用户的 API 前缀。反代把 <public>/v1/* 转到网关的 /v1/*。
    "public_gateway_path": "/v1",
    "database": "data/portal.db",
    "smtp": {
        "backend": "console",  # console | file | smtp
        "host": "",
        "port": 465,
        "tls": "ssl",  # ssl | starttls | none
        "username": "",
        "password": "",
        "password_env": "WB_PORTAL_SMTP_PASSWORD",
        "from_address": "",
        "from_name": "饕鬄API",
        "timeout_seconds": 20,
        # backend=file 时的落地目录（相对配置文件目录）
        "outbox_dir": "data/outbox",
    },
    "registration": {
        "enabled": True,
        # 邮箱验证码始终强制启用；设为 false 会在启动校验时被拒绝。
        "require_email_verification": True,
        # 同一 IP / 同一浏览器指纹在窗口期内最多开几个号
        "max_accounts_per_ip": 2,
        "max_accounts_per_fp": 2,
        "window_days": 30,
        # 0 = 不限；单位内部计量（1 积分 = 1000 内部单位）
        "default_monthly_tokens": 500000,
        "invite_code_required": False,
        "invite_code": "",
        "blocked_email_domains": [
            "mailinator.com", "guerrillamail.com", "10minutemail.com",
            "temp-mail.org", "yopmail.com", "sharklasers.com",
            "guerrillamailblock.com", "grr.la", "pokemail.net", "spam4.me",
            "maildrop.cc", "1secmail.com", "kzccv.com", "qiott.com",
            "wuuvo.com", "icznn.com", "mail.tm", "tempmail.com",
            "dispostable.com", "trashmail.com", "getnada.com",
            "niceground.shop", "ooynib.com", "olipii.com", "tempmail.plus",
            "tmailinator.com", "throwawaymail.com", "mailnesia.com", "anonbox.net",
            "spambox.us", "mohmal.com", "tempail.com", "fakeinbox.com",
        ],
        "allowed_email_domains": [],
        # 这些来源 IP 不受「每 IP 两个号」限制（例如公司出口、管理员自己）
        "exempt_ips": [],
    },
    "growth": {
        "invite_reward_enabled": False,
        "invite_reward_tokens": 300000,
        "invitee_reward_tokens": 200000,
        "invite_reward_expire_days": 30,
    },
    "security": {
        "password_min_length": 10,
        "session_ttl_hours": 168,
        "session_idle_minutes": 120,
        "cookie_secure": "auto",  # auto | always | never
        "admin_totp_required": False,
        # 仅显式开发部署可绕过 SMTP 检查；生产环境必须配置真实发信。
        "allow_console_otp": False,
        # 仅显式允许时才允许 tls=none 的 SMTP 带认证凭据。
        "allow_insecure_smtp": False,
        # 仅本地调试显式开启：允许 allowed_hosts/public_url 都为空时接受任意 Host。
        "allow_any_host": False,
        # 默认拒绝回环/私网出站目标；本地网关部署必须显式设为 true。
        "allow_private_targets": False,
        "login_max_per_minute": 5,
        "login_max_per_hour_per_email": 10,
        "register_max_per_hour_per_ip": 8,
        "code_ttl_minutes": 10,
        "code_max_attempts": 5,
        "code_resend_seconds": 60,
        "code_max_per_hour_per_email": 6,
        "api_max_per_minute": 240,
    },
    "quota": {
        "enforce": True,
        "sync_seconds": 60,
        # 每个用户 Key 的默认并发上限（0 = 不限）；网关在请求入口强制执行
        "default_concurrency": 2,
    },
    "models": {
        "sync_seconds": 600,
        # 打开后：被管理员隐藏的模型会同时写进用户 Key 的白名单，
        # 用户即使自己知道模型 ID 也调不到（显示与可调用口径一致）。
        "enforce_visibility": True,
        # 新从网关同步到的模型默认隐藏，必须管理员明确开放后才进广场；
        # 已存在模型的 visible 选择永远保留，不被同步覆盖。
        "new_models_visible": False,
        # 新模型默认档位也由管理员配置；已有模型的档位不会被同步覆盖。
        "new_models_tier": "free",
    },
    "usage": {
        # file = 直接读 usage/usage.jsonl（Python 网关，推荐）；
        # sqlite = 直接读 usage/ledger.sqlite3（Go 网关）；
        # http = 通过网关 /usage/recent 按 Key 拉取（跨机部署时用）。
        "source": "file",
        "usage_dir": "./usage",
        "usage_log": "usage.jsonl",
        "poll_seconds": 60,
    },
    "bootstrap": {
        "admin_email": "",
        "admin_password": "",
        "admin_password_env": "WB_ADMIN_PASSWORD",
    },
}


class ConfigError(Exception):
    pass


def _deep_merge(base, override):
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _as_int(value, name, minimum=0, maximum=None):
    if isinstance(value, bool):
        raise ConfigError("%s 必须是整数，当前是布尔值" % name)
    if isinstance(value, float) and not value.is_integer():
        raise ConfigError("%s 必须是整数，当前是 %r" % (name, value))
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ConfigError("%s 必须是整数，当前是 %r" % (name, value))
    if number < minimum:
        raise ConfigError("%s 不能小于 %d" % (name, minimum))
    if maximum is not None and number > maximum:
        raise ConfigError("%s 不能大于 %d" % (name, maximum))
    return number


def _as_bool(value, name):
    if not isinstance(value, bool):
        raise ConfigError("%s 必须是布尔值 true/false" % name)
    return value


def _as_str(value, name, max_length=None, allow_backslash=True):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ConfigError("%s 必须是字符串" % name)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ConfigError("%s 不能包含控制字符" % name)
    if not allow_backslash and "\\" in value:
        raise ConfigError("%s 不能包含反斜杠" % name)
    text = value.strip()
    if max_length is not None and len(text) > max_length:
        raise ConfigError("%s 长度不能超过 %d" % (name, max_length))
    return text


def _validate_http_url(value, name, allow_empty=True):
    text = _as_str(value, name, 500)
    if not text:
        if allow_empty:
            return ""
        raise ConfigError("%s 不能为空" % name)
    if any(ch.isspace() for ch in text):
        raise ConfigError("%s 不能包含空白字符" % name)
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        raise ConfigError("%s 不是合法 URL（端口必须是 1–65535 的数字）" % name)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ConfigError("%s 必须是完整的 http:// 或 https:// 地址" % name)
    if parsed.username or parsed.password:
        raise ConfigError("%s 不能包含用户名或密码" % name)
    if parsed.query or parsed.fragment:
        raise ConfigError("%s 不能包含查询参数或片段" % name)
    if not parsed.hostname:
        raise ConfigError("%s 缺少主机名" % name)
    # urlsplit(...).port 对空端口返回 None，因此必须单独检查 netloc 末尾的冒号。
    if parsed.netloc.endswith(":") or (port is not None and not 1 <= port <= 65535):
        raise ConfigError("%s 端口必须是 1–65535 的数字，且不能为空" % name)
    return text.rstrip("/")


def normalize_public_gateway_path(value):
    """配置与管理后台共用同一路径校验和规范化规则。"""
    path_value = _as_str(value, "public_gateway_path", 100, allow_backslash=False)
    if any(ch.isspace() for ch in path_value):
        raise ConfigError("public_gateway_path 不能包含空白字符")
    if not path_value.startswith("/") or "?" in path_value or "#" in path_value:
        raise ConfigError("public_gateway_path 必须是以 / 开头的路径")
    return "/" + path_value.strip("/")


def _resolve(path, base_dir):
    path = str(path or "").strip()
    if not path:
        return ""
    if os.path.isabs(path):
        return os.path.normpath(path)
    return os.path.normpath(os.path.join(base_dir, path))


def normalize_docs_url(value):
    """文档入口只允许空值或完整的 HTTP(S) URL。"""
    text = _as_str(value, "docs_url", 500)
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        valid = (parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)
                 and not any(char.isspace() for char in text)
                 and not parsed.username and not parsed.password)
    except ValueError:
        valid = False
    if not valid:
        raise ConfigError("docs_url 必须是完整的 http:// 或 https:// 地址")
    return text


def _secret(section, key, env_key, name):
    """环境变量优先，其次配置文件明文（回退时记录 WARN，不回显值）。"""
    env_name = str(section.get(env_key) or "").strip()
    if env_name:
        env_value = os.environ.get(env_name)
        if env_value:
            return env_value
    value = section.get(key) or ""
    if not isinstance(value, str):
        raise ConfigError("%s 必须是字符串" % name)
    if value.strip():
        logger.warning("配置项 %s 使用配置文件明文，建议改用环境变量 %s",
                       name, env_name or "<未配置环境变量名>")
        return value
    return ""


def _validate_list(raw, name):
    if not isinstance(raw, list):
        raise ConfigError("%s 必须是数组" % name)
    return raw


def _validate_config_shape(raw):
    if not isinstance(raw, dict):
        raise ConfigError("配置文件顶层必须是对象")
    for section in SECTION_NAMES:
        if section in raw and not isinstance(raw[section], dict):
            raise ConfigError("配置段 %s 必须是对象，不能是 null 或其它类型" % section)
    for key in LIST_SECTIONS[None]:
        if key in raw:
            _validate_list(raw[key], key)
    reg = raw.get("registration")
    if isinstance(reg, dict):
        for key in LIST_SECTIONS["registration"]:
            if key in reg:
                _validate_list(reg[key], "registration.%s" % key)


def load(path):
    """读取并校验配置，返回可直接使用的 dict。"""
    path = os.path.abspath(path)
    base_dir = os.path.dirname(path)
    try:
        with open(path, encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        raise ConfigError("找不到配置文件：%s" % path)
    except ValueError as exc:
        raise ConfigError("配置文件不是合法 JSON：%s" % exc)
    _validate_config_shape(raw)

    cfg = _deep_merge(DEFAULTS, raw)
    cfg["_config_path"] = path
    cfg["_config_dir"] = base_dir

    cfg["site_name"] = _as_str(cfg.get("site_name") or DEFAULTS["site_name"],
                               "site_name", 60, allow_backslash=False) or DEFAULTS["site_name"]
    cfg["site_tagline"] = _as_str(cfg.get("site_tagline") or "", "site_tagline", 120,
                                  allow_backslash=False)
    cfg["home_tagline"] = _as_str(cfg.get("home_tagline") or "", "home_tagline", 200)
    cfg["models_public"] = _as_bool(cfg.get("models_public", False), "models_public")
    cfg["docs_url"] = normalize_docs_url(cfg.get("docs_url"))
    cfg["contact_info"] = _as_str(cfg.get("contact_info") or "", "contact_info", 500)
    cfg["listen_host"] = _as_str(cfg.get("listen_host"), "listen_host", 255)
    if not cfg["listen_host"]:
        raise ConfigError("listen_host 不能为空")
    cfg["listen_port"] = _as_int(cfg.get("listen_port"), "listen_port", 1, 65535)
    cfg["public_url"] = _validate_http_url(cfg.get("public_url"), "public_url")

    allowed_hosts = _validate_list(cfg.get("allowed_hosts", []), "allowed_hosts")
    cfg["allowed_hosts"] = [str(h).strip().lower() for h in allowed_hosts if str(h).strip()]
    trusted_raw = _validate_list(cfg.get("trusted_proxies", []), "trusted_proxies")
    trusted = []
    for raw_item in trusted_raw:
        item = str(raw_item or "").strip()
        if not item:
            continue
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ConfigError("trusted_proxies 包含非法地址或网段：%s" % item)
        trusted.append(item)
    cfg["trusted_proxies"] = trusted
    cfg["public_gateway_path"] = normalize_public_gateway_path(
        cfg.get("public_gateway_path") or "/v1")

    gateway = cfg.setdefault("gateway", {})
    gateway["base_url"] = _validate_http_url(gateway.get("base_url"), "gateway.base_url",
                                             allow_empty=False)
    if not gateway["base_url"]:
        raise ConfigError("gateway.base_url 不能为空（例如 http://127.0.0.1:8788）")
    gateway["public_base_url"] = _validate_http_url(
        gateway.get("public_base_url"), "gateway.public_base_url")
    gateway["panel_password"] = _secret(gateway, "panel_password", "panel_password_env",
                                        "gateway.panel_password")
    gateway["timeout_seconds"] = _as_int(gateway.get("timeout_seconds"),
                                         "gateway.timeout_seconds", 1, 3600)
    gateway["verify_tls"] = _as_bool(gateway.get("verify_tls", True), "gateway.verify_tls")
    gateway["realm"] = str(gateway.get("realm") or "").strip().lower()
    if gateway["realm"] not in ("", "intl", "cn", "codearts"):
        raise ConfigError("gateway.realm 只能是 intl / cn / codearts 或留空")

    smtp = cfg.setdefault("smtp", {})
    smtp["backend"] = str(smtp.get("backend") or "console").strip().lower()
    if smtp["backend"] not in ("console", "file", "smtp"):
        raise ConfigError("smtp.backend 只能是 console / file / smtp")
    smtp["password"] = _secret(smtp, "password", "password_env", "smtp.password")
    smtp["host"] = _as_str(smtp.get("host") or "", "smtp.host", 255)
    smtp["username"] = _as_str(smtp.get("username") or "", "smtp.username", 255)
    smtp["port"] = _as_int(smtp.get("port"), "smtp.port", 1, 65535)
    smtp["timeout_seconds"] = _as_int(smtp.get("timeout_seconds"),
                                      "smtp.timeout_seconds", 1, 300)
    smtp["outbox_dir"] = _resolve(smtp.get("outbox_dir") or "data/outbox", base_dir)
    smtp["from_address"] = _as_str(smtp.get("from_address") or "", "smtp.from_address", 254)
    if smtp["from_address"]:
        import wbportal.security as security
        if not security.normalize_email(smtp["from_address"]):
            raise ConfigError("smtp.from_address 必须是有效邮箱地址")
    smtp["from_name"] = _as_str(smtp.get("from_name") or "", "smtp.from_name", 120,
                                allow_backslash=False)
    if smtp["backend"] == "smtp":
        missing = [name for name in ("host", "from_address")
                   if not str(smtp.get(name) or "").strip()]
        if missing:
            raise ConfigError("smtp.backend=smtp 时缺少：%s" % ", ".join(missing))
    smtp["tls"] = str(smtp.get("tls") or "ssl").strip().lower()
    if smtp["tls"] not in ("ssl", "starttls", "none"):
        raise ConfigError("smtp.tls 只能是 ssl / starttls / none")

    registration = cfg.setdefault("registration", {})
    for name in ("max_accounts_per_ip", "max_accounts_per_fp", "default_monthly_tokens"):
        registration[name] = _as_int(registration.get(name), "registration.%s" % name, 0)
    registration["window_days"] = _as_int(
        registration.get("window_days"), "registration.window_days", 1, 3650)
    registration["enabled"] = _as_bool(registration.get("enabled", True),
                                       "registration.enabled")
    registration["require_email_verification"] = _as_bool(
        registration.get("require_email_verification", True),
        "registration.require_email_verification")
    if registration["require_email_verification"] is not True:
        raise ConfigError(
            "registration.require_email_verification=false 不受支持：邮箱验证码始终强制启用")
    registration["invite_code_required"] = _as_bool(
        registration.get("invite_code_required", False), "registration.invite_code_required")
    registration["invite_code"] = _as_str(registration.get("invite_code") or "",
                                          "registration.invite_code", 200)
    if registration["invite_code_required"] and not registration["invite_code"]:
        raise ConfigError(
            "registration.invite_code_required=true 时必须填写 registration.invite_code")
    blocked = _validate_list(registration.get("blocked_email_domains", []),
                             "registration.blocked_email_domains")
    registration["blocked_email_domains"] = [
        str(d).strip().lower().lstrip("@").rstrip(".")
        for d in blocked if str(d).strip()
    ]
    allowed = _validate_list(registration.get("allowed_email_domains", []),
                             "registration.allowed_email_domains")
    registration["allowed_email_domains"] = [
        str(d).strip().lower().lstrip("@").rstrip(".")
        for d in allowed if str(d).strip()
    ]
    exempt_raw = _validate_list(registration.get("exempt_ips", []), "registration.exempt_ips")
    exempt = []
    for item in exempt_raw:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ConfigError("registration.exempt_ips 包含非法 IP 或网段：%s" % text)
        exempt.append(str(network) if "/" in text else str(network.network_address))
    registration["exempt_ips"] = exempt

    growth = cfg.setdefault("growth", {})
    growth["invite_reward_enabled"] = _as_bool(growth.get("invite_reward_enabled", False),
                                               "growth.invite_reward_enabled")
    growth["invite_reward_tokens"] = _as_int(
        growth.get("invite_reward_tokens"), "growth.invite_reward_tokens", 0, 10 ** 15)
    growth["invitee_reward_tokens"] = _as_int(
        growth.get("invitee_reward_tokens"), "growth.invitee_reward_tokens", 0, 10 ** 15)
    growth["invite_reward_expire_days"] = _as_int(
        growth.get("invite_reward_expire_days", 30),
        "growth.invite_reward_expire_days", 1, 365)
    # 邀请奖励模块读取 growth 中的有效数量；关闭开关时不能留下可发放数量。
    if not growth["invite_reward_enabled"]:
        growth["invite_reward_tokens"] = 0
        growth["invitee_reward_tokens"] = 0
    cfg["invite_reward_enabled"] = growth["invite_reward_enabled"]
    cfg["invite_reward_tokens"] = growth["invite_reward_tokens"]
    cfg["invitee_reward_tokens"] = growth["invitee_reward_tokens"]
    cfg["invite_reward_expire_days"] = growth["invite_reward_expire_days"]

    security = cfg.setdefault("security", {})
    security["allow_console_otp"] = _as_bool(security.get("allow_console_otp", False),
                                             "security.allow_console_otp")
    security["allow_insecure_smtp"] = _as_bool(
        security.get("allow_insecure_smtp", False), "security.allow_insecure_smtp")
    security["allow_any_host"] = _as_bool(
        security.get("allow_any_host", False), "security.allow_any_host")
    security["allow_private_targets"] = _as_bool(
        security.get("allow_private_targets", False), "security.allow_private_targets")
    security["admin_totp_required"] = _as_bool(
        security.get("admin_totp_required", False), "security.admin_totp_required")
    for name in ("password_min_length", "session_ttl_hours", "session_idle_minutes",
                 "login_max_per_minute", "login_max_per_hour_per_email",
                 "register_max_per_hour_per_ip", "code_ttl_minutes", "code_max_attempts",
                 "code_resend_seconds", "code_max_per_hour_per_email",
                 "api_max_per_minute"):
        security[name] = _as_int(security.get(name), "security.%s" % name, 1)
    if security["password_min_length"] < 8:
        raise ConfigError("security.password_min_length 不能小于 8")
    if security["cookie_secure"] not in ("auto", "always", "never"):
        raise ConfigError("security.cookie_secure 只能是 auto / always / never")
    if (smtp["tls"] == "none" and (smtp["username"] or smtp["password"])
            and security.get("allow_insecure_smtp") is not True):
        raise ConfigError(
            "smtp.tls=none 且配置了认证凭据会明文传输密码；请改用 ssl/starttls，"
            "或仅在受信内网显式设置 security.allow_insecure_smtp=true")
    # 部署配置中的默认网关同样是出站目标：解析 DNS 并拒绝回环/私网/链路本地/
    # 元数据/保留地址，本地网关部署必须显式开启 allow_private_targets。
    import wbportal.security as security_module
    try:
        parsed_gateway = urlsplit(gateway["base_url"])
        security_module.validate_outbound_host(
            parsed_gateway.hostname,
            allow_private=security["allow_private_targets"] is True)
    except ValueError as exc:
        raise ConfigError("gateway.base_url %s" % exc)

    cfg["quota"]["enforce"] = _as_bool(cfg["quota"].get("enforce", True), "quota.enforce")
    cfg["quota"]["sync_seconds"] = max(15, _as_int(cfg["quota"].get("sync_seconds"),
                                                   "quota.sync_seconds", 15))
    cfg["quota"]["default_concurrency"] = _as_int(
        cfg["quota"].get("default_concurrency"), "quota.default_concurrency", 0)
    cfg["models"]["enforce_visibility"] = _as_bool(
        cfg["models"].get("enforce_visibility", True), "models.enforce_visibility")
    cfg["models"]["new_models_visible"] = _as_bool(
        cfg["models"].get("new_models_visible", False), "models.new_models_visible")
    cfg["models"]["new_models_tier"] = plans.normalize_plan_id(
        cfg["models"].get("new_models_tier"))
    if cfg["models"]["new_models_tier"] not in plans.PLAN_ORDER:
        raise ConfigError("models.new_models_tier 只能是 free / plus / pro / ultra")
    cfg["models"]["sync_seconds"] = max(60, _as_int(cfg["models"].get("sync_seconds"),
                                                    "models.sync_seconds", 60))

    usage = cfg.setdefault("usage", {})
    usage["source"] = str(usage.get("source") or "file").strip().lower()
    if usage["source"] not in ("file", "http", "sqlite", "portal"):
        raise ConfigError("usage.source 只能是 file / http / sqlite / portal")
    # portal = 门户代理 /v1 自行计量（不读网关账本；/v1/* 由门户转发到启用网关）
    usage["usage_dir"] = _resolve(usage.get("usage_dir") or "./usage", base_dir)
    usage["usage_log"] = str(usage.get("usage_log") or "usage.jsonl")
    usage["poll_seconds"] = max(15, _as_int(usage.get("poll_seconds"),
                                            "usage.poll_seconds", 15))

    cfg["database"] = _resolve(cfg.get("database") or "data/portal.db", base_dir)

    bootstrap = cfg.setdefault("bootstrap", {})
    bootstrap["admin_email"] = _as_str(bootstrap.get("admin_email") or "",
                                       "bootstrap.admin_email", 254).lower()
    if bootstrap["admin_email"]:
        import wbportal.security as security_mod
        if not security_mod.normalize_email(bootstrap["admin_email"]):
            raise ConfigError("bootstrap.admin_email 必须是有效邮箱地址")
    bootstrap["admin_password"] = _secret(bootstrap, "admin_password",
                                          "admin_password_env", "bootstrap.admin_password")
    if bootstrap["admin_password"]:
        import wbportal.security as security_mod
        problem = security_mod.password_problem(
            bootstrap["admin_password"], bootstrap["admin_email"] or "admin@portal.local", 8)
        if problem:
            raise ConfigError("bootstrap.admin_password 强度不足：%s" % problem)
    problem = host_guard_problem(cfg, raw=raw)
    if problem:
        raise ConfigError(problem)
    return cfg


def _is_loopback_host(host):
    text = str(host or "").strip().lower()
    if text in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _is_loopback_proxy(value):
    text = str(value or "").strip().lower()
    if text in ("localhost",):
        return True
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return network.network_address.is_loopback and network.prefixlen in (
        8 if network.version == 4 else 128, 32 if network.version == 4 else 128)


def host_guard_problem(cfg, raw=None):
    """生产/反代部署下 Host/Origin 校验不得 fail-open。"""
    security = cfg.get("security") or {}
    if security.get("allow_any_host") is True:
        return ""
    if cfg.get("allowed_hosts") or str(cfg.get("public_url") or "").strip():
        return ""
    listen_host = str(cfg.get("listen_host") or "")
    proxies = cfg.get("trusted_proxies") or []
    exposed = (not _is_loopback_host(listen_host)
               or (raw is not None and "trusted_proxies" in raw)
               or any(not _is_loopback_proxy(item) for item in proxies))
    if not exposed:
        return ""
    return ("生产/反向代理部署必须配置 allowed_hosts 或 public_url，"
            "禁止 Host/Origin 校验 fail-open（仅本地调试可显式设置 "
            "security.allow_any_host=true）")


def public_config(cfg):
    """可以安全发给浏览器的配置子集（绝不含密钥、口令、内部地址）。"""
    security = cfg["security"]
    return {
        "site_name": cfg["site_name"],
        "site_tagline": cfg["site_tagline"],
        "home_tagline": cfg.get("home_tagline", ""),
        "models_public": bool(cfg.get("models_public", False)),
        "docs_url": cfg.get("docs_url", ""),
        "contact_info": cfg.get("contact_info", ""),
        "registration_enabled": bool(cfg["registration"]["enabled"]),
        "require_email_verification": bool(
            cfg["registration"].get("require_email_verification", True)),
        "invite_code_required": bool(cfg["registration"]["invite_code_required"]),
        "password_min_length": security["password_min_length"],
        "admin_totp_required": bool(security["admin_totp_required"]),
        "gateway_path": cfg["public_gateway_path"],
        "default_monthly_tokens": cfg["registration"]["default_monthly_tokens"],
        "quota_sync_seconds": cfg["quota"]["sync_seconds"],
        "usage_poll_seconds": cfg["usage"]["poll_seconds"],
        "models_sync_seconds": cfg["models"]["sync_seconds"],
    }
