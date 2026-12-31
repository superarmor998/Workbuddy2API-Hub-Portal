"""支付通道注册表：数据库配置、秘密只写、Provider 构建与旧配置兼容。"""

import ipaddress
import json
import logging
import os
import urllib.parse

import wbportal.security as security
from wbportal.payment_alipay import AlipayProvider
from wbportal.payment_zhiweipay import ZhiweiPayProvider


logger = logging.getLogger(__name__)

PROVIDERS = {
    "alipay": {"label": "支付宝直连", "supports_refund_api": True},
    "zhiweipay": {"label": "智维支付", "supports_refund_api": False},
}
SECRET_FIELDS = {
    "alipay": ("private_key_pem", "alipay_public_key_pem"),
    "zhiweipay": ("api_key", "previous_api_key"),
}
CONFIG_FIELDS = {
    "alipay": ("app_id", "seller_id", "gateway_url", "timeout_seconds"),
    "zhiweipay": ("base_url", "callback_url", "timeout_seconds"),
}


class ChannelError(ValueError):
    def __init__(self, message, code="invalid_channel", status=400):
        ValueError.__init__(self, message)
        self.message = str(message)
        self.code = code
        self.status = int(status)


def _json_dict(raw):
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        try:
            value = json.loads(raw or "{}")
        except (TypeError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def parse_row(row):
    """把数据库行解码为内部 dict（含秘密，仅服务端使用）。"""
    if row is None:
        return None
    item = dict(row)
    item["config"] = _json_dict(item.get("config_json"))
    item["secrets"] = _json_dict(item.get("secrets_json"))
    item["enabled"] = bool(item.get("enabled"))
    item["sort"] = int(item.get("sort") or 0)
    return item


def secrets_set(provider, secrets):
    return {field: bool(str((secrets or {}).get(field) or "").strip())
            for field in SECRET_FIELDS.get(provider, ())}


def channel_configured(channel):
    channel = parse_row(channel) if "config" not in (channel or {}) else channel
    if not isinstance(channel, dict):
        return False
    provider = str(channel.get("provider") or "")
    if provider not in PROVIDERS:
        return False
    config = _json_dict(channel.get("config")) if "config_json" in channel else _json_dict(channel.get("config"))
    secrets = _json_dict(channel.get("secrets")) if "secrets_json" in channel else _json_dict(channel.get("secrets"))
    if provider == "alipay":
        return all(str(config.get(field) or "").strip()
                   for field in ("app_id", "seller_id")) and all(
                       str(secrets.get(field) or "").strip()
                       for field in ("private_key_pem", "alipay_public_key_pem"))
    if provider == "zhiweipay":
        return bool(str(config.get("base_url") or "").strip()
                    and str(secrets.get("api_key") or "").strip())
    return False


def public_channel(row):
    """返回不含任何秘密明文的后台视图。"""
    channel = parse_row(row)
    if channel is None:
        return None
    provider = str(channel["provider"])
    config = dict(channel.get("config") or {})
    config.pop("private_key_pem", None)
    config.pop("alipay_public_key_pem", None)
    config.pop("api_key", None)
    config.pop("previous_api_key", None)
    meta = PROVIDERS.get(provider, {"label": provider, "supports_refund_api": False})
    return {
        "id": int(channel["id"]),
        "provider": provider,
        "provider_label": meta["label"],
        "name": channel.get("name") or meta["label"],
        "enabled": bool(channel.get("enabled")),
        "sort": int(channel.get("sort") or 0),
        "config": config,
        "secrets_set": secrets_set(provider, channel.get("secrets")),
        "configured": channel_configured(channel),
        "supports_refund_api": bool(meta["supports_refund_api"]),
        "created_at": channel.get("created_at"),
        "updated_at": channel.get("updated_at"),
    }


def list_channels(store, only_enabled=False):
    return [public_channel(row) for row in store.payment_channels(only_enabled=only_enabled)]


def available_channels(store):
    """启用且配置完整、可用于新订单的通道。"""
    result = []
    for row in store.payment_channels(only_enabled=True):
        channel = parse_row(row)
        if channel_configured(channel):
            item = public_channel(channel)
            item.pop("secrets_set", None)
            item.pop("config", None)
            result.append(item)
    return result


def _default_alipay_values(cfg):
    payment_cfg = (cfg or {}).get("payment") or {}
    config = {
        "app_id": str(payment_cfg.get("app_id") or os.environ.get("WB_ALIPAY_APP_ID") or "").strip(),
        "seller_id": str(payment_cfg.get("seller_id") or
                         os.environ.get("WB_ALIPAY_SELLER_ID") or "").strip(),
        "gateway_url": str(payment_cfg.get("gateway_url") or
                           os.environ.get("WB_ALIPAY_GATEWAY_URL") or
                           "https://openapi.alipay.com/gateway.do").strip(),
        "timeout_seconds": int(payment_cfg.get("timeout_seconds") or
                               os.environ.get("WB_ALIPAY_TIMEOUT_SECONDS") or 15),
    }
    secrets = {
        "private_key_pem": payment_cfg.get("private_key_pem") or
                           os.environ.get("WB_ALIPAY_PRIVATE_KEY") or "",
        "alipay_public_key_pem": payment_cfg.get("alipay_public_key_pem") or
                                 os.environ.get("WB_ALIPAY_PUBLIC_KEY") or "",
    }
    return config, secrets


def ensure_default_channels(cfg, store):
    """首次升级时补齐两条默认通道，保留旧 cfg/env 支付宝配置。"""
    if store.payment_channels():
        return
    config, secrets = _default_alipay_values(cfg)
    configured = all(str(secrets.get(field) or "").strip()
                     for field in ("private_key_pem", "alipay_public_key_pem")) and bool(
                         config.get("app_id") and config.get("seller_id"))
    store.create_payment_channel(
        "alipay", "支付宝直连", enabled=configured, sort=1,
        config=config, secrets={key: value for key, value in secrets.items() if value})
    store.create_payment_channel(
        "zhiweipay", "智维支付", enabled=False, sort=2,
        config={"base_url": "", "callback_url": "", "timeout_seconds": 15}, secrets={})


def _is_public_https_url(value):
    """离线校验公网 HTTPS 地址（不发起 DNS 请求），供回调地址/公开 origin 判定复用。"""
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    host = parsed.hostname.strip().lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local
                or ip.is_multicast or ip.is_unspecified)


def _validate_callback_url(value):
    """智维回调地址校验：HTTPS、无凭据、≤100 字节、非内网/本机地址。"""
    if not value.startswith("https://"):
        raise ChannelError("callback_url 必须以 https:// 开头")
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        raise ChannelError("callback_url 不是合法 URL")
    if not parsed.netloc or not parsed.hostname or parsed.username or parsed.password:
        raise ChannelError("callback_url 必须包含合法主机且不能携带用户名密码")
    if len(value.encode("utf-8")) > 100:
        raise ChannelError("callback_url 不能超过 100 字节")
    if not _is_public_https_url(value):
        raise ChannelError("callback_url 禁止指向内网、私网、回环或保留地址（含 localhost）")


def _clean_config(provider, config, current=None):
    if not isinstance(config, dict):
        raise ChannelError("通道配置必须是对象")
    allowed = set(CONFIG_FIELDS[provider])
    unknown = set(config) - allowed
    if unknown:
        raise ChannelError("不支持的通道配置字段：%s" % ", ".join(sorted(unknown)))
    merged = dict(current or {})
    for field, value in config.items():
        if field == "timeout_seconds":
            if isinstance(value, bool):
                raise ChannelError("timeout_seconds 必须是整数")
            try:
                timeout = int(value)
            except (TypeError, ValueError):
                raise ChannelError("timeout_seconds 必须是整数")
            if not 1 <= timeout <= 120:
                raise ChannelError("timeout_seconds 必须在 1 到 120 之间")
            merged[field] = timeout
            continue
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise ChannelError("%s 必须是字符串" % field)
        value = value.strip()
        if field == "callback_url" and value:
            _validate_callback_url(value)
            merged[field] = value
            continue
        if field in ("gateway_url", "base_url") and value:
            parsed = urllib.parse.urlsplit(value)
            if (parsed.scheme != "https" or not parsed.netloc or parsed.username
                    or parsed.password or parsed.query or parsed.fragment):
                raise ChannelError("%s 必须是规范的 HTTPS 地址" % field)
            try:
                security.validate_outbound_host(
                    parsed.hostname, allow_private=(field == "callback_url"))
            except ValueError as exc:
                raise ChannelError("%s %s" % (field, exc))
            if field == "base_url":
                value = value.rstrip("/")
            if field == "callback_url" and len(value.encode("utf-8")) > 100:
                raise ChannelError("callback_url 不能超过 100 字节")
        merged[field] = value
    if provider == "alipay":
        merged.setdefault("gateway_url", "https://openapi.alipay.com/gateway.do")
    if provider == "zhiweipay":
        merged.setdefault("base_url", "")
        merged.setdefault("callback_url", "")
    merged.setdefault("timeout_seconds", 15)
    return merged


def _clean_secrets(provider, incoming, current=None):
    """清理秘密字段；留空保持现状，显式 null 才清空已保存秘密。"""
    if incoming is None:
        incoming = {}
    if not isinstance(incoming, dict):
        raise ChannelError("通道秘密配置必须是对象")
    allowed = set(SECRET_FIELDS[provider])
    unknown = set(incoming) - allowed
    if unknown:
        raise ChannelError("不支持的秘密字段：%s" % ", ".join(sorted(unknown)))
    merged = dict(current or {})
    for field in allowed:
        if field not in incoming:
            continue
        value = incoming.get(field)
        if value is None:
            # 显式 null 表示清空离线值；空字符串仍表示保持不变（兼容旧调用）。
            merged.pop(field, None)
            continue
        if not isinstance(value, str):
            raise ChannelError("%s 必须是字符串" % field)
        if not value.strip():
            continue
        merged[field] = value.strip() if field in ("api_key", "previous_api_key") else value
    for stale in allowed:
        if not str(merged.get(stale) or "").strip():
            merged.pop(stale, None)
    return merged


def _validate_provider_values(provider, config, secrets):
    if provider == "alipay":
        if config.get("gateway_url"):
            parsed = urllib.parse.urlsplit(config["gateway_url"])
            if (parsed.scheme != "https" or not parsed.netloc or parsed.username
                    or parsed.password or parsed.query or parsed.fragment):
                raise ChannelError("gateway_url 必须是规范的 HTTPS 地址")
            try:
                security.validate_outbound_host(parsed.hostname, allow_private=False)
            except ValueError as exc:
                raise ChannelError("gateway_url %s" % exc)
        if channel_configured({"provider": "alipay", "config": config, "secrets": secrets}):
            try:
                AlipayProvider(
                    config.get("app_id"), config.get("seller_id"),
                    secrets.get("private_key_pem"), secrets.get("alipay_public_key_pem"),
                    gateway_url=config.get("gateway_url"),
                    timeout_seconds=int(config.get("timeout_seconds") or 15))
            except (TypeError, ValueError) as exc:
                raise ChannelError("支付宝通道配置无效：%s" % exc)
        return
    if provider == "zhiweipay":
        if channel_configured({"provider": "zhiweipay", "config": config, "secrets": secrets}):
            try:
                ZhiweiPayProvider(
                    config.get("base_url"), secrets.get("api_key"),
                    callback_url=config.get("callback_url") or "",
                    timeout_seconds=int(config.get("timeout_seconds") or 15))
            except (TypeError, ValueError) as exc:
                raise ChannelError("智维支付通道配置无效：%s" % exc)


def normalize_channel_payload(payload, current=None, partial=False):
    if not isinstance(payload, dict):
        raise ChannelError("通道配置必须是对象")
    allowed = {"provider", "name", "enabled", "sort", "config", "secrets", "clear_secrets"}
    unknown = set(payload) - allowed
    if unknown:
        raise ChannelError("未知通道字段：%s" % ", ".join(sorted(unknown)))
    current_parsed = parse_row(current) if current is not None else None
    if partial and current_parsed is None:
        raise ChannelError("通道不存在", code="channel_not_found", status=404)
    provider = str(payload.get("provider") or
                   (current_parsed or {}).get("provider") or "").strip().lower()
    if provider not in PROVIDERS:
        raise ChannelError("provider 只能是 alipay 或 zhiweipay")
    if current_parsed is not None and provider != current_parsed.get("provider"):
        raise ChannelError("通道类型创建后不可修改")
    clear_secrets = payload.get("clear_secrets")
    if clear_secrets is not None:
        if not isinstance(clear_secrets, list) or any(
                not isinstance(item, str) for item in clear_secrets):
            raise ChannelError("clear_secrets 必须是秘密字段名数组")
        allowed_secrets = set(SECRET_FIELDS[provider])
        unknown_secrets = set(clear_secrets) - allowed_secrets
        if unknown_secrets:
            raise ChannelError("不支持的秘密字段：%s" % ", ".join(sorted(unknown_secrets)))
    secrets_payload = payload.get("secrets")
    secrets_cleared = bool(clear_secrets) or (
        isinstance(secrets_payload, dict)
        and any(value is None for value in secrets_payload.values()))
    if partial:
        name = payload.get("name", current_parsed.get("name"))
        enabled = payload.get("enabled", current_parsed.get("enabled", True))
        sort = payload.get("sort", current_parsed.get("sort", 0))
        config_input = payload.get("config", current_parsed.get("config") or {})
        secrets_input = payload.get("secrets", {})
        config = _clean_config(provider, config_input, current_parsed.get("config"))
        base_secrets = dict(current_parsed.get("secrets") or {})
        for field in (clear_secrets or []):
            base_secrets.pop(field, None)
        secrets = _clean_secrets(provider, secrets_input, base_secrets)
    else:
        name = payload.get("name") or PROVIDERS[provider]["label"]
        enabled = payload.get("enabled", False)
        sort = payload.get("sort", 0)
        config = _clean_config(provider, payload.get("config") or {})
        secrets_input = dict(payload.get("secrets") or {})
        for field in (clear_secrets or []):
            secrets_input[field] = None
        secrets = _clean_secrets(provider, secrets_input, {})
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 60:
        raise ChannelError("通道名称长度必须为 1–60")
    if not isinstance(enabled, bool):
        raise ChannelError("enabled 必须是布尔值")
    if isinstance(sort, bool):
        raise ChannelError("sort 必须是整数")
    try:
        sort = int(sort)
    except (TypeError, ValueError):
        raise ChannelError("sort 必须是整数")
    # 清空秘密后若配置已不完整，自动禁用通道，避免继续对外展示。
    if secrets_cleared and not channel_configured(
            {"provider": provider, "config": config, "secrets": secrets}):
        enabled = False
    _validate_provider_values(provider, config, secrets)
    return {"provider": provider, "name": name.strip(), "enabled": enabled,
            "sort": sort, "config": config, "secrets": secrets}


def create_channel(store, payload):
    clean = normalize_channel_payload(payload, current=None, partial=False)
    return store.create_payment_channel(
        clean["provider"], clean["name"], enabled=clean["enabled"], sort=clean["sort"],
        config=clean["config"], secrets=clean["secrets"])


def update_channel(store, channel_id, payload):
    current = store.payment_channel(channel_id)
    if current is None:
        raise ChannelError("通道不存在", code="channel_not_found", status=404)
    clean = normalize_channel_payload(payload, current=current, partial=True)
    return store.update_payment_channel(
        channel_id, name=clean["name"], enabled=clean["enabled"], sort=clean["sort"],
        config=clean["config"], secrets=clean["secrets"])


def delete_channel(store, channel_id):
    current = store.payment_channel(channel_id)
    if current is None:
        raise ChannelError("通道不存在", code="channel_not_found", status=404)
    if int(store.payment_channel_order_count(channel_id) or 0) > 0:
        raise ChannelError("通道已有历史订单，只能停用不能删除",
                           code="channel_in_use", status=409)
    parsed = parse_row(current)
    if parsed.get("enabled"):
        raise ChannelError("请先停用通道再删除", code="channel_enabled", status=409)
    store.delete_payment_channel(channel_id)


def resolve_for_new_order(store, channel_id=None):
    """选择新订单使用通道；未指定时取首个启用且配置完整的通道。"""
    rows = [parse_row(row) for row in store.payment_channels(only_enabled=True)]
    if channel_id not in (None, ""):
        try:
            wanted = int(channel_id)
        except (TypeError, ValueError):
            raise ChannelError("支付通道无效", code="invalid_channel")
        row = parse_row(store.payment_channel(wanted))
        if row is None or not row.get("enabled"):
            raise ChannelError("支付通道不可用", code="payment_channel_unavailable", status=409)
        if not channel_configured(row):
            raise ChannelError("支付通道尚未配置完整", code="payment_not_configured", status=503)
        return row
    for row in rows:
        if channel_configured(row):
            return row
    raise ChannelError("支付渠道尚未配置", code="payment_not_configured", status=503)


def resolve_for_order(store, order):
    if order is None:
        raise ChannelError("订单不存在", code="order_not_found", status=404)
    order = dict(order)
    channel_id = order.get("channel_id")
    if channel_id not in (None, ""):
        try:
            wanted = int(channel_id)
        except (TypeError, ValueError):
            raise ChannelError("订单所属支付通道无效", code="payment_channel_unavailable",
                               status=409)
        row = parse_row(store.payment_channel(wanted))
        if row is None:
            raise ChannelError("订单所属支付通道不存在", code="payment_channel_unavailable",
                               status=409)
        return row
    provider = str(order.get("provider") or "alipay").strip().lower()
    configured = []
    for row in store.payment_channels():
        parsed = parse_row(row)
        if parsed.get("provider") == provider and channel_configured(parsed):
            configured.append(parsed)
    if configured:
        # 历史订单优先按默认规则（启用优先、sort/id 排序）解析，并记录多通道歧义审计。
        configured.sort(key=lambda item: (0 if item.get("enabled") else 1,
                                          int(item.get("sort") or 0),
                                          int(item.get("id") or 0)))
        chosen = configured[0]
        if len(configured) > 1:
            detail = json.dumps({
                "order_no": str(order.get("order_no") or ""),
                "provider": provider,
                "chosen_channel_id": chosen.get("id"),
                "candidate_channel_ids": [item.get("id") for item in configured],
            }, ensure_ascii=False, separators=(",", ":"))
            try:
                store.audit(None, "", "payment_channel_resolved_historical",
                            target=str(order.get("order_no") or ""), detail=detail)
            except Exception:
                logger.warning("payment_channel_audit_failed order=%s",
                               str(order.get("order_no") or ""))
        return chosen
    # 历史环境：通道表缺失或未配置时仍按 provider 类型返回一条虚拟通道。
    return {"id": None, "provider": provider, "name": PROVIDERS.get(provider, {}).get(
        "label", provider), "enabled": True, "sort": 0, "config": {}, "secrets": {}}


def build_provider(cfg, channel, origin=""):
    """按内部通道行构建 Provider；配置不完整时抛出 ChannelError。"""
    channel = parse_row(channel) if "config_json" in (channel or {}) else channel
    if not isinstance(channel, dict):
        raise ChannelError("支付通道不存在", code="payment_not_configured", status=503)
    provider = str(channel.get("provider") or "").strip().lower()
    config = _json_dict(channel.get("config"))
    secrets = _json_dict(channel.get("secrets"))
    base = str(origin or (cfg or {}).get("public_url") or "").rstrip("/")
    if provider == "alipay":
        channel_values = {"provider": "alipay", "config": config, "secrets": secrets}
        has_channel_values = any(str(config.get(field) or "").strip()
                                 for field in ("app_id", "seller_id")) or any(
            str(secrets.get(field) or "").strip()
            for field in ("private_key_pem", "alipay_public_key_pem"))
        if channel_configured(channel_values):
            # 通道自身配置完整：整体使用通道凭证，不与旧 cfg/env 混用。
            pass
        elif not has_channel_values:
            # 历史虚拟通道/旧直连：整体回退 cfg/env，保证 app_id 与密钥来自同一来源。
            fallback_config, fallback_secrets = _default_alipay_values(cfg)
            config = dict(fallback_config)
            secrets = dict(fallback_secrets)
            if not channel_configured({"provider": "alipay", "config": config,
                                       "secrets": secrets}):
                raise ChannelError("支付宝支付渠道尚未配置", code="payment_not_configured",
                                   status=503)
        else:
            # 通道只填了部分凭证时拒绝拼接不同来源，避免 app_id 与密钥错配。
            raise ChannelError("支付宝支付通道配置不完整，请补全后重试",
                               code="payment_not_configured", status=503)
        try:
            provider_obj = AlipayProvider(
                config.get("app_id"), config.get("seller_id"),
                secrets.get("private_key_pem"), secrets.get("alipay_public_key_pem"),
                gateway_url=config.get("gateway_url") or "https://openapi.alipay.com/gateway.do",
                timeout_seconds=int(config.get("timeout_seconds") or 15))
        except (TypeError, ValueError) as exc:
            raise ChannelError("支付渠道配置无效", code="payment_not_configured", status=503) from exc
        provider_obj.return_url = (base + "/api/payment/alipay/return") if base else ""
        provider_obj.notify_url = (base + "/api/payment/alipay/notify") if base else ""
        return provider_obj
    if provider == "zhiweipay":
        if not channel_configured({"provider": "zhiweipay", "config": config, "secrets": secrets}):
            raise ChannelError("智维支付渠道尚未配置", code="payment_not_configured", status=503)
        callback = str(config.get("callback_url") or "").strip()
        if callback:
            _validate_callback_url(callback)
        else:
            # 防 Host 漂移：service.py 传入的第三个参数是请求 origin，不可用于拼回调。
            # 仅当调用方传入的 base 与 cfg.public_url 完全一致，且为公网 HTTPS 时才拼固定回调；
            # 否则 callback 留空，由智维 Key 后台默认回调地址兜底。
            public_base = str((cfg or {}).get("public_url") or "").strip().rstrip("/")
            if (public_base and base == public_base and _is_public_https_url(public_base)):
                callback = public_base + "/api/payment/zhiweipay/notify"
        previous_secret = str(secrets.get("previous_api_key") or "").strip()
        extra_kwargs = {"previous_secret": previous_secret} if previous_secret else {}
        try:
            provider_obj = ZhiweiPayProvider(
                config.get("base_url"), secrets.get("api_key"), callback_url=callback,
                timeout_seconds=int(config.get("timeout_seconds") or 15), **extra_kwargs)
        except (TypeError, ValueError) as exc:
            raise ChannelError("支付渠道配置无效", code="payment_not_configured", status=503) from exc
        provider_obj.return_url = ""
        provider_obj.notify_url = callback
        return provider_obj
    raise ChannelError("不支持的支付通道类型", code="payment_not_configured", status=503)
