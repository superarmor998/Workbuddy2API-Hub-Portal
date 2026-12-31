"""渠道配置与账号缓存同步。

只读取网关管理面并更新门户缓存；不代理模型流量，也不在门户保存渠道秘密。
某个供应商失败时保留其上次成功账号快照，继续同步其他供应商。
"""

import contextlib
import json
import logging
import time


PROVIDERS = ("workbuddy", "codearts", "raccoon")
NAMES = {"workbuddy": "WorkBuddy", "codearts": "CodeArts", "raccoon": "Raccoon"}
PROVIDER_LABELS = {"workbuddy": "饕鬄API", "codearts": "CodeArts", "raccoon": "Raccoon"}
_LOGGER = logging.getLogger(__name__)
_BAD_HEALTH_VALUES = {
    "error", "failed", "failure", "unhealthy", "cooldown", "cooling", "degraded",
    "down", "disabled", "abnormal",
}


def channel_realm(provider, config):
    """统一的渠道 realm 推导：仅 workbuddy 读取配置 realm，其余恒为 provider。"""
    provider = str(provider or "").strip().lower()
    if provider == "workbuddy":
        value = (config or {}).get("realm")
        value = str(value or "").strip().lower()
        return value or "cn"
    return provider


def _channel_realm(provider, config):
    return channel_realm(provider, config)


def provider_label(provider):
    provider = str(provider or "").strip().lower()
    return PROVIDER_LABELS.get(provider) or NAMES.get(provider) or str(provider or "未知")


def provider_name(provider):
    provider = str(provider or "").strip().lower()
    return NAMES.get(provider) or provider or "未知"


def normalize_account_health(value):
    """统一账号健康值：布尔转 ok/error，缺省/未知保持 unknown。"""
    if isinstance(value, bool):
        return "ok" if value else "error"
    if isinstance(value, dict):
        return "ok" if value.get("ok") else "error"
    text = str(value or "").strip().lower()
    if not text:
        return "unknown"
    if text in ("true", "1"):
        return "ok"
    if text in ("false", "0"):
        return "error"
    return text


def account_is_healthy(value):
    """健康判定统一口径：ok/healthy/unknown/缺省均不视为坏账号。"""
    normalized = normalize_account_health(value)
    return normalized in ("", "unknown") or normalized not in _BAD_HEALTH_VALUES


def snapshot_health(accounts):
    """按账号快照计算渠道健康；unknown/缺省不误判为异常。"""
    rows = (accounts or {}).get("accounts") or [] if isinstance(accounts, dict) else []
    if not rows:
        return "unknown", "渠道没有账号快照"
    enabled = [item for item in rows if item.get("enabled", True) is not False]
    if not enabled:
        return "disabled", "渠道账号已全部停用"
    bad = [item for item in enabled
           if not account_is_healthy(item.get("health"))]
    if bad:
        return "error", "渠道存在异常或冷却账号"
    return "healthy", ""


def _snapshot_health(accounts):
    return snapshot_health(accounts)


def _safe_config(config):
    return {key: value for key, value in config.items()
            if key not in ("provider", "credentials_set", "unified_models", "realm_fallback_chain")}


def _read_session(gateway):
    manager = getattr(gateway, "read_session", None)
    if callable(manager) and getattr(gateway, "supports_fanout_snapshots", False) is True:
        return manager()
    return contextlib.nullcontext()


def _fanout_snapshots_enabled(gateway):
    base = getattr(gateway, "_gateway", gateway)
    return (getattr(base, "supports_fanout_snapshots", False) is True
            and callable(getattr(gateway, "channel_accounts_by_gateway", None)))


def _store_channel_snapshots(gateway, snapshots):
    try:
        setattr(gateway, "_portal_channel_snapshots",
                {"at": time.time(), "data": snapshots})
    except Exception:
        pass


def _consume_channel_snapshots(gateway, max_age=30.0):
    try:
        cached = getattr(gateway, "_portal_channel_snapshots", None)
    except Exception:
        return {}
    if not isinstance(cached, dict):
        return {}
    try:
        delattr(gateway, "_portal_channel_snapshots")
    except Exception:
        pass
    data = cached.get("data")
    if not isinstance(data, dict):
        return {}
    try:
        if time.time() - float(cached.get("at") or 0) > max_age:
            return {}
    except (TypeError, ValueError):
        return {}
    return data


def _record_failure(store, provider, error):
    """配置读取失败时只标记已有渠道；跳过已退役行，不刷新上次成功同步时间。"""
    for row in store.list_channels():
        if row["provider"] != provider:
            continue
        if str(row.get("health") or "").lower() == "retired":
            continue
        try:
            store.mark_channel_error(provider, row["realm"], error)
        except Exception as exc:
            _LOGGER.warning("标记渠道 %s/%s 失败状态异常：%s",
                            provider, row.get("realm"), exc)


def sanitize_channel_account_metadata(store, channel_id):
    """在整体替换账号快照前修复损坏的 metadata_json，避免旧数据阻断同步。"""
    try:
        rows = store.query(
            "SELECT id, metadata_json FROM channel_accounts WHERE channel_id=?",
            (channel_id,))
    except Exception:
        return 0
    repaired = 0
    for row in rows:
        raw = row.get("metadata_json") if isinstance(row, dict) else row["metadata_json"]
        try:
            parsed = json.loads(raw or "{}")
            valid = isinstance(parsed, dict)
        except (TypeError, ValueError):
            valid = False
        if valid:
            continue
        try:
            store.update_channel_account(row["id"], metadata_json="{}")
            repaired += 1
        except Exception as exc:
            _LOGGER.warning("修复渠道 %s 账号元数据失败：%s", channel_id, exc)
    return repaired


def _summarize_gateway_accounts(snapshots):
    details = []
    divergence = []
    for item in snapshots.get("gateways") or []:
        data = item.get("data") or {}
        accounts = data.get("accounts") if isinstance(data, dict) else None
        uids = sorted(str(entry.get("uid") or "") for entry in accounts
                      if isinstance(entry, dict)) if isinstance(accounts, list) else None
        detail = {"gateway_id": item.get("gateway_id"), "ok": bool(item.get("ok")),
                  "accounts": len(uids) if uids is not None else 0,
                  "error": str(item.get("error") or "")}
        if uids is not None:
            detail["uids_digest"] = ",".join(uids)[:500]
        details.append(detail)
    if len(details) > 1:
        digests = {item.get("uids_digest") for item in details if item.get("ok")}
        if len(digests) > 1 or any(not item["ok"] for item in details):
            divergence.append({
                "provider": None,
                "gateways": details,
                "reason": "各网关账号快照不一致或部分网关读取失败",
            })
    return details, divergence


def sync_channels(store, gateway):
    """同步三类渠道，返回逐渠道状态及网关全局模型/回退配置。"""
    result = {"ok": True, "channels": {}, "unified_models": {},
              "realm_fallback_chain": "", "synced_at": time.time()}
    cached_snapshots = {}
    _consume_channel_snapshots(gateway)  # 丢弃上一轮可能残留的快照
    with _read_session(gateway):
        for provider in PROVIDERS:
            entry = {"ok": False, "status": "error", "error": "", "accounts": 0, "models": 0}
            config = None
            try:
                config = gateway.channel_config(provider)
                if config.get("unified_models"):
                    result["unified_models"] = config["unified_models"]
                if config.get("realm_fallback_chain"):
                    result["realm_fallback_chain"] = config["realm_fallback_chain"]
                realm = channel_realm(provider, config)
                safe_config = _safe_config(config)
                if config.get("enabled", True) is False:
                    # 网关显式停用的渠道不拉账号，避免把“未启用”误报成同步失败；
                    # 保留上次账号快照，只更新渠道配置与停用状态。
                    with store.transaction():
                        channel = store.upsert_channel(
                            provider, realm, provider_label(provider), enabled=False,
                            config=safe_config, secrets=config.get("credentials_set") or {},
                            health="disabled", last_sync_at=result["synced_at"], last_error="")
                        store.retire_other_channel_realms(provider, realm)
                    account_count = store.value(
                        "SELECT COUNT(*) FROM channel_accounts WHERE channel_id=?",
                        (channel["id"],), 0)
                    entry.update({"ok": True, "status": "disabled", "accounts": account_count,
                                  "models": 0, "channel": channel})
                    cached_snapshots[provider] = {"config": config, "accounts": None}
                else:
                    snapshots = None
                    if _fanout_snapshots_enabled(gateway):
                        snapshots = gateway.channel_accounts_by_gateway(provider)
                        accounts = snapshots.get("primary")
                        if snapshots.get("gateways") and len(snapshots["gateways"]) > 1:
                            details, divergence = _summarize_gateway_accounts(snapshots)
                            entry["gateways"] = details
                            if divergence:
                                entry["gateway_divergence"] = divergence
                    else:
                        accounts = gateway.channel_accounts(provider)
                    if not isinstance(accounts, dict):
                        raise ValueError("渠道账号快照响应格式异常")
                    account_realm = str(accounts.get("realm") or "")
                    if account_realm and account_realm != realm:
                        raise ValueError("渠道 realm 不一致：配置为 %s，账号快照为 %s" %
                                         (realm, account_realm))
                    health, health_error = snapshot_health(accounts)
                    with store.transaction():
                        channel = store.upsert_channel(
                            provider, realm, provider_label(provider), enabled=True,
                            config=safe_config, secrets=config.get("credentials_set") or {},
                            health=health, last_sync_at=result["synced_at"],
                            last_error=health_error)
                        sanitize_channel_account_metadata(store, channel["id"])
                        store.replace_channel_accounts(channel["id"], accounts["accounts"])
                        store.retire_other_channel_realms(provider, realm)
                    entry.update({"ok": True, "status": "ok",
                                  "accounts": len(accounts["accounts"]),
                                  "models": len(accounts.get("models") or []),
                                  "channel": channel})
                    cached_snapshots[provider] = {"config": config, "accounts": accounts}
            except Exception as exc:
                # 配置已拉到但账号失败时只标记已有渠道错误；配置、秘密标记、启用状态和
                # last_sync_at 都保留上次成功快照，也不创建尚未验证成功的新 realm 行。
                if config is not None:
                    try:
                        realm = channel_realm(provider, config)
                        existing = store.channel(provider, realm)
                        if (existing is not None
                                and str(existing.get("health") or "").lower() != "retired"):
                            entry["channel"] = store.mark_channel_error(provider, realm, exc)
                    except Exception as mark_error:
                        _LOGGER.warning("标记渠道 %s 失败状态异常：%s", provider, mark_error)
                else:
                    _record_failure(store, provider, exc)
                entry["error"] = str(exc)
                result["ok"] = False
            result["channels"][provider] = entry
    if cached_snapshots:
        _store_channel_snapshots(gateway, cached_snapshots)
    return result
