"""模型来源、展示别名与网关统一映射。

只读取渠道目录并维护门户缓存；统一映射通过既有网关管理 API 保存并读回。
某个渠道失败时保留该渠道上次成功来源，不阻塞其他渠道。
"""

import json
import time

import wbportal.channels as channels
from wbportal.channels import NAMES, PROVIDERS


def _active_channels(store):
    rows = [row for row in store.list_channels()
            if str(row.get("health") or "").lower() != "retired"]
    selected = {}
    for row in rows:
        provider = row["provider"]
        current = selected.get(provider)
        key = (float(row.get("last_sync_at") or 0), int(row["id"]))
        if current is None or key > (float(current.get("last_sync_at") or 0), int(current["id"])):
            selected[provider] = row
    return selected


def _source_rows(store):
    aliases = {}
    for alias in store.list_model_aliases():
        if int(alias.get("enabled") or 0):
            aliases[(int(alias["channel_id"]), alias["source_model"])] = alias["canonical_model"]
    grouped = {}
    for row in store.query(
            """SELECT s.*, c.provider, c.realm, c.name, c.enabled AS channel_enabled,
                      c.health AS channel_health
               FROM model_sources s JOIN channels c ON c.id=s.channel_id
               ORDER BY s.model_id, c.id"""):
        channel_id = int(row["channel_id"])
        model_id = aliases.get((channel_id, row["model_id"]), row["model_id"])
        retired = str(row["channel_health"] or "").lower() == "retired"
        health = "retired" if retired else str(row["channel_health"] or "unknown")
        available = bool(int(row["available"]) and int(row["channel_enabled"])
                         and not retired and health.lower() in ("ok", "healthy"))
        status = "已退役" if retired else "可用" if available else "未知" if health == "unknown" else "不可用"
        item = {
            "model_id": model_id, "source_model": row["model_id"],
            "channel_id": channel_id, "provider": row["provider"],
            "provider_label": channels.provider_label(row["provider"]),
            "realm": row["realm"], "account_count": int(row["account_count"]),
            "health": health, "status": status, "available": available,
            "last_seen_at": row["last_seen_at"],
        }
        grouped.setdefault(model_id, []).append(item)
    return grouped


def _snapshot_health(accounts):
    return channels.snapshot_health(accounts)


def validate_alias_source(store, channel_id, source_model):
    """校验统一模型别名引用的真实模型存在于该渠道 model_sources。"""
    row = store.one(
        "SELECT 1 FROM model_sources WHERE channel_id=? AND model_id=? LIMIT 1",
        (int(channel_id), str(source_model)))
    if row is None:
        raise ValueError("统一模型来源不存在：该渠道没有模型 %s" % source_model)
    return True


def sync_model_sources(store, gateway):
    """拉取三类渠道真实模型目录，按模型 ID 与渠道聚合来源。"""
    result = {"ok": True, "channels": {}, "synced_at": time.time()}
    existing = _active_channels(store)
    cached_snapshots = channels._consume_channel_snapshots(gateway)
    with channels._read_session(gateway):
        for provider in PROVIDERS:
            entry = {"ok": False, "status": "error", "error": "", "models": 0,
                     "channel": None, "sources": []}
            try:
                cached = cached_snapshots.get(provider) if isinstance(
                    cached_snapshots, dict) else None
                if isinstance(cached, dict) and isinstance(cached.get("config"), dict):
                    config = cached.get("config")
                    snapshot = cached.get("accounts")
                else:
                    config = gateway.channel_config(provider)
                    snapshot = None
                if not isinstance(config, dict):
                    raise ValueError("渠道配置响应格式异常")
                realm = channels.channel_realm(provider, config)
                cached_channel = existing.get(provider)
                if cached_channel is not None and cached_channel["realm"] != realm:
                    # realm 切换时由下方 upsert + retire 对齐，不因缓存行中断同步。
                    cached_channel = None
                enabled = config.get("enabled", True) is not False
                if not enabled:
                    # 网关显式停用的渠道不拉模型目录，保留既有来源快照；
                    # 统一映射计算只考虑启用渠道，停用渠道自然不参与。
                    with store.transaction():
                        existing_channel = store.channel(provider, realm)
                        if existing_channel is not None:
                            channel_name = existing_channel["name"]
                            try:
                                channel_config = json.loads(existing_channel.get("config_json") or "{}")
                            except (TypeError, ValueError):
                                channel_config = {}
                            try:
                                channel_secrets = json.loads(existing_channel.get("secrets_set") or "{}")
                            except (TypeError, ValueError):
                                channel_secrets = {}
                        else:
                            channel_name = channels.provider_label(provider)
                            channel_config = {key: value for key, value in config.items()
                                              if key not in ("provider", "credentials_set", "unified_models",
                                                             "realm_fallback_chain", "realm")}
                            channel_secrets = config.get("credentials_set") or {}
                        channel = store.upsert_channel(
                            provider, realm, channel_name, enabled=False, config=channel_config,
                            secrets=channel_secrets, health="disabled",
                            last_sync_at=result["synced_at"], last_error="")
                        store.retire_other_channel_realms(provider, realm)
                    entry.update({"ok": True, "status": "disabled", "models": 0,
                                  "channel": channel["id"], "sources": 0})
                    result["channels"][provider] = entry
                    continue
                if snapshot is None:
                    snapshot = gateway.channel_accounts(provider)
                if not isinstance(snapshot, dict) or not isinstance(snapshot.get("accounts"), list):
                    raise ValueError("渠道模型目录响应格式异常")
                snapshot_realm = str(snapshot.get("realm") or "")
                if snapshot_realm and snapshot_realm != realm:
                    raise ValueError("渠道目录 realm 不一致")
                raw_models = snapshot.get("models") or []
                if not isinstance(raw_models, list):
                    raise ValueError("渠道模型目录格式异常")
                healthy_accounts = [
                    account for account in snapshot["accounts"]
                    if isinstance(account, dict)
                    and account.get("enabled", True) is not False
                    and channels.account_is_healthy(account.get("health"))]
                models, seen = [], set()
                for raw in raw_models:
                    if isinstance(raw, str):
                        raw = {"id": raw}
                    if not isinstance(raw, dict):
                        raise ValueError("渠道模型条目格式异常")
                    model_id = str(raw.get("id") or raw.get("model") or raw.get("name") or "").strip()
                    if not model_id or model_id in seen:
                        continue
                    seen.add(model_id)
                    scope = str(raw.get("scope") or raw.get("pool_scope") or "text")
                    count = sum(1 for account in healthy_accounts
                                if str(account.get("scope") or "text") == scope)
                    models.append((model_id, {"channel_id": 0, "available": enabled and count > 0,
                                             "account_count": count, "last_seen_at": result["synced_at"]}))
                with store.transaction():
                    existing_channel = store.channel(provider, realm)
                    if existing_channel is not None:
                        channel_name = existing_channel["name"]
                        try:
                            channel_config = json.loads(existing_channel.get("config_json") or "{}")
                        except (TypeError, ValueError):
                            channel_config = {}
                        try:
                            channel_secrets = json.loads(existing_channel.get("secrets_set") or "{}")
                        except (TypeError, ValueError):
                            channel_secrets = {}
                    else:
                        channel_name = channels.provider_label(provider)
                        channel_config = {key: value for key, value in config.items()
                                          if key not in ("provider", "credentials_set", "unified_models",
                                                         "realm_fallback_chain", "realm")}
                        channel_secrets = config.get("credentials_set") or {}
                    health, health_error = channels.snapshot_health(snapshot)
                    channel = store.upsert_channel(
                        provider, realm, channel_name, enabled=enabled, config=channel_config,
                        secrets=channel_secrets, health=health, last_sync_at=result["synced_at"],
                        last_error=health_error)
                    channels.sanitize_channel_account_metadata(store, channel["id"])
                    store.replace_channel_accounts(channel["id"], snapshot["accounts"])
                    store.retire_other_channel_realms(provider, realm)
                    for model_id, model in models:
                        store.upsert_model_source(model_id, channel["id"], model["available"],
                                                  model["account_count"], model["last_seen_at"])
                    # 来源消失时保留别名配置但原子禁用，避免继续下发失效映射。
                    stale_aliases = store.query(
                        "SELECT id, source_model FROM model_aliases "
                        "WHERE channel_id=? AND enabled=1", (channel["id"],))
                    for alias in stale_aliases:
                        if str(alias["source_model"]) not in seen:
                            store.execute("UPDATE model_aliases SET enabled=0 WHERE id=?",
                                          (alias["id"],))
                    store.prune_channel_model_sources(channel["id"], seen)
                entry.update({"ok": True, "status": "ok", "models": len(seen),
                              "channel": channel["id"], "sources": len(seen)})
            except Exception as exc:
                entry["error"] = str(exc)
                result["ok"] = False
            result["channels"][provider] = entry
    if any(entry["ok"] for entry in result["channels"].values()):
        try:
            mapping = unified_models_payload(store)
            gateway.save_unified_models(mapping)
            result["unified_models"] = mapping
        except Exception as exc:
            result["ok"] = False
            result["mapping_error"] = str(exc)
    return result


def unified_models_payload(store, aliases=None):
    """生成 {canonical: {realm: source_model}}；退役与停用别名不参与映射。"""
    channels_by_id = {int(row["id"]): row for row in store.list_channels()}
    aliases = store.list_model_aliases() if aliases is None else aliases
    payload, aliased_sources = {}, set()
    for alias in aliases:
        channel = channels_by_id.get(int(alias["channel_id"]))
        if (not int(alias.get("enabled") or 0) or channel is None
                or not int(channel.get("enabled") or 0)
                or str(channel.get("health") or "").lower() == "retired"):
            continue
        realms = payload.setdefault(alias["canonical_model"], {})
        aliased_sources.add((int(alias["channel_id"]), alias["source_model"]))
        realm = channel["realm"]
        if realm in realms and realms[realm] != alias["source_model"]:
            raise ValueError("同一统一模型在同一出口存在多个真实模型：%s/%s" %
                             (alias["canonical_model"], realm))
        realms[realm] = alias["source_model"]
    active_ids = {channel_id for channel_id, channel in channels_by_id.items()
                  if int(channel.get("enabled") or 0)
                  and str(channel.get("health") or "").lower() != "retired"}
    for row in store.query("SELECT * FROM model_sources ORDER BY model_id, channel_id"):
        channel_id = int(row["channel_id"])
        if channel_id in active_ids and (channel_id, row["model_id"]) not in aliased_sources:
            realms = payload.setdefault(row["model_id"], {})
            realm = channels_by_id[int(channel_id)]["realm"]
            if realm in realms and realms[realm] != row["model_id"]:
                raise ValueError("同一统一模型在同一出口存在多个真实模型：%s/%s" %
                                 (row["model_id"], realm))
            realms[realm] = row["model_id"]
    return {model_id: dict(sorted(realms.items()))
            for model_id, realms in sorted(payload.items()) if realms}
