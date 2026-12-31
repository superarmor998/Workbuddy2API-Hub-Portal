"""网关管理服务：无 HTTP 依赖的校验、CRUD 与健康检测。"""

from copy import deepcopy
import contextlib
import hashlib
import logging
import os
import sqlite3
import time

import wbportal.gateway_admin as gateway_admin
from wbportal.gateway import GatewayClient, GatewayError

_LOG = logging.getLogger(__name__)


class GatewayKeyGenerationStale(ValueError):
    """网关 Key 版本落后于门户当前版本，需要同步 Key 并对齐版本。"""

    code = "gateway_key_generation_stale"


def _sanitize_gateway_row(item):
    for field in ("base_url", "public_base_url"):
        if field in item and item[field]:
            cleaned = gateway_admin.sanitize_gateway_url(item[field])
            if cleaned:
                item[field] = cleaned
    return item


def public_gateway(row):
    """返回不含面板口令、且 URL 已清洗的网关公开视图。"""
    if row is None:
        return None
    item = dict(row)
    if "panel_password" in item:
        password_set = bool(item.pop("panel_password"))
    else:
        password_set = bool(item.get("panel_password_set"))
    item["panel_password_set"] = int(password_set)
    return _sanitize_gateway_row(item)


def list_gateways(store):
    """列出网关，并确保任何 Store 实现都不会泄露面板口令。"""
    return [public_gateway(row) for row in store.list_gateways()]


def _local_gateway_key_ids(store):
    rows = store.query(
        "SELECT gateway_key_id FROM api_keys "
        "WHERE gateway_key_id IS NOT NULL AND gateway_key_id <> ''")
    return {str(row["gateway_key_id"]) for row in rows if row["gateway_key_id"]}


def _key_generation_state(store, gateway_id, allow_stale=False):
    global_generation = store.setting("portal_key_generation")
    if global_generation is None:
        global_generation = "0"
    gateway_generation = None
    if gateway_id is not None:
        gateway_generation = store.setting("gateway_key_generation:%d" % gateway_id)
    stale = gateway_generation is not None and gateway_generation != global_generation
    if stale and not allow_stale:
        raise GatewayKeyGenerationStale(
            "Key 已轮换，需先同步/共享存储（gateway_key_generation_stale）")
    return global_generation, gateway_generation


def _validate_gateway_keys(store, cfg, gateway_row, allow_stale=True):
    """启用前确认 Key、generation 契约，返回事务内复核所需快照。"""
    global_generation, gateway_generation = _key_generation_state(
        store, gateway_row.get("id"), allow_stale=allow_stale)
    stale = gateway_generation is not None and gateway_generation != global_generation
    local_ids = _local_gateway_key_ids(store)
    if not local_ids:
        if stale:
            raise GatewayKeyGenerationStale(
                "Key 已轮换，需先同步/共享存储（gateway_key_generation_stale）")
        return {
            "local_ids": local_ids,
            "generation": global_generation,
            "write_generation": gateway_generation is None and global_generation is not None,
            "stale": stale,
        }
    client_cfg = _client_cfg(cfg, gateway_row)
    try:
        remote_keys = GatewayClient(client_cfg, store=None).list_keys()
    except Exception as exc:
        message = gateway_admin.redact_gateway_error(
            exc, [gateway_row.get("panel_password")])
        raise ValueError("无法校验目标网关 Key：%s" % message)
    remote_ids = {
        str(item.get("id") or "") for item in remote_keys
        if isinstance(item, dict) and item.get("id")
    }
    missing = sorted(local_ids - remote_ids)
    if missing:
        raise ValueError("目标网关缺少本地 Key ID：%s" % ", ".join(missing))
    return {
        "local_ids": local_ids,
        "generation": global_generation,
        "write_generation": (gateway_generation is None or stale)
                            and global_generation is not None,
        "stale": stale,
    }


def _client_cfg(cfg, gateway_row):
    """按某条网关记录构造临时客户端配置（不落库、不共享状态）。"""
    client_cfg = deepcopy(cfg or {})
    gateway_cfg = client_cfg.setdefault("gateway", {})
    gateway_cfg.update({
        "base_url": gateway_row["base_url"],
        "panel_password": gateway_row.get("panel_password") or "",
        "realm": gateway_row.get("realm") or "",
        "verify_tls": gateway_admin.gateway_verify_tls(gateway_row),
    })
    gateway_cfg.setdefault("timeout_seconds", 15)
    gateway_cfg.setdefault("service_key_name", "")
    return client_cfg


_KEY_SYNC_FIELDS = ("name", "enabled", "daily_token_limit", "concurrency_limit",
                    "models", "realm", "accounts")


def _sync_missing_keys(store, cfg, gateway_row, refresh_all=False):
    """把其他启用网关已有的门户 Key（含明文密钥）补到目标网关。

    门户不保存用户 Key 明文，只能向已有该 Key 的网关面板显式 reveal，
    再以相同 ID 与密钥写入目标网关；明文只在内存中短暂存在，不落库不写日志。
    ``refresh_all=True`` 用于 generation 过期恢复，会重新下发全部本地 Key
    （轮换场景下同 ID 的密钥也需要刷新）。返回本次同步的 Key ID 列表。
    """
    local_ids = sorted(_local_gateway_key_ids(store))
    if not local_ids:
        return []
    target_client = GatewayClient(_client_cfg(cfg, gateway_row), store=None)
    target_ids = {str(item.get("id") or "") for item in target_client.list_keys()}
    required = list(local_ids) if refresh_all else [
        key_id for key_id in local_ids if key_id not in target_ids]
    if not required:
        return []
    sources = []
    for row in store.list_gateways():
        if not row.get("enabled"):
            continue
        if str(row.get("base_url") or "") == str(gateway_row.get("base_url") or ""):
            continue
        full = store.gateway(row["id"]) if row.get("id") is not None else None
        if not full or not full.get("panel_password"):
            continue
        sources.append(full)
    rows = []
    pending = list(required)
    for source in sources:
        if not pending:
            break
        try:
            source_client = GatewayClient(_client_cfg(cfg, source), store=None)
            source_keys = {str(item.get("id") or ""): item
                           for item in source_client.list_keys()}
        except Exception as exc:
            _LOG.warning("同步网关 Key 时读取来源网关 %s 失败：%s",
                         source.get("id"), gateway_admin.redact_gateway_error(
                             exc, [source.get("panel_password")]))
            continue
        for key_id in list(pending):
            entry = source_keys.get(key_id)
            if not entry:
                continue
            try:
                secret = source_client.reveal_key(key_id)
            except Exception as exc:
                _LOG.warning("同步网关 Key %s 时 reveal 失败（来源网关 %s）：%s",
                             key_id, source.get("id"), gateway_admin.redact_gateway_error(
                                 exc, [source.get("panel_password")]))
                continue
            row = {"id": key_id, "key": secret}
            for field in _KEY_SYNC_FIELDS:
                if field in entry:
                    row[field] = entry[field]
            rows.append(row)
            pending.remove(key_id)
    if not rows:
        return []
    for start in range(0, len(rows), 100):
        target_client.save_keys(rows[start:start + 100])
    return [row["id"] for row in rows]


def _validate_or_sync_gateway_keys(store, cfg, gateway_row):
    """校验目标网关 Key；发现缺失或 generation 过期时从其他启用网关同步后重试。"""
    global_generation, gateway_generation = _key_generation_state(
        store, gateway_row.get("id"), allow_stale=True)
    stale = gateway_generation is not None and gateway_generation != global_generation
    try:
        validated = _validate_gateway_keys(store, cfg, gateway_row)
    except ValueError as exc:
        if "缺少本地 Key ID" not in str(exc):
            raise
        if not _sync_missing_keys(store, cfg, gateway_row, refresh_all=stale):
            raise
        return _validate_gateway_keys(store, cfg, gateway_row)
    if validated.get("stale") and validated.get("local_ids"):
        synced = _sync_missing_keys(store, cfg, gateway_row, refresh_all=True)
        if synced:
            _LOG.info("已从其他网关同步 %d 个 Key 并准备对齐网关 %s 的 Key 版本",
                      len(synced), gateway_row.get("id"))
        validated = _validate_gateway_keys(store, cfg, gateway_row)
    return validated


def sync_gateway_keys(store, cfg, gateway_id, log=None):
    """显式管理动作：把门户本地 Key 同步到指定网关并对齐 Key 版本。"""
    row = store.gateway(gateway_id)
    if row is None or row.get("deleted_at") is not None:
        raise ValueError("网关不存在")
    synced = _sync_missing_keys(store, cfg, row, refresh_all=True)
    validated = _validate_gateway_keys(store, cfg, row)
    if not validated["local_ids"]:
        validated["write_generation"] = True
    store.set_setting("gateway_key_generation:%d" % int(gateway_id),
                      validated["generation"])
    if log:
        log("网关 %s Key 已同步：%d 个，版本对齐为 %s" %
            (gateway_id, len(synced), validated["generation"]))
    return {"gateway_id": int(gateway_id), "synced": synced,
            "generation": validated["generation"]}


def _require_validated_key_state(store, gateway_id, validated):
    """短事务内复核本地 Key 集合与 generation 未变化。"""
    if not _local_gateway_key_ids(store).issubset(validated["local_ids"]):
        raise ValueError("本地 Key 已变化，请重试")
    global_generation, _gateway_generation = _key_generation_state(
        store, gateway_id, allow_stale=True)
    if global_generation != validated["generation"]:
        raise ValueError("Key 版本已变化，请重试")


def _record_key_generation(store, gateway_id, validated):
    if validated and validated["write_generation"]:
        store.set_setting("gateway_key_generation:%d" % gateway_id,
                          validated["generation"])


_INGEST_STATE_KEYS = (
    "usage_event_state",
    "usage_state",
    "usage_event_backfill",
    "usage_event_backfill_by_source",
    "usage_http_cursor",
    "usage_http_quota_compensation",
    "usage_http_cursor_per_key_migrated",
    "usage_sqlite_cursor",
    "usage_ingest",
)


def _reset_ingest_state(store, gateway_id):
    """usage_dir 变化后精确清理该网关的游标与回填状态，保留事件历史。"""
    for name in _INGEST_STATE_KEYS:
        store.execute("DELETE FROM settings WHERE k = ?", ("%s:%d" % (name, gateway_id),))


def _validate_usage_dir_change(store, gateway_id, old_dir, new_dir, base_dir=None):
    """已有用量历史时禁止切换目录，避免旧身份与新目录偏移冲突。"""
    old_normalized = gateway_admin.normalize_usage_dir(old_dir, base_dir)
    new_normalized = gateway_admin.normalize_usage_dir(new_dir, base_dir)
    if old_normalized == new_normalized:
        return
    for table in ("usage_events", "usage_legacy_only"):
        if store.one("SELECT 1 FROM %s WHERE gateway_id = ? LIMIT 1" % table,
                     (gateway_id,)) is not None:
            raise ValueError("网关已有用量历史，不能修改 usage_dir")


def _ingest_lock():
    from wbportal import ingest
    return ingest._INGEST_LOCK


def _validate_usage_dirs(cfg, rows):
    """file/sqlite 来源下，拒绝启用网关解析到相同的非空目录。"""
    usage = (cfg or {}).get("usage", {})
    if str(usage.get("source") or "").strip().lower() not in ("file", "sqlite"):
        return
    base_dir = (cfg or {}).get("_config_dir")
    default_dir = usage.get("usage_dir", "")
    seen = set()
    for row in rows:
        if not row.get("enabled"):
            continue
        resolved = str(row.get("usage_dir") or default_dir or "").strip()
        if not resolved:
            continue
        normalized = gateway_admin.normalize_usage_dir(resolved, base_dir)
        if not normalized:
            continue
        if normalized in seen:
            raise ValueError("多个启用网关解析到相同的 usage_dir: %s" % normalized)
        seen.add(normalized)


def _allow_private_targets(cfg):
    security_cfg = (cfg or {}).get("security") or {}
    return bool(security_cfg.get("allow_private_targets", False))


def create_gateway(store, payload, cfg=None):
    """校验并创建网关；同地址墓碑恢复原行与原始 gateway_id。"""
    clean = gateway_admin.normalize_gateway_payload(
        payload, partial=False, base_dir=(cfg or {}).get("_config_dir"),
        allow_private=_allow_private_targets(cfg))
    existing = store.one(
        "SELECT * FROM gateways WHERE base_url = ?", (clean["base_url"],))
    if existing is not None and existing["deleted_at"] is None:
        raise ValueError("网关地址已存在")
    candidate = dict(clean)
    candidate["enabled"] = bool(clean.get("enabled", True))
    candidate["verify_tls"] = gateway_admin.gateway_verify_tls(clean)
    candidate["usage_dir"] = clean.get("usage_dir", "")
    if existing is not None:
        candidate["id"] = existing["id"]
    base_dir = (cfg or {}).get("_config_dir")
    validated_key_state = (_validate_or_sync_gateway_keys(store, cfg, candidate)
                           if candidate["enabled"] else None)
    validated_gateway_id = candidate.get("id")
    lock = _ingest_lock() if existing is not None else contextlib.nullcontext()
    try:
        with lock, store.transaction():
            existing = store.one(
                "SELECT * FROM gateways WHERE base_url = ?", (clean["base_url"],))
            if existing is not None and existing["deleted_at"] is None:
                raise ValueError("网关地址已存在")
            current_gateway_id = existing["id"] if existing is not None else None
            if current_gateway_id != validated_gateway_id:
                raise ValueError("网关配置已变化，请重试")
            if existing is not None:
                _validate_usage_dir_change(
                    store, existing["id"], existing["usage_dir"], clean["usage_dir"],
                    base_dir=base_dir)
            _validate_usage_dirs(cfg, store.list_gateways() + [candidate])
            if candidate["enabled"]:
                _require_validated_key_state(store, gateway_id=current_gateway_id,
                                             validated=validated_key_state)
            now = time.time()
            values = (
                clean["name"], clean["base_url"], clean.get("public_base_url", ""),
                clean.get("panel_password", ""), clean.get("realm", ""),
                clean.get("weight", 1), clean.get("usage_dir", ""),
                int(clean.get("enabled", True)), int(clean.get("verify_tls", True)),
                clean.get("sort", 0),
            )
            if existing is not None:
                gateway_id = existing["id"]
                store.execute(
                    """UPDATE gateways
                          SET name = ?, base_url = ?, public_base_url = ?, panel_password = ?,
                              realm = ?, weight = ?, usage_dir = ?, enabled = ?, verify_tls = ?,
                              sort = ?, deleted_at = ?, updated_at = ?
                        WHERE id = ?""",
                    values + (None, now, gateway_id))
            else:
                cursor = store.execute(
                    """INSERT INTO gateways(
                           name, base_url, public_base_url, panel_password, realm, weight,
                           usage_dir, enabled, verify_tls, sort, created_at, updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    values + (now, now))
                gateway_id = cursor.lastrowid
            if existing is None:
                generation = store.setting("portal_key_generation")
                store.set_setting("gateway_key_generation:%d" % gateway_id,
                                  "0" if generation is None else generation)
            elif validated_key_state and validated_key_state.get("write_generation"):
                _record_key_generation(store, gateway_id, validated_key_state)
            if existing is not None and gateway_admin.normalize_usage_dir(
                    clean["usage_dir"], base_dir) != gateway_admin.normalize_usage_dir(
                    existing["usage_dir"], base_dir):
                _reset_ingest_state(store, gateway_id)
    except sqlite3.IntegrityError:
        raise ValueError("网关地址已存在")
    return public_gateway(store.gateway(gateway_id))


def update_gateway(store, gateway_id, payload, cfg=None):
    """部分更新网关；空面板口令表示保留当前口令，仅真实连接字段变化才远程校验。"""
    base_dir = (cfg or {}).get("_config_dir")

    def build_candidate(row):
        current = public_gateway(row)
        clean = gateway_admin.normalize_gateway_payload(
            payload, partial=True, current=current, base_dir=base_dir,
            allow_private=_allow_private_targets(cfg))
        if "panel_password" in clean and clean.get("panel_password") == "":
            clean.pop("panel_password", None)
        candidate = dict(row)
        candidate.update(clean)
        return clean, candidate

    def connection_changed(row, candidate):
        return (
            str(candidate.get("base_url") or "").rstrip("/") !=
            str(row.get("base_url") or "").rstrip("/")
            or str(candidate.get("panel_password") or "") !=
            str(row.get("panel_password") or "")
            or str(candidate.get("realm") or "") != str(row.get("realm") or "")
            or gateway_admin.gateway_verify_tls(candidate) !=
            gateway_admin.gateway_verify_tls(row)
        )

    def usage_dir_changed(row, candidate):
        return (gateway_admin.normalize_usage_dir(candidate.get("usage_dir"), base_dir) !=
                gateway_admin.normalize_usage_dir(row.get("usage_dir"), base_dir))

    row = store.gateway(gateway_id)
    if row is None or row.get("deleted_at") is not None:
        raise ValueError("网关不存在")
    if isinstance(payload, dict) and not payload:
        raise ValueError("没有需要更新的字段")
    _clean, candidate = build_candidate(row)
    connection_changed_now = connection_changed(row, candidate)
    needs_key_validation = candidate.get("enabled") and (
        not row.get("enabled") or connection_changed_now)
    validated_key_state = (_validate_or_sync_gateway_keys(store, cfg, candidate)
                           if needs_key_validation else None)
    connection_snapshot = (
        candidate.get("base_url"), candidate.get("panel_password"), candidate.get("realm"),
        gateway_admin.gateway_verify_tls(candidate))
    lock = _ingest_lock() if "usage_dir" in _clean else contextlib.nullcontext()
    try:
        with lock, store.transaction():
            row = store.gateway(gateway_id)
            if row is None or row.get("deleted_at") is not None:
                raise ValueError("网关不存在")
            clean, candidate = build_candidate(row)
            if needs_key_validation:
                current_connection = (
                    candidate.get("base_url"), candidate.get("panel_password"),
                    candidate.get("realm"), gateway_admin.gateway_verify_tls(candidate))
                if current_connection != connection_snapshot:
                    raise ValueError("网关配置已变化，请重试")
                _require_validated_key_state(store, gateway_id, validated_key_state)
            rows = store.list_gateways()
            if row.get("enabled") and not candidate.get("enabled") and not any(
                    item["id"] != gateway_id and item.get("enabled") for item in rows):
                raise ValueError("至少保留一条启用的网关")
            _validate_usage_dirs(
                cfg, [candidate if item["id"] == gateway_id else item for item in rows])
            if "usage_dir" in clean:
                _validate_usage_dir_change(
                    store, gateway_id, row.get("usage_dir"), clean["usage_dir"],
                    base_dir=base_dir)
            now = time.time()
            if clean:
                sets = []
                values = []
                for field, value in clean.items():
                    if field in ("enabled", "verify_tls"):
                        value = int(bool(value))
                    sets.append("%s = ?" % field)
                    values.append(value)
                sets.append("updated_at = ?")
                values.extend((now, gateway_id))
                store.execute(
                    "UPDATE gateways SET %s WHERE id = ?" % ", ".join(sets),
                    tuple(values))
            else:
                store.execute("UPDATE gateways SET updated_at = ? WHERE id = ?",
                              (now, gateway_id))
            _record_key_generation(store, gateway_id, validated_key_state)
            if "usage_dir" in clean and usage_dir_changed(row, candidate):
                _reset_ingest_state(store, gateway_id)
    except sqlite3.IntegrityError:
        raise ValueError("网关地址已存在")
    return public_gateway(store.gateway(gateway_id))


def _cleanup_gateway_remote_state(store, row, cfg=None, log=None):
    """删除网关时尽力清理网关侧服务 Key 与本地 gateway_state 命名空间秘密。"""
    base = str(row.get("base_url") or "").rstrip("/")
    identity = hashlib.sha256(base.encode("utf-8")).hexdigest()
    prefix = "gateway_state:%s:" % identity
    service_key = str(store.setting(prefix + "service_key") or "")
    service_key_id = str(store.setting(prefix + "service_key_id") or "")
    if not service_key_id:
        try:
            if str(store.setting("gateway_state_owner") or "") == identity:
                service_key_id = str(store.setting("gateway_service_key_id") or "")
                service_key = service_key or str(store.setting("gateway_service_key") or "")
        except Exception:
            pass
    if service_key_id and row.get("panel_password"):
        try:
            client_cfg = deepcopy(cfg or {})
            gateway_cfg = client_cfg.setdefault("gateway", {})
            gateway_cfg.update({
                "base_url": row.get("base_url") or "",
                "panel_password": row.get("panel_password") or "",
                "realm": row.get("realm") or "",
                "verify_tls": gateway_admin.gateway_verify_tls(row),
                "timeout_seconds": gateway_cfg.get("timeout_seconds", 5),
                "service_key_name": gateway_cfg.get("service_key_name", ""),
            })
            GatewayClient(client_cfg, store=None).delete_key(service_key_id)
        except Exception as exc:
            message = "网关 %s 服务 Key 远端清理失败：%s" % (
                row.get("id"), gateway_admin.redact_gateway_error(
                    exc, [row.get("panel_password")]))
            if log:
                log(message, level="WARN")
            else:
                _LOG.warning(message)
    deleted = False
    try:
        store.execute("DELETE FROM settings WHERE k LIKE ?", (prefix + "%",))
        deleted = True
    except Exception:
        deleted = False
    if not deleted:
        for suffix in ("service_key", "service_key_id", "previous_realm"):
            store.set_setting(prefix + suffix, "")
    try:
        if service_key and str(store.setting("gateway_service_key") or "") == service_key:
            store.set_setting("gateway_service_key", "")
            store.set_setting("gateway_service_key_id", "")
    except Exception:
        pass


def delete_gateway(store, gateway_id, cfg=None, log=None):
    """删除任意网关（软删除），不要求先停用，也不保留最少条数。

    删除后该网关不再参与模型同步、Key 下发与用量读取；历史用量事件按
    gateway_id 保留，重新添加同一地址会恢复原行与原始 gateway_id。
    同时尽力清理网关侧门户服务 Key 与本地保存的网关级秘密。
    """
    with store.transaction():
        row = store.gateway(gateway_id)
        if row is None or row.get("deleted_at") is not None:
            raise ValueError("网关不存在")
        now = time.time()
        store.execute(
            "UPDATE gateways SET deleted_at = ?, updated_at = ? WHERE id = ?",
            (now, now, gateway_id))
        remaining = len(store.list_gateways())
    try:
        _cleanup_gateway_remote_state(store, row, cfg=cfg, log=log)
    except Exception as exc:
        message = "网关 %s 删除后清理残留状态失败：%s" % (gateway_id, exc)
        if log:
            log(message, level="WARN")
        else:
            _LOG.warning(message)
    base_url = row.get("base_url", "")
    return {"deleted": gateway_id, "name": row.get("name", ""),
            "base_url": gateway_admin.sanitize_gateway_url(base_url) or "",
            "was_enabled": bool(row.get("enabled")),
            "remaining": remaining}


def test_gateway(store, cfg, gateway_id, log=None):
    """检测指定网关健康状态并写回存储。"""
    row = store.gateway(gateway_id)
    if row is None or row.get("deleted_at") is not None:
        raise ValueError("网关不存在")
    result = gateway_admin.test_gateway_connection(cfg, row, log=log)
    store.update_gateway_health(
        gateway_id, ok=result.get("ok"), error=result.get("error", ""))
    return result
