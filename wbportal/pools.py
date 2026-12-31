"""跨渠道有序回退池与用户 Key 白名单。

本模块只操作门户控制面：读取池快照、调用既有网关管理接口并读回验证，
绝不代理模型流量，也不修改或部署网关。
"""

import heapq
import json
import logging
import time

from wbportal.gateway import GatewayError

_LOG = logging.getLogger(__name__)


def safe_json_obj(value):
    """安全解析 metadata_json；损坏或非对象值回退为空对象并记录告警。"""
    if isinstance(value, dict):
        return dict(value)
    if not value:
        return {}
    if not isinstance(value, str):
        _LOG.warning("忽略非字符串 metadata_json：%r", type(value).__name__)
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        _LOG.warning("忽略损坏的 metadata_json：%s", value[:120])
        return {}
    if isinstance(parsed, dict):
        return parsed
    _LOG.warning("忽略非对象 metadata_json：%s", value[:120])
    return {}


def _fanout_snapshots_enabled(gateway):
    base = getattr(gateway, "_gateway", gateway)
    return (getattr(base, "supports_fanout_snapshots", False) is True
            and callable(getattr(gateway, "channel_accounts_by_gateway", None)))


def _read_account_snapshots(gateway, provider):
    """按网关维度读取账号快照；非扇出客户端回退单次读取。"""
    if _fanout_snapshots_enabled(gateway):
        result = gateway.channel_accounts_by_gateway(provider)
        if not isinstance(result, dict) or "gateways" not in result:
            raise GatewayError("池成员读回响应格式异常", code="pool_readback_bad_response")
        gateways = result.get("gateways") or []
        for item in gateways:
            data = item.get("data")
            if item.get("ok") and (
                    not isinstance(data, dict) or not isinstance(data.get("accounts"), list)):
                item["ok"] = False
                item["error"] = "池成员读回响应格式异常"
        primary = result.get("primary")
        return {"primary": primary,
                "gateways": [{
                    "gateway_id": item.get("gateway_id"),
                    "ok": bool(item.get("ok")),
                    "data": item.get("data") if item.get("ok") else None,
                    "error": str(item.get("error") or ""),
                } for item in gateways]}
    data = gateway.channel_accounts(provider)
    if not isinstance(data, dict) or not isinstance(data.get("accounts"), list):
        raise GatewayError("池成员读回响应格式异常", code="pool_readback_bad_response")
    base = getattr(gateway, "_gateway", gateway)
    gateway_id = getattr(base, "gateway_id", None)
    return {"primary": data,
            "gateways": [{"gateway_id": gateway_id, "ok": True, "data": data, "error": ""}]}


def has_pools(store):
    """系统是否配置过任何池；停用池同样意味着已进入池迁移阶段。"""
    return bool(store.value("SELECT COUNT(*) FROM pools"))


def resolve_pool(store, user):
    """用户覆盖优先，其次套餐默认池；无配置返回 None。

    不使用“唯一启用池”隐式兜底，避免未配置池被误解释为无限制。
    """
    if not user:
        return None
    pool_id = user.get("pool_id")
    if pool_id is None:
        plan = store.plan(user.get("plan") or "free")
        pool_id = plan.get("pool_id") if plan else None
    return store.pool(pool_id) if pool_id is not None else None


def key_accounts(store, user):
    """返回池内启用且健康、scope 匹配账号 UID，按成员位置稳定排序。"""
    pool = resolve_pool(store, user)
    if not pool or not int(pool.get("enabled") or 0):
        return []
    rows = store.query(
        """SELECT a.uid FROM pool_members m
           JOIN channel_accounts a ON a.id=m.account_id
           JOIN pool_channels pc ON pc.pool_id=m.pool_id AND pc.channel_id=a.channel_id
           JOIN channels c ON c.id=a.channel_id
           WHERE m.pool_id=? AND m.enabled=1 AND pc.enabled=1 AND c.enabled=1
             AND a.enabled=1 AND a.scope=? AND lower(a.health) IN ('ok','healthy')
           ORDER BY m.position, m.account_id""",
        (pool["id"], pool.get("scope") or "text"))
    return [str(row["uid"]) for row in rows]


def key_access(store, user):
    """返回 (池, 账号 UID, 是否旧版无限制)。

    只有系统完全没有池时才保留旧版无限制；有池但用户无覆盖且套餐无默认池
    时返回空白名单，由 Key 生命周期统一停用。
    """
    unrestricted = not has_pools(store)
    pool = resolve_pool(store, user)
    accounts = key_accounts(store, user) if pool is not None else []
    return pool, accounts, unrestricted


def global_fallback_chain(store, desired_pool=None, desired_channels=None):
    """合并所有启用池的启用渠道子序列，返回确定性全局拓扑顺序。

    ``desired_pool`` / ``desired_channels`` 用于保存前的候选快照：同 ID 候选
    替换已存池，新池使用负临时 ID 参与收集，无需先落库再验证。
    """
    snapshots = []
    for row in store.list_pools():
        pool_id = int(row["id"])
        if desired_pool is not None and pool_id == int(desired_pool.get("id") or 0):
            continue
        if not int(row.get("enabled") or 0):
            continue
        channels = [dict(item) for item in store.query(
            """SELECT pc.channel_id, pc.priority, pc.enabled, c.realm, c.enabled AS channel_enabled
               FROM pool_channels pc JOIN channels c ON c.id=pc.channel_id
               WHERE pc.pool_id=? AND pc.enabled=1 AND c.enabled=1
               ORDER BY pc.priority, pc.channel_id""", (pool_id,))]
        snapshots.append((pool_id, channels))
    if desired_pool is not None and int(desired_pool.get("enabled") or 0):
        pool_id = int(desired_pool.get("id") or 0) or -1
        channels = [dict(item) for item in (desired_channels or [])
                    if int(item.get("enabled") or 0)
                    and int(item.get("channel_enabled", 1) or 0)]
        channels.sort(key=lambda item: (int(item.get("priority") or 0),
                                        int(item.get("channel_id") or 0)))
        snapshots.append((pool_id, channels))

    nodes, edges, indegree = {}, {}, {}
    for _, channels in snapshots:
        sequence = []
        for row in channels:
            channel_id = int(row["channel_id"])
            realm = str(row["realm"])
            nodes[channel_id] = realm
            indegree.setdefault(channel_id, 0)
            edges.setdefault(channel_id, set())
            sequence.append(channel_id)
        for before, after in zip(sequence, sequence[1:]):
            if after not in edges[before]:
                edges[before].add(after)
                indegree[after] = indegree.get(after, 0) + 1

    ready = [(nodes[channel_id], channel_id) for channel_id, degree in indegree.items()
             if degree == 0]
    heapq.heapify(ready)
    ordered = []
    while ready:
        _, channel_id = heapq.heappop(ready)
        ordered.append(nodes[channel_id])
        for following in sorted(edges[channel_id],
                                key=lambda item: (nodes[item], item)):
            indegree[following] -= 1
            if indegree[following] == 0:
                heapq.heappush(ready, (nodes[following], following))
    if len(ordered) != len(nodes):
        conflicted = sorted(nodes[channel_id] for channel_id, degree in indegree.items()
                            if degree > 0)
        raise GatewayError("负载池全局回退顺序冲突（存在循环依赖）：%s" %
                           " → ".join(conflicted), status=409, code="pool_order_conflict")
    return ordered


def _snapshot(store, pool_id):
    pool = store.pool(pool_id)
    if pool is None:
        raise GatewayError("负载池不存在", status=404, code="pool_not_found")
    channels = [dict(row) for row in store.query(
        """SELECT pc.*, c.provider, c.realm, c.name, c.enabled AS channel_enabled
           FROM pool_channels pc JOIN channels c ON c.id=pc.channel_id
           WHERE pc.pool_id=? ORDER BY pc.priority""", (pool_id,))]
    members = [dict(row) for row in store.query(
        """SELECT m.*, a.channel_id, a.uid, a.nickname, a.group_name, a.weight AS account_weight,
                  a.metadata_json, a.scope, a.enabled AS account_enabled, a.health,
                  c.provider, c.realm, c.enabled AS channel_enabled
           FROM pool_members m JOIN channel_accounts a ON a.id=m.account_id
           JOIN channels c ON c.id=a.channel_id
           WHERE m.pool_id=? ORDER BY m.position, m.account_id""", (pool_id,))]
    for member in members:
        metadata = safe_json_obj(member.get("metadata_json"))
        member["desired_group"] = str(metadata.get("desired_group", member["group_name"]) or "")
    return pool, channels, members


class LeasedGateway(object):
    """每次网关调用前条件续租；owner 丢失后不再发起后续副作用。"""

    def __init__(self, store, gateway, lease, lost=None):
        self._store = store
        self._gateway = gateway
        self._lease = lease
        self._lost = lost

    def check(self):
        if self._lost is not None and self._lost.is_set():
            raise GatewayError("渠道操作租约已丢失，停止后续网关副作用", status=409,
                               code="gateway_operation_conflict")
        self._store.renew_gateway_operation(self._lease)

    def __getattr__(self, name):
        attribute = getattr(self._gateway, name)
        if not callable(attribute):
            return attribute

        def call(*args, **kwargs):
            self.check()
            return attribute(*args, **kwargs)

        return call


def _sync_snapshot(store, gateway, pool, channels, members, removed_members=None,
                   realm_fallback_chain=None):
    """按门户快照下发并读回；供保存前验证与普通同步共用。"""
    removed_members = list(removed_members or [])
    enabled = bool(int(pool.get("enabled") or 0))
    chain = (global_fallback_chain(store) if realm_fallback_chain is None
             else list(realm_fallback_chain))
    # 空候选绝不覆盖其他池正在使用的全局顺序；非空链由网关自身读回校验。
    if chain:
        gateway.save_realm_fallback_chain(chain)
    skipped = []
    drift = []
    executed = []
    channel_map = {int(row["channel_id"]): row for row in channels}
    previous_state = {}
    # 被移除成员也会先收到 disable；读回/校验失败时必须能恢复原启停。
    for member in list(members) + removed_members:
        uid = str(member["uid"])
        previous_state[uid] = {
            "provider": str(member.get("provider") or ""),
            "group": str(member.get("group_name") or ""),
            "weight": int(member.get("account_weight", member.get("weight") or 1) or 1),
            "enabled": bool(member.get("account_enabled", True)),
        }

    def run_action(provider, action, payload):
        try:
            result = gateway.channel_account_action(provider, action, payload)
        except Exception as exc:
            executed_before = list(executed)
            restored = rollback()
            try:
                details = getattr(exc, "details", None)
                if not isinstance(details, dict):
                    details = {}
                details.setdefault("executed_actions", executed_before)
                details.setdefault("compensation", restored)
                exc.details = details
            except Exception:
                pass
            raise
        executed.append({"provider": provider, "action": action,
                         "uid": str(payload.get("uid") or ""),
                         "payload": dict(payload)})
        return result

    def rollback():
        """读回冲突时尽力恢复门户快照中的旧分组/权重/启停。"""
        restored = []
        for item in reversed(executed):
            previous = previous_state.get(item["uid"])
            if not previous:
                continue
            provider, uid = item["provider"], item["uid"]
            try:
                if item["action"] == "group":
                    old = str(previous["group"])
                    if old != str(item["payload"].get("group") or ""):
                        gateway.channel_account_action(provider, "group",
                                                       {"uid": uid, "group": old})
                        restored.append({"uid": uid, "field": "group", "value": old})
                elif item["action"] == "weight":
                    old = int(previous["weight"])
                    if old != int(item["payload"].get("weight") or 0):
                        gateway.channel_account_action(provider, "weight",
                                                       {"uid": uid, "weight": old})
                        restored.append({"uid": uid, "field": "weight", "value": old})
                elif item["action"] in ("enable", "disable"):
                    desired = item["action"] == "enable"
                    if bool(previous["enabled"]) != desired:
                        action = "enable" if previous["enabled"] else "disable"
                        gateway.channel_account_action(provider, action, {"uid": uid})
                        restored.append({"uid": uid, "field": "enabled",
                                         "value": previous["enabled"]})
            except Exception as exc:
                _LOG.warning("池同步失败后补偿账号 %s/%s 失败：%s", provider, uid, exc)
        return restored

    def fail(message, gateway_reports=None, failures=None):
        restored = rollback()
        error = GatewayError(message, code="pool_member_not_applied")
        error.details = {"executed_actions": list(executed), "compensation": restored,
                         "gateways": gateway_reports or [], "failures": failures or []}
        raise error

    for member in members:
        channel = channel_map.get(int(member["channel_id"]))
        provider = str(member.get("provider") or (channel or {}).get("provider") or "")
        desired_enabled = bool(enabled and int(member.get("enabled") or 0)
                               and int(member.get("account_enabled", 1) or 0)
                               and int(member.get("channel_enabled", 1) or 0)
                               and int((channel or {}).get("enabled", 1) or 0))
        if provider == "codearts":
            # 部署网关没有分组/权重路由，绝不调用；只记录 unsupported/skipped。
            run_action(provider, "enable" if desired_enabled else "disable",
                       {"uid": member["uid"]})
            for capability in ("group", "weight"):
                skipped.append({"provider": provider, "uid": member["uid"],
                                "capability": capability, "status": "unsupported",
                                "skipped": True})
            continue
        group = str(member.get("desired_group", member.get("group_name")) or "")
        if str(member.get("group_name") or "") != group:
            drift.append({"uid": member["uid"], "provider": provider, "field": "group",
                          "expected": group, "observed": str(member.get("group_name") or "")})
        # 空字符串同样显式下发，用于清空已有分组；不能把空分组当作“无需下发”。
        run_action(provider, "group", {"uid": member["uid"], "group": group})
        run_action(
            provider, "weight", {"uid": member["uid"],
                                 "weight": int(member.get("weight") or 1)})
        run_action(provider, "enable" if desired_enabled else "disable",
                   {"uid": member["uid"]})

    # 保存池时精确停用被移除的旧成员，避免无池 Key 的空白名单重新用到它们。
    for member in removed_members:
        run_action(member["provider"], "disable", {"uid": member["uid"]})

    snapshots = {}
    gateway_reports = []
    for provider in sorted({str(member["provider"]) for member in list(members) + removed_members}):
        try:
            data = _read_account_snapshots(gateway, provider)
        except Exception as exc:
            # 真实 GatewayFanout 在所有网关读回失败时会直接抛错，而不是返回
            # 逐网关失败字典；该路径同样必须补偿已经执行的账号动作。
            restored = rollback()
            try:
                details = getattr(exc, "details", None)
                if not isinstance(details, dict):
                    details = {}
                details.setdefault("executed_actions", list(executed))
                details.setdefault("compensation", restored)
                details.setdefault("gateways", list(gateway_reports))
                exc.details = details
            except Exception:
                pass
            raise
        gateways = data.get("gateways") or []
        for item in gateways:
            gateway_reports.append({"provider": provider,
                                    "gateway_id": item.get("gateway_id"),
                                    "ok": bool(item.get("ok")),
                                    "error": str(item.get("error") or "")})
        failed = [item for item in gateways if not item.get("ok")]
        if failed:
            fail("池成员读回失败：%s" % "；".join(
                "网关 %s：%s" % (item.get("gateway_id"), item.get("error"))
                for item in failed), gateway_reports=gateway_reports)
        snapshots[provider] = [{
            "gateway_id": item.get("gateway_id"),
            "accounts": {str(row.get("uid") or ""): row
                         for row in ((item.get("data") or {}).get("accounts") or [])},
        } for item in gateways]
    verified = []
    failures = []
    for member in members:
        channel = channel_map.get(int(member["channel_id"])) or {}
        expected_enabled = bool(enabled and int(member.get("enabled") or 0)
                                and int(member.get("account_enabled", 1) or 0)
                                and int(member.get("channel_enabled", 1) or 0)
                                and int(channel.get("enabled", 1) or 0))
        for gateway_snapshot in snapshots.get(str(member["provider"]), []):
            fresh = gateway_snapshot["accounts"].get(str(member["uid"]))
            gateway_id = gateway_snapshot.get("gateway_id")
            if fresh is None or bool(fresh.get("enabled")) != expected_enabled:
                failures.append({"gateway_id": gateway_id, "uid": member["uid"],
                                 "field": "enabled", "error": "池成员启停同步未生效：%s" % member["uid"]})
                continue
            if member["provider"] != "codearts":
                desired_group = str(member.get("desired_group", member.get("group_name")) or "")
                if str(fresh.get("group_name") or "") != desired_group:
                    failures.append({"gateway_id": gateway_id, "uid": member["uid"],
                                     "field": "group",
                                     "error": "池成员分组同步未生效：%s" % member["uid"]})
                if int(fresh.get("weight") or 0) != int(member.get("weight") or 1):
                    failures.append({"gateway_id": gateway_id, "uid": member["uid"],
                                     "field": "weight",
                                     "error": "池成员权重同步未生效：%s" % member["uid"]})
        if not failures:
            verified.append({"account_id": int(member["account_id"]), "uid": member["uid"],
                             "provider": member["provider"], "enabled": expected_enabled,
                             "group": str(member.get("desired_group", member.get("group_name")) or "")})
    removed_verified = []
    for member in removed_members:
        for gateway_snapshot in snapshots.get(str(member["provider"]), []):
            fresh = gateway_snapshot["accounts"].get(str(member["uid"]))
            if fresh is None or bool(fresh.get("enabled")):
                failures.append({"gateway_id": gateway_snapshot.get("gateway_id"),
                                 "uid": member["uid"], "field": "enabled",
                                 "error": "移出池账号停用未生效：%s" % member["uid"]})
        if not failures:
            removed_verified.append({"account_id": int(member["account_id"]),
                                     "uid": member["uid"],
                                     "provider": member["provider"], "enabled": False})
    if failures:
        message = failures[0]["error"]
        if failures[0].get("gateway_id") is not None:
            message = "网关 %s：%s" % (failures[0]["gateway_id"], message)
        fail(message, gateway_reports=gateway_reports, failures=failures)
    return {"ok": True, "pool_id": int(pool.get("id") or 0), "realm_fallback_chain": chain,
            "members": verified, "removed_members": removed_verified, "skipped": skipped,
            "drift": drift, "gateways": gateway_reports}


def _apply_sync_snapshot(store, result):
    """网关确认后，在调用方的短事务内写回有效启停与观察元数据。"""
    for item in result.get("members") or []:
        current = store.channel_account(item["account_id"])
        if current is None:
            _LOG.warning("池成员账号已不存在，跳过写回：%s", item.get("account_id"))
            continue
        metadata = safe_json_obj((current or {}).get("metadata_json"))
        metadata["gateway_enabled"] = bool(item["enabled"])
        metadata["gateway_group"] = str(item.get("group") or "")
        # 只更新有效启停的观察值；账号自身手动/自动启停意图保持不变。
        store.update_channel_account(item["account_id"], metadata_json=json.dumps(
            metadata, ensure_ascii=False))
    for item in result.get("removed_members") or []:
        if store.channel_account(item["account_id"]) is None:
            continue
        store.update_channel_account(item["account_id"], enabled=0)


def _safe_int(value, default=0):
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return default


def apply_health(store, gateway, channel_id, health="unknown"):
    """推进渠道账号健康状态机；网关确认成功后才改变本地启停和控制来源。

    快照中的 disabled/enabled 只表示网关观察值，不能覆盖手动或自动控制标记。
    返回逐账号动作与网关漂移，供周期同步持久化和管理端展示。
    """
    channel = store.one("SELECT * FROM channels WHERE id=?", (channel_id,))
    if channel is None:
        raise GatewayError("渠道不存在", status=404, code="channel_not_found")
    channel = dict(channel)
    value = str(health or "unknown").lower()
    channel_outcome = ("failed" if value in ("failed", "failure", "error", "unhealthy")
                       else "healthy" if value in ("healthy", "ok", "success") else "unknown")
    result = {"ok": True, "channel_id": int(channel_id), "health": channel_outcome,
              "accounts": [], "actions": [], "drift": []}
    health_map = health if isinstance(health, dict) else {}
    rows = list(store.query("SELECT * FROM channel_accounts WHERE channel_id=? ORDER BY id",
                            (channel_id,)))
    for row in rows:
        try:
            account = dict(row)
            metadata = safe_json_obj(account.get("metadata_json"))
            gateway_enabled = bool(metadata.get("gateway_enabled", account["enabled"]))
            if gateway_enabled != bool(account["enabled"]):
                result["drift"].append({"channel_id": int(channel_id), "uid": account["uid"],
                                        "field": "enabled", "gateway": gateway_enabled,
                                        "portal": bool(account["enabled"]),
                                        "disabled_source": metadata.get("disabled_source") or ""})
            failures = _safe_int(account.get("consecutive_failures"))
            successes = _safe_int(account.get("consecutive_successes"))
            raw_outcome = str(health_map.get(account["uid"], channel_outcome) or "unknown").lower()
            outcome = ("failed" if raw_outcome in ("failed", "failure", "error", "unhealthy")
                       else "healthy" if raw_outcome in ("healthy", "ok", "success") else "unknown")
            if outcome == "failed":
                failures, successes = failures + 1, 0
            elif outcome == "healthy":
                failures, successes = 0, successes + 1
            updates = {"health": outcome if outcome != "unknown" else account["health"],
                       "consecutive_failures": failures, "consecutive_successes": successes,
                       "last_seen_at": time.time()}
            source = str(metadata.get("disabled_source") or "")
            action = None
            threshold = None
            if (int(account.get("auto_managed") or 0) and source != "manual"
                    and not metadata.get("pending_action")):
                policy_row = store.one(
                    """SELECT p.auto_health_enabled, p.failure_threshold, p.recovery_threshold
                       FROM pool_members m JOIN pools p ON p.id=m.pool_id
                       WHERE m.account_id=? ORDER BY p.id LIMIT 1""", (account["id"],))
                policy = dict(policy_row or {
                    "auto_health_enabled": 1, "failure_threshold": 5,
                    "recovery_threshold": 3})
                if _safe_int(policy.get("auto_health_enabled"), 1):
                    if (outcome == "failed" and failures >= _safe_int(
                            policy.get("failure_threshold"), 5) and account["enabled"]):
                        action = "disable"
                        threshold = _safe_int(policy.get("failure_threshold"), 5)
                    elif (outcome == "healthy" and successes >= _safe_int(
                            policy.get("recovery_threshold"), 3) and source == "auto"):
                        action = "enable"
                        threshold = _safe_int(policy.get("recovery_threshold"), 3)
            if action:
                detail = {"channel_id": int(channel_id), "provider": channel["provider"],
                          "uid": account["uid"], "action": action, "threshold": threshold,
                          "consecutive_failures": failures,
                          "consecutive_successes": successes}
                try:
                    acted = gateway.channel_account_action(channel["provider"], action,
                                                           {"uid": account["uid"]})
                    if isinstance(acted, dict) and acted.get("ok") is False:
                        raise GatewayError("网关未确认自动账号操作",
                                           code="auto_health_unconfirmed")
                    enabled = action == "enable"
                    if enabled:
                        metadata.pop("disabled_source", None)
                    else:
                        metadata["disabled_source"] = "auto"
                    metadata["gateway_enabled"] = enabled
                    updates.update({"enabled": int(enabled), "consecutive_failures": 0,
                                    "consecutive_successes": 0, "metadata_json": json.dumps(
                                        metadata, ensure_ascii=False)})
                    with store.transaction():
                        store.update_channel_account_if(
                            account["id"], channel_id, account["uid"],
                            account["metadata_json"], **updates)
                        # 审计与本地状态同事务；条件更新失败时绝不会写入成功审计。
                        store.audit(None, "system", "channel_auto_%s_success" % action,
                                    target="channel:%d:account:%s" % (channel_id, account["uid"]),
                                    detail=json.dumps(dict(detail, result="success"),
                                                      ensure_ascii=False))
                    detail["result"] = "success"
                except Exception as exc:
                    detail.update({"result": "failed", "error": str(exc)[:500]})
                    with store.transaction():
                        try:
                            store.update_channel_account_if(
                                account["id"], channel_id, account["uid"],
                                account["metadata_json"], **updates)
                        except ValueError:
                            # 快照已替换账号版本：保留新状态，只记录失败审计。
                            pass
                        store.audit(None, "system", "channel_auto_%s_failed" % action,
                                    target="channel:%d:account:%s" % (channel_id, account["uid"]),
                                    detail=json.dumps(detail, ensure_ascii=False))
                    result["ok"] = False
                result["actions"].append(detail)
            else:
                store.update_channel_account_if(
                    account["id"], channel_id, account["uid"], account["metadata_json"],
                    **updates)
            current_row = store.one(
                "SELECT * FROM channel_accounts WHERE channel_id=? AND uid=?",
                (channel_id, account["uid"]))
            if current_row is None:
                _LOG.warning("渠道 %s 账号 %s 在健康更新期间已删除，跳过结果写回",
                             channel_id, account["uid"])
                continue
            current = dict(current_row)
            result["accounts"].append({"id": current["id"], "uid": current["uid"],
                                       "enabled": bool(current["enabled"]),
                                       "consecutive_failures": current["consecutive_failures"],
                                       "consecutive_successes": current["consecutive_successes"]})
        except Exception as exc:
            _LOG.warning("渠道 %s 账号健康更新异常（uid=%s）：%s",
                         channel_id, row["uid"] if "uid" in row else "?",
                         exc)
            result["ok"] = False
    return result


def sync_pool(store, gateway, pool_id):
    """同步池渠道顺序、成员分组/权重/启停；不覆盖任何 API Key。"""
    scope = "pool_sync:%d" % int(pool_id)
    with store.transaction():
        lease = store.claim_gateway_operation(scope)
        pool, channels, members = _snapshot(store, pool_id)
        chain = global_fallback_chain(store)
    try:
        with store.keep_gateway_operation_alive(lease) as lost:
            guarded = LeasedGateway(store, gateway, lease, lost)
            result = _sync_snapshot(store, guarded, pool, channels, members,
                                    realm_fallback_chain=chain)
            guarded.check()
        with store.transaction():
            store.finish_gateway_operation(lease)
            _apply_sync_snapshot(store, result)
        return result
    except Exception:
        with store.transaction():
            store.release_gateway_operation(lease)
        raise
