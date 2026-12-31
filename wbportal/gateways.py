"""多网关注册表：通过注入的 Store 管理网关并创建独立客户端。"""

from copy import deepcopy
import contextlib
import os

import wbportal.gateway_admin as gateway_admin
from wbportal.gateway import GatewayClient, GatewayError


def _client_gateway_id(client, index):
    value = getattr(client, "gateway_id", None)
    if isinstance(value, (int, str)) and value != "":
        return value
    return index + 1


class GatewayFanout(object):
    """把渠道与模型来源控制面调用扇出到全部启用网关。

    读取时固定复用首个成功的网关，保证同一轮同步的配置与账号来自同一台
    （read_session 内锁定源网关，失败即整轮失败而非混用其他网关）；
    写入（渠道配置、统一模型映射、回退链、账号动作）逐台执行并返回逐网关明细。
    """

    supports_fanout_snapshots = True

    def __init__(self, clients):
        self.clients = list(clients)
        self._preferred = None
        self._session_source = None
        self._session_active = False

    @contextlib.contextmanager
    def read_session(self):
        """在同一个同步轮次内固定读取源网关，避免跨网关混用配置与账号。"""
        previous = (self._session_source, self._session_active)
        self._session_source = self._preferred
        self._session_active = True
        try:
            yield self
        finally:
            self._session_source, self._session_active = previous

    def _ordered(self):
        if self._preferred is None or not 0 <= self._preferred < len(self.clients):
            return list(enumerate(self.clients))
        return [(self._preferred, self.clients[self._preferred])] + [
            (index, client) for index, client in enumerate(self.clients)
            if index != self._preferred]

    def _read(self, method, *args, **kwargs):
        errors = []
        if self._session_source is not None:
            if not 0 <= self._session_source < len(self.clients):
                self._session_source = None
            else:
                index = self._session_source
                try:
                    return getattr(self.clients[index], method)(*args, **kwargs)
                except Exception as exc:
                    errors.append(exc)
                    self._raise("读取渠道信息失败", errors)
        for index, client in self._ordered():
            try:
                result = getattr(client, method)(*args, **kwargs)
                self._preferred = index
                if self._session_active:
                    # None 既可能表示“尚未成功”，也可能表示“不在会话中”；
                    # 只用 _session_source 判空会导致首轮成功后仍不锁源。
                    self._session_source = index
                return result
            except Exception as exc:
                errors.append(exc)
        self._raise("读取渠道信息失败", errors)

    def _write(self, method, *args, **kwargs):
        results, errors = [], []
        for index, client in enumerate(self.clients):
            entry = {"gateway_id": _client_gateway_id(client, index), "ok": True,
                     "result": None, "error": ""}
            try:
                entry["result"] = getattr(client, method)(*args, **kwargs)
            except Exception as exc:
                entry["ok"] = False
                entry["error"] = str(exc) or exc.__class__.__name__
                errors.append(exc)
            results.append(entry)
        if errors:
            details = {"ok": False, "partial": any(item["ok"] for item in results),
                       "gateways": results}
            if len(self.clients) == 1 and len(errors) == 1:
                error = errors[0]
                try:
                    error.details = details
                except Exception:
                    pass
                raise error
            detail_text = "；".join(
                "网关 %s：%s" % (item["gateway_id"],
                                 "成功" if item["ok"] else item["error"])
                for item in results)
            raise GatewayError("部分网关渠道写入失败：%s" % detail_text, status=502,
                               code="gateway_fanout_partial", details=details)
        return {"ok": True, "gateways": results,
                "result": results[0]["result"] if results else None}

    def channel_accounts_by_gateway(self, provider):
        """按网关维度读取账号快照；会话内 primary 只能来自已锁定网关。"""
        results, errors = [], []
        primary = None
        primary_found = False
        locked = self._session_source if self._session_active else None
        if locked is not None and not 0 <= locked < len(self.clients):
            self._session_source = None
            locked = None
        ordered = self._ordered()
        if locked is not None:
            # 锁源网关必须先读且失败即整轮失败；其余网关仅用于分歧诊断，
            # 即使它们成功也绝不能取代本轮 primary。
            ordered = [(locked, self.clients[locked])] + [
                (index, client) for index, client in ordered if index != locked]
        for index, client in ordered:
            gateway_id = _client_gateway_id(client, index)
            try:
                data = client.channel_accounts(provider)
                results.append({"gateway_id": gateway_id, "ok": True,
                                "data": data, "error": ""})
                if not primary_found:
                    # None 也是已锁定网关的响应，由调用方判格式错误；
                    # 不能把 None 当成“尚未选定”再改用其他网关的数据。
                    primary = data
                    primary_found = True
                    self._preferred = index
                    if self._session_active:
                        self._session_source = index
            except Exception as exc:
                results.append({"gateway_id": gateway_id, "ok": False,
                                "data": None, "error": str(exc) or exc.__class__.__name__})
                errors.append(exc)
                if locked is not None and index == locked:
                    self._raise("读取渠道账号失败", errors)
        if not primary_found:
            self._raise("读取渠道账号失败", errors)
        return {"primary": primary, "gateways": results}

    @staticmethod
    def _raise(prefix, errors):
        if len(errors) == 1:
            raise errors[0]
        raise GatewayError("%s：%s" % (prefix, "；".join(
            str(item) or item.__class__.__name__ for item in errors)))

    def channel_config(self, provider):
        return self._read("channel_config", provider)

    def channel_accounts(self, provider):
        return self._read("channel_accounts", provider)

    def save_channel_config(self, provider, payload):
        return self._write("save_channel_config", provider, payload)

    def save_unified_models(self, mapping):
        return self._write("save_unified_models", mapping)

    def save_realm_fallback_chain(self, chain):
        return self._write("save_realm_fallback_chain", chain)

    def channel_account_action(self, provider, action, payload):
        return self._write("channel_account_action", provider, action, payload)


class GatewayRegistry(object):
    def __init__(self, cfg, store, log=None):
        self.cfg = cfg
        self.store = store
        self.log = log

    def ensure_default(self):
        """表为空时写入默认网关；单网关时迁移旧全局用量与游标。

        ``gateways_initialized`` 置位后不再自动补默认网关，这样管理员把网关
        全部删除到 0 条后，重启门户也不会凭空恢复一条连接。
        """
        setting = getattr(self.store, "setting", None)
        set_setting = getattr(self.store, "set_setting", None)
        initialized = bool(setting and setting("gateways_initialized") == "1")
        count = self.store.value("SELECT COUNT(*) FROM gateways")
        if count == 0:
            if initialized:
                return
            gateway = self.cfg["gateway"]
            row = self.store.upsert_gateway(
                name="默认网关",
                base_url=gateway["base_url"],
                public_base_url=gateway["public_base_url"],
                panel_password=gateway["panel_password"],
                realm=gateway["realm"],
                weight=1,
                enabled=True,
                verify_tls=bool(gateway.get("verify_tls", True)),
                sort=0,
                usage_dir=self.cfg.get("usage", {}).get("usage_dir", ""),
            )
            self.store.migrate_legacy_gateway_usage(row["id"])
        elif count == 1:
            rows = self.store.list_gateways()
            if rows:
                self.store.migrate_legacy_gateway_usage(rows[0]["id"])
        if set_setting and not initialized:
            set_setting("gateways_initialized", "1")

    def list_enabled(self):
        return self.store.list_gateways(only_enabled=True)

    def client(self, gateway_row):
        """使用网关连接参数创建客户端，不修改共享配置。"""
        cfg = deepcopy(self.cfg)
        if gateway_row.get("id") is not None:
            internal_row = self.store.gateway(gateway_row["id"])
            if internal_row is None:
                raise ValueError("网关不存在")
            if internal_row.get("deleted_at") is not None:
                raise ValueError("网关已删除")
            gateway_row = internal_row
        cfg["gateway"].update({
            "base_url": gateway_row["base_url"],
            "panel_password": gateway_row["panel_password"],
            "realm": gateway_row["realm"],
            "verify_tls": gateway_admin.gateway_verify_tls(gateway_row),
        })
        client = GatewayClient(cfg, self.store, log=self.log)
        try:
            client.gateway_id = gateway_row.get("id")
        except Exception:
            pass
        return client

    def resolve_usage_dir(self, gateway_row):
        """解析单个网关的使用目录，并拒绝启用网关间的非空目录冲突。"""
        usage_dir = gateway_row.get("usage_dir") or self.cfg.get("usage", {}).get("usage_dir", "")
        base_dir = self.cfg.get("_config_dir")
        seen = set()
        for enabled_row in self.list_enabled():
            resolved = enabled_row.get("usage_dir") or self.cfg.get("usage", {}).get("usage_dir", "")
            normalized = gateway_admin.normalize_usage_dir(resolved, base_dir)
            if normalized:
                if normalized in seen:
                    raise ValueError("多个启用网关解析到相同的 usage_dir: %s" % normalized)
                seen.add(normalized)
        return usage_dir
