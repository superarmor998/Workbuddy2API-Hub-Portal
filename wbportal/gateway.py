"""网关管理面客户端（门户 → WorkBuddy2API-Hub）。

只使用网关**已经存在**的接口，因此不需要改动网关源码：

* ``POST /panel/login``          面板口令换令牌（``X-Panel-Token``）
* ``GET  /settings``             读取 Key 列表（含 id / masked / 限额）
* ``POST /settings/save``        以 upsert 语义写单个 Key（``deleted_api_key_ids=[]``）
* ``GET  /v1/models``            真实模型目录（需要一把 API Key）
* ``GET  /usage/recent``         最近请求（可按 Key 过滤）
* ``GET  /health``               连通性 / 就绪模型

关键细节：``/settings/save`` 默认是「替换语义」——提交里没提到的 Key 会被
软删。门户一律带 ``deleted_api_key_ids: []`` 走 upsert，并且只提交要改的
那一行；其余字段留空（``key`` 留空时网关会取存储里的现值），因此不会把
用户手工在面板里配的 realm / 账号白名单 / 名称冲掉。
"""

import hashlib
import http.client
import json
import logging
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import wbportal.security as security

_LOG = logging.getLogger(__name__)


def gateway_verify_tls(gateway_row):
    """统一解析 verify_tls；缺省或非法值一律按启用证书校验处理。"""
    if isinstance(gateway_row, bool):
        return gateway_row
    if not isinstance(gateway_row, dict):
        return True
    value = gateway_row.get("verify_tls")
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in ("0", "false", "no", "off")
    return True


class GatewayRedirectBlocked(Exception):
    pass


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止网关连接跟随任何重定向，避免签名/面板请求被导向未确认地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        old_origin = (old.scheme.lower(), (old.hostname or "").lower(), old.port)
        new_origin = (new.scheme.lower(), (new.hostname or "").lower(), new.port)
        if old_origin != new_origin:
            raise GatewayRedirectBlocked("网关返回了跨主机重定向，已拒绝")
        raise GatewayRedirectBlocked("网关返回了 %d 重定向，已按禁止重定向策略拒绝" % code)


class GatewayError(Exception):
    def __init__(self, message, status=502, code="gateway_error", path="",
                 error_type="", reset_at=None, retry_after=None, details=None):
        Exception.__init__(self, message)
        self.message = message
        self.status = int(status or 502)
        self.code = code
        self.path = path
        self.error_type = error_type
        self.reset_at = reset_at
        self.retry_after = retry_after
        self.details = details


class UsageRows(list):
    """带分页元数据的用量行列表，兼容调用方按普通 list 使用。"""

    def __init__(self, *args, **kwargs):
        list.__init__(self, *args, **kwargs)
        self.total = 0
        self.total_pages = 0
        self.has_more = False
        self.truncated = False
        self.pages_fetched = 0


def _error_message(payload, fallback):
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict) and error.get("message"):
            return str(error["message"])
        if isinstance(error, str):
            return error
        if payload.get("message"):
            return str(payload["message"])
    return fallback


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


_CHANNEL_PROVIDERS = ("workbuddy", "codearts", "raccoon")
_SECRET_FIELDS = {
    "key", "api_key", "apikey", "token", "access_token", "accesstoken",
    "refreshtoken", "refresh_token", "client_secret", "clientsecret",
    "password", "passwd", "secret", "authorization", "credential", "credentials",
    "cookie", "cookies", "private_key", "privatekey", "sessiontoken", "session_token",
    "session_key", "access_key", "accesskey", "secret_access_key", "signing_key",
    "signing_secret", "dpop_private_key", "dpop_key", "code_verifier", "verifier",
    "pkce_verifier", "client_key", "auth_key", "bearer", "jwt", "otp",
}


def _provider_name(provider):
    provider = str(provider or "").strip().lower()
    if provider not in _CHANNEL_PROVIDERS:
        raise ValueError("不支持的渠道供应商")
    return provider


def _field_tokens(name):
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name or ""))
    return [part for part in re.split(r"[^a-z0-9]+", text.lower()) if part]


def _is_secret_field(name):
    text = str(name or "").strip().lower().replace("-", "_")
    tokens = _field_tokens(name)
    if text in _SECRET_FIELDS:
        return True
    if not tokens:
        return False
    if tokens[-1] in ("password", "passwd", "secret", "token", "credential",
                      "credentials", "authorization", "cookie", "cookies", "verifier"):
        return True
    if len(tokens) >= 2 and tokens[-1] == "key":
        # 公钥可用于签名校验；其余 *key（含 x-api-key、secretKey、encryptionKey）
        # 默认按秘密处理，避免依赖有限枚举。
        return tokens[-2:] != ["public", "key"]
    return False


def _public_value(value, prefix="", secrets=None):
    """递归剔除秘密值；JSON 元数据先解析再脱敏，只返回 ``secrets_set`` 路径标记。"""
    secrets = secrets if secrets is not None else {}
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            path = "%s.%s" % (prefix, key) if prefix else str(key)
            if _is_secret_field(key):
                if item not in (None, "", [], {}):
                    secrets[path] = True
                continue
            if str(key).strip().lower().replace("-", "_") in ("metadata_json", "metadatajson"):
                if isinstance(item, str):
                    try:
                        item = json.loads(item)
                    except (TypeError, ValueError):
                        # 无法解析的元数据可能夹带明文秘密，不进入门户缓存。
                        secrets[path] = True
                        continue
            result[key] = _public_value(item, path, secrets)[0]
        return result, secrets
    if isinstance(value, list):
        return [_public_value(item, "%s.%d" % (prefix, index), secrets)[0]
                for index, item in enumerate(value)], secrets
    return value, secrets


class GatewayClient(object):
    def __init__(self, cfg, store, log=None):
        gateway = cfg["gateway"]
        self.cfg = cfg
        self.store = store
        self.base = str(gateway["base_url"]).rstrip("/")
        self.password = gateway["panel_password"]
        self.timeout = float(gateway["timeout_seconds"])
        self.verify_tls = gateway_verify_tls(gateway)
        self.realm = gateway.get("realm", "")
        self.service_key_name = str(gateway["service_key_name"] or "").strip()
        self.allow_private_targets = bool(
            (cfg.get("security") or {}).get("allow_private_targets", False))
        self.log = log or (lambda message, level="INFO": None)
        self._lock = threading.RLock()
        self._token = ""
        self._token_at = 0.0
        self._service_key = ""
        self.last_catalog_meta = {}

    def reload_config(self, cfg):
        """网页修改网关设置后热更新连接参数，并丢弃旧会话/服务 Key 缓存。"""
        old_base = self.base
        old_realm = self.realm
        gateway = cfg["gateway"]
        self.base = str(gateway["base_url"]).rstrip("/")
        self.password = str(gateway.get("panel_password") or "")
        self.realm = str(gateway.get("realm") or "").strip().lower()
        self.timeout = float(gateway.get("timeout_seconds") or 15)
        self.verify_tls = gateway_verify_tls(gateway)
        self.allow_private_targets = bool(
            (cfg.get("security") or {}).get("allow_private_targets", False))
        self._token = ""
        self._token_at = 0.0
        self._service_key = ""
        self.last_catalog_meta = {}
        if old_base == self.base and old_realm and old_realm != self.realm:
            # service.py 仍写旧的全局字段；同一网关的 realm 热更新将其迁入本网关。
            self._set_gateway_setting("previous_realm", old_realm)

    def _gateway_identity(self):
        return hashlib.sha256(self.base.encode("utf-8")).hexdigest()

    def _gateway_setting_name(self, field):
        return "gateway_state:%s:%s" % (self._gateway_identity(), field)

    def _gateway_setting(self, field, legacy_name=None):
        """按网关读取状态；仅未归属或归属于本网关时兼容旧全局状态。"""
        name = self._gateway_setting_name(field)
        stored = self.store.setting(name)
        if stored is not None:
            return stored
        owner = str(self.store.setting("gateway_state_owner") or "")
        legacy = None
        if legacy_name and owner in ("", self._gateway_identity()):
            legacy = self.store.setting(legacy_name)
        stored = str(legacy or "")
        self.store.set_setting(name, stored)
        return stored

    def _set_gateway_setting(self, field, value):
        self.store.set_setting(self._gateway_setting_name(field), str(value or ""))
        self.store.set_setting("gateway_state_owner", self._gateway_identity())

    def _save_service_key_state(self, secret, key_id):
        self._set_gateway_setting("service_key", secret)
        self._set_gateway_setting("service_key_id", key_id)
        # 保留旧字段供单网关兼容代码/备份使用；多网关运行时只信命名空间。
        self.store.set_setting("gateway_service_key", secret)
        self.store.set_setting("gateway_service_key_id", key_id)

    def _clear_service_key_state(self, secret):
        self._set_gateway_setting("service_key", "")
        self._set_gateway_setting("service_key_id", "")
        # 不清掉另一网关留下的全局镜像。
        if str(self.store.setting("gateway_service_key") or "") == secret:
            self.store.set_setting("gateway_service_key", "")
            self.store.set_setting("gateway_service_key_id", "")

    # ------------------------------------------------------------ HTTP 底座
    def _context(self):
        if not self.verify_tls:
            return ssl._create_unverified_context()
        return ssl.create_default_context()

    MAX_RESPONSE_BYTES = 32 * 1024 * 1024

    def _read_limited(self, response, path):
        limit = int(getattr(self, "MAX_RESPONSE_BYTES", 32 * 1024 * 1024) or 0)
        length_value = None
        try:
            length_value = response.headers.get("Content-Length")
        except Exception:
            length_value = None
        if length_value is not None:
            try:
                declared = int(str(length_value).strip())
            except (TypeError, ValueError):
                declared = None
            if declared is not None and limit and declared > limit:
                raise GatewayError(
                    "网关响应超过大小上限（%d 字节）" % limit,
                    status=502, code="gateway_response_too_large", path=path)
        if limit:
            body = response.read(limit + 1)
            if len(body) > limit:
                raise GatewayError(
                    "网关响应超过大小上限（%d 字节）" % limit,
                    status=502, code="gateway_response_too_large", path=path)
            return body
        return response.read()

    def _ensure_target_allowed(self, path):
        """请求前重新解析目标主机，拒绝 DNS rebinding 到回环/私网/元数据等地址。"""
        host = urllib.parse.urlsplit(self.base).hostname
        try:
            security.validate_outbound_host(
                host, allow_private=self.allow_private_targets)
        except ValueError as exc:
            raise GatewayError("网关目标地址被拒绝：%s" % exc, status=502,
                               code="gateway_target_blocked", path=path)

    def _raw(self, method, path, payload=None, headers=None, timeout=None):
        self._ensure_target_allowed(path)
        url = self.base + path
        data = None
        head = {"Accept": "application/json", "User-Agent": "WorkBuddy2API-Hub-Portal/1.0"}
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            head["Content-Type"] = "application/json"
        head.update(headers or {})
        request = urllib.request.Request(url, data=data, headers=head, method=method)
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._context()), _SafeRedirectHandler())
        try:
            with opener.open(request, timeout=timeout or self.timeout) as response:
                body = self._read_limited(response, path)
                status = getattr(response, "status", 200)
        except GatewayRedirectBlocked as exc:
            raise GatewayError(str(exc), status=502, code="gateway_redirect_blocked", path=path)
        except urllib.error.HTTPError as exc:
            try:
                try:
                    body = self._read_limited(exc, path) or b""
                except (http.client.HTTPException, ssl.SSLError, TimeoutError,
                        OSError) as read_exc:
                    raise GatewayError("网关错误响应读取失败（%s）：%s" % (path, read_exc),
                                       status=502, code="gateway_bad_response", path=path)
            finally:
                exc.close()
            status = exc.code
            response_headers = exc.headers or {}
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise GatewayError("无法连接网关（%s）：%s" % (self.base, reason),
                               status=502, code="gateway_unreachable", path=path)
        except http.client.HTTPException as exc:
            raise GatewayError("网关响应异常（%s）：%s" % (path, exc), status=502,
                               code="gateway_bad_response", path=path)
        except (ssl.SSLError, TimeoutError) as exc:
            raise GatewayError("网关连接超时或 TLS 失败（%s）：%s" % (path, exc), status=502,
                               code="gateway_unreachable", path=path)
        except (OSError, ValueError) as exc:
            raise GatewayError("网关请求失败（%s）：%s" % (path, exc), status=502,
                               code="gateway_unreachable", path=path)
        else:
            response_headers = getattr(response, "headers", {}) or {}
        if status in (204, 205):
            return {}
        parsed = None
        if body:
            try:
                parsed = json.loads(body.decode("utf-8", "replace"))
            except ValueError:
                parsed = None
        if status >= 400:
            message = _error_message(parsed, "网关返回 HTTP %d" % status)
            code = "gateway_%d" % status
            error_type = ""
            reset_at = None
            if isinstance(parsed, dict):
                error = parsed.get("error")
                if isinstance(error, dict):
                    error_type = str(error.get("type") or "")
                    reset_at = error.get("reset_at") or parsed.get("reset_at")
                elif parsed.get("reset_at"):
                    reset_at = parsed.get("reset_at")
            if status == 401:
                code = "gateway_unauthorized"
            elif status == 403:
                code = "gateway_forbidden"
            elif status == 429:
                code = "gateway_rate_limited"
            retry_after = response_headers.get("Retry-After")
            raise GatewayError(message, status=status, code=code, path=path,
                               error_type=error_type, reset_at=reset_at,
                               retry_after=retry_after)
        if parsed is None:
            message = "网关返回了空响应" if not body else "网关返回了非 JSON 内容"
            raise GatewayError(message, status=502, code="gateway_bad_response", path=path)
        return parsed

    # ------------------------------------------------------------ 面板会话
    def _login(self):
        if not self.password:
            raise GatewayError(
                "未配置网关面板口令：请设置环境变量 WB_PANEL_PASSWORD（或配置 "
                "gateway.panel_password），它必须与网关看板的登录密码一致",
                status=500, code="gateway_password_missing")
        payload = self._raw("POST", "/panel/login", {"password": self.password})
        token = str((payload or {}).get("token") or "").strip()
        if not token:
            raise GatewayError("网关未返回面板令牌", status=502, code="gateway_no_token")
        self._token = token
        self._token_at = time.time()
        if (payload or {}).get("using_default_password"):
            self.log("网关仍在使用默认面板口令 admin，请尽快修改", level="WARN")
        return token

    def _panel_token(self, force=False):
        with self._lock:
            if force or not self._token or time.time() - self._token_at > 45 * 60:
                self._login()
            return self._token

    def _panel_call(self, method, path, payload=None, extra_headers=None):
        token = self._panel_token()
        headers = {"X-Panel-Token": token}
        headers.update(extra_headers or {})
        try:
            return self._raw(method, path, payload, headers=headers)
        except GatewayError as exc:
            if exc.status != 401:
                raise
            token = self._panel_token(force=True)
            headers["X-Panel-Token"] = token
            return self._raw(method, path, payload, headers=headers)

    # ------------------------------------------------------------ 业务接口
    def health(self):
        return self._raw("GET", "/health", timeout=min(self.timeout, 8))

    def list_keys(self):
        settings = self._panel_call("GET", "/settings")
        if (not isinstance(settings, dict) or not isinstance(settings.get("api_keys"), list)
                or any(not isinstance(entry, dict) for entry in settings["api_keys"])):
            raise GatewayError("网关 Key 列表响应格式异常", status=502,
                               code="gateway_bad_response", path="/settings")
        return settings["api_keys"]

    def reveal_key(self, key_id):
        """显式向网关面板请求某把 Key 的明文；仅用于向缺少 Key 的网关同步。"""
        key_id = str(key_id or "").strip()
        if not key_id:
            raise GatewayError("缺少 Key ID", code="bad_key_id")
        payload = self._panel_call(
            "GET", "/settings/reveal?id=%s" % urllib.parse.quote(key_id, safe=""))
        if not isinstance(payload, dict) or not str(payload.get("key") or ""):
            raise GatewayError("网关未返回 Key 明文", status=502,
                               code="gateway_bad_response", path="/settings/reveal")
        return str(payload["key"])

    def save_keys(self, rows):
        """upsert 提交；``rows`` 里没写 ``key`` 的条目会沿用网关存量密钥。"""
        if not rows:
            return {"api_keys_saved": 0}
        payload = {"api_keys": rows, "deleted_api_key_ids": []}
        result = self._panel_call("POST", "/settings/save", payload)
        saved = result.get("api_keys_saved") if isinstance(result, dict) else None
        if type(saved) is not int or saved < 0 or (rows and saved == 0):
            raise GatewayError("网关 Key 保存响应格式异常", status=502,
                               code="gateway_bad_response", path="/settings/save")
        return result

    # ------------------------------------------------------------ 渠道与账号
    def _save_channel_settings(self, fields):
        payload = {"api_keys": [], "deleted_api_key_ids": []}
        payload.update(fields)
        result = self._panel_call("POST", "/settings/save", payload)
        if not isinstance(result, dict):
            raise GatewayError("网关渠道配置保存响应格式异常", status=502,
                               code="gateway_bad_response", path="/settings/save")
        return _public_value(result)[0]

    def channel_config(self, provider):
        """读取渠道配置；秘密字段只返回是否已配置，不回显原值。"""
        provider = _provider_name(provider)
        settings = self._panel_call("GET", "/settings")
        if not isinstance(settings, dict):
            raise GatewayError("网关设置响应格式异常", status=502,
                               code="gateway_bad_response", path="/settings")
        if provider == "workbuddy":
            realm_payload = self._panel_call("GET", "/realm")
            if not isinstance(realm_payload, dict):
                raise GatewayError("网关 realm 响应格式异常", status=502,
                                   code="gateway_bad_response", path="/realm")
            current_realm = str(realm_payload.get("current") or "").strip().lower()
            if not current_realm:
                raise GatewayError("网关未返回当前 realm", status=502,
                                   code="gateway_bad_response", path="/realm")
            config, secrets = _public_value({
                "enabled": settings.get("enabled", True) is not False,
                "realm": current_realm,
                "realm_fallback_chain": settings.get("realm_fallback_chain") or "",
                "account_pool": settings.get("account_pool") or {},
            })
            config.update({"provider": provider, "credentials_set": secrets})
        else:
            raw = settings.get(provider) or {}
            if not isinstance(raw, dict):
                raise GatewayError("网关渠道配置响应格式异常", status=502,
                                   code="gateway_bad_response", path="/settings")
            config, secrets = _public_value(raw)
            config.update({"provider": provider, "enabled": raw.get("enabled", True) is not False,
                           "credentials_set": secrets})
        config["unified_models"] = _public_value(settings.get("unified_models") or {})[0]
        config["realm_fallback_chain"] = _public_value(
            settings.get("realm_fallback_chain") or "")[0]
        return config

    def save_channel_config(self, provider, payload):
        provider = _provider_name(provider)
        if not isinstance(payload, dict):
            raise ValueError("渠道配置必须是对象")
        if provider == "workbuddy":
            allowed = {"enabled", "account_pool"}
            unknown = set(payload) - allowed
            if unknown:
                raise ValueError("WorkBuddy 渠道配置不支持字段：%s" % ", ".join(sorted(unknown)))
            if not payload:
                raise ValueError("WorkBuddy 渠道配置不能为空")
            self._save_channel_settings(dict(payload))
            return self.channel_config(provider)
        return self._save_channel_settings({provider: dict(payload)})

    def channel_accounts(self, provider):
        provider = _provider_name(provider)
        path = "/accounts" if provider == "workbuddy" else "/%s/accounts" % provider
        payload = self._panel_call("GET", path)
        if not isinstance(payload, dict) or not isinstance(payload.get("accounts"), list):
            raise GatewayError("网关渠道账号响应格式异常", status=502,
                               code="gateway_bad_response", path=path)
        payload_realm = str(payload.get("realm") or "")
        if not payload_realm and provider != "workbuddy":
            payload_realm = provider
        accounts = []
        for raw in payload["accounts"]:
            if not isinstance(raw, dict):
                raise GatewayError("网关渠道账号响应格式异常", status=502,
                                   code="gateway_bad_response", path=path)
            uid = str(raw.get("uid") or raw.get("id") or raw.get("account_id") or "").strip()
            if not uid:
                raise GatewayError("网关渠道账号缺少 UID", status=502,
                                   code="gateway_bad_response", path=path)
            health = raw.get("health")
            if health is None or health == "":
                health = "unknown"
            elif isinstance(health, bool):
                health = "ok" if health else "error"
            elif isinstance(health, dict):
                health = "ok" if health.get("ok") else "error"
            else:
                health = str(health).strip().lower() or "unknown"
            failures = raw.get("consecutive_failures")
            cooling = raw.get("inCooldown") if provider == "workbuddy" else raw.get("cooling")
            reason = raw.get("lastError") if provider == "workbuddy" else raw.get("reason")
            if provider == "workbuddy" and failures is None:
                failures = raw.get("fails")
            if provider == "codearts" and failures is None:
                failures = raw.get("err_count")
            has_health_signal = any(key in raw for key in (
                "health", "fails", "inCooldown", "lastError", "err_count", "cooling", "reason"))
            if has_health_signal and not raw.get("health"):
                if raw.get("health") is False:
                    health = "error"
                elif cooling:
                    health = "cooldown"
                elif _safe_int(failures, 0) > 0 or reason:
                    health = "error"
                else:
                    health = "ok"
            metadata = raw.get("metadata") or raw.get("metadata_json") or {}
            if isinstance(metadata, str):
                try:
                    metadata = json.loads(metadata)
                except (TypeError, ValueError):
                    metadata = {}
            if not isinstance(metadata, dict):
                metadata = {}
            if reason:
                metadata["last_error"] = str(reason)
            account, unused = _public_value({
                "uid": uid,
                "nickname": str(raw.get("nickname") or raw.get("name") or ""),
                "group_name": str(raw.get("group_name") or raw.get("group") or ""),
                "weight": _safe_int(raw.get("weight"), 1),
                "enabled": raw.get("enabled", not raw.get("disabled", False)) is not False,
                "scope": str(raw.get("scope") or raw.get("pool_scope") or "text"),
                "health": str(health),
                "consecutive_failures": _safe_int(failures, 0),
                "consecutive_successes": _safe_int(raw.get("consecutive_successes"), 0),
                "auto_managed": raw.get("auto_managed", True) is not False,
                "metadata": metadata,
                "last_seen_at": raw.get("last_seen_at"),
            })
            account["realm"] = str(raw.get("realm") or payload_realm or "")
            accounts.append(account)
        return {"provider": provider, "realm": payload_realm, "accounts": accounts,
                "models": _public_value(payload.get("models") or [])[0]}

    def channel_account_action(self, provider, action, payload):
        provider = _provider_name(provider)
        action = str(action or "").strip().lower()
        if action not in ("enable", "disable", "test", "group", "weight", "delete"):
            raise ValueError("不支持的渠道账号动作")
        if not isinstance(payload, dict):
            raise ValueError("渠道账号动作参数必须是对象")
        uid = str(payload.get("uid") or "").strip()
        if not uid:
            raise ValueError("渠道账号 UID 不能为空")
        if provider == "codearts" and action in ("group", "weight"):
            raise ValueError("部署网关不支持 CodeArts 账号分组或权重动作")
        if provider == "workbuddy":
            if action in ("enable", "disable", "group", "weight"):
                path, fields = "/accounts/set", {}
                if action in ("enable", "disable"):
                    fields["enabled"] = action == "enable"
                elif action == "group":
                    fields["group"] = str(payload.get("group_name") or payload.get("group") or "")
                else:
                    fields["weight"] = _safe_int(payload.get("weight"), 0)
                    if not 1 <= fields["weight"] <= 100:
                        raise ValueError("账号权重必须是 1 到 100 的整数")
            else:
                path = "/accounts/test" if action == "test" else "/accounts/delete"
                fields = {}
                if action == "test" and payload.get("model"):
                    fields["model"] = str(payload["model"])
        else:
            path = "/%s/accounts/%s" % (provider, action)
            fields = {}
            if action in ("group", "weight"):
                if action == "group":
                    fields["group"] = str(payload.get("group_name") or payload.get("group") or "")
                else:
                    fields["weight"] = _safe_int(payload.get("weight"), 0)
                    if not 1 <= fields["weight"] <= 100:
                        raise ValueError("账号权重必须是 1 到 100 的整数")
            elif action == "test" and payload.get("model"):
                fields["model"] = str(payload["model"])
            elif action == "disable" and payload.get("reason"):
                fields["reason"] = str(payload["reason"])
        fields["uid"] = uid
        result = self._panel_call("POST", path, fields)
        if not isinstance(result, dict):
            raise GatewayError("网关渠道账号动作响应格式异常", status=502,
                               code="gateway_bad_response", path=path)
        return _public_value(result)[0]

    @staticmethod
    def _normalize_fallback_chain(value):
        if isinstance(value, str):
            value = value.replace("->", ",").split(",")
        if not isinstance(value, list):
            return []
        return [str(item).strip().lower() for item in value if str(item).strip()]

    def _save_global_setting(self, field, value):
        self._save_channel_settings({field: value})
        settings = self._panel_call("GET", "/settings")
        if not isinstance(settings, dict):
            raise GatewayError("网关设置响应格式异常", status=502,
                               code="gateway_bad_response", path="/settings")
        if field == "unified_models":
            matched = settings.get(field) == value
        else:
            matched = (self._normalize_fallback_chain(settings.get(field)) ==
                       self._normalize_fallback_chain(value))
        if not matched:
            raise GatewayError("网关渠道配置保存未生效：%s" % field, status=502,
                               code="gateway_setting_not_applied", path="/settings/save")
        return _public_value(settings)[0]

    def save_unified_models(self, mapping):
        if not isinstance(mapping, dict):
            raise ValueError("统一模型映射必须是对象")
        return self._save_global_setting("unified_models", mapping)

    def save_realm_fallback_chain(self, chain):
        if not isinstance(chain, (str, list)):
            raise ValueError("渠道回退顺序必须是字符串或列表")
        return self._save_global_setting("realm_fallback_chain", chain)

    def _clear_legacy_model_aliases_once(self):
        payload = {"api_keys": [], "deleted_api_key_ids": [],
                   "model_aliases": {}, "model_aliases_enabled": False}
        result = self._panel_call("POST", "/settings/save", payload)
        if not isinstance(result, dict):
            raise GatewayError("网关旧模型别名清理响应格式异常", status=502,
                               code="gateway_bad_response", path="/settings/save")
        try:
            settings = self._panel_call("GET", "/settings")
        except GatewayError as exc:
            if exc.status == 404:
                settings = None
            else:
                raise
        if isinstance(settings, dict) and settings.get("model_aliases_enabled") is True:
            raise GatewayError("网关旧模型别名清理未生效", status=502,
                               code="gateway_setting_not_applied", path="/settings")
        return result

    def clear_legacy_model_aliases(self):
        """关闭所有启用网关的旧公开别名；不触碰任何 API Key，并逐网关记录结果。"""
        results, errors = [], []
        rows = []
        if self.store is not None:
            try:
                rows = self.store.list_gateways(only_enabled=True)
            except Exception:
                rows = []
        # 默认连接已停用或没有口令时，不再把它当成错误来源；启用网关由下方逐台清理。
        default_attempt = bool(self.password)
        if self.store is not None:
            try:
                for row in self.store.list_gateways():
                    if str(row.get("base_url") or "").rstrip("/") != self.base:
                        continue
                    if not row.get("enabled"):
                        default_attempt = False
                    elif not self.password:
                        default_attempt = True
                    break
            except Exception:
                pass
        if default_attempt:
            try:
                result = self._clear_legacy_model_aliases_once()
                results.append({"gateway": self.base, "ok": True, "result": result})
            except Exception as exc:
                errors.append("网关 %s：%s" % (self.base, getattr(exc, "message", exc)))
        for row in rows:
            gateway_id = row.get("id")
            base = str(row.get("base_url") or "").rstrip("/")
            if not base or base == self.base:
                continue
            full = self.store.gateway(gateway_id) if gateway_id is not None else row
            if not full or not full.get("panel_password") or full.get("deleted_at") is not None:
                continue
            try:
                cfg = dict(self.cfg)
                gateway_cfg = dict(cfg.get("gateway") or {})
                gateway_cfg.update({
                    "base_url": base,
                    "panel_password": full.get("panel_password") or "",
                    "realm": full.get("realm") or "",
                    "verify_tls": gateway_verify_tls(full),
                })
                cfg["gateway"] = gateway_cfg
                client = GatewayClient(cfg, self.store, log=self.log)
                result = client._clear_legacy_model_aliases_once()
                results.append({"gateway_id": gateway_id, "gateway": base,
                                "ok": True, "result": result})
            except Exception as exc:
                errors.append("网关 %s：%s" % (gateway_id, getattr(exc, "message", exc)))
                results.append({"gateway_id": gateway_id, "gateway": base,
                                "ok": False, "error": str(exc)})
        if errors:
            raise GatewayError("旧模型别名清理失败：%s" % "；".join(errors), status=502,
                               code="gateway_alias_cleanup_failed",
                               details={"gateways": results})
        if not results:
            raise GatewayError("旧模型别名清理失败：没有可用的启用网关", status=502,
                               code="gateway_alias_cleanup_failed",
                               details={"gateways": results})
        return {"ok": True, "gateways": results}

    def delete_key(self, key_id):
        if not key_id:
            return
        self._panel_call("POST", "/settings/save",
                         {"api_keys": [], "deleted_api_key_ids": [str(key_id)]})

    def key_row(self, key_id, **fields):
        row = {"id": str(key_id)}
        row.update(fields)
        return row

    def managed_realm(self, current):
        """只接管空白或门户上一次托管的 realm，不覆盖管理员手工绑定。"""
        current = str(current or "").strip().lower()
        if current and current != str(self._gateway_setting(
                "previous_realm", "gateway_previous_realm") or ""):
            return current
        return str(self.realm or "").strip().lower()

    def key_realm(self, key_id):
        if not key_id:
            return str(self.realm or "").strip().lower()
        for entry in self.list_keys():
            if str(entry.get("id") or "") == str(key_id):
                return str(entry.get("realm") or "").strip().lower()
        return str(self.realm or "").strip().lower()

    # ------------------------------------------------------------ 服务 Key
    def _service_key_row(self, key_id, secret, existing=None, realm=""):
        """构造服务 Key 写入行；已有条目保留其限制字段，避免重建时扩大权限。"""
        row = {"id": str(key_id), "key": secret, "enabled": True,
               "realm": self.managed_realm((existing or {}).get("realm") or realm)}
        if existing is None:
            row.update({
                "name": self.service_key_name,
                "models": [],
                "accounts": [],
                "concurrency_limit": 0,
                "daily_token_limit": 0,
                "credit_limit": 0,
            })
            return row
        for field in ("name", "models", "accounts", "concurrency_limit",
                      "daily_token_limit", "credit_limit"):
            if field in existing:
                row[field] = existing[field]
        row.setdefault("name", self.service_key_name)
        allowed_models = row.get("models")
        if isinstance(allowed_models, list):
            # 收紧而非扩大：保留既有模型白名单（空列表保持网关原有语义）。
            row["models"] = list(allowed_models)
        return row

    def _verify_service_key(self, key_id, expected_name=None, log_extra=""):
        """保存后读回确认服务 Key 仍存在且启用。"""
        keys = self.list_keys()
        entry = next((item for item in keys
                      if str(item.get("id") or "") == str(key_id)), None)
        if entry is None or entry.get("enabled") is False:
            raise GatewayError("网关服务 Key 保存后读回校验失败%s" % log_extra,
                               status=502, code="gateway_service_key_unverified",
                               path="/settings")
        if expected_name and str(entry.get("name") or "") != str(expected_name):
            raise GatewayError("网关服务 Key 名称读回不一致%s" % log_extra,
                               status=502, code="gateway_service_key_unverified",
                               path="/settings")
        return entry

    def service_key(self):
        """门户自己的 API Key：用于读 /v1/models 与 /usage/recent。

        与用户 Key 分开命名，便于管理员在面板里分辨；secret 存在门户库里
        （文件 0600），从不回显给浏览器。
        """
        with self._lock:
            if self._service_key:
                return self._service_key
            stored = str(self._gateway_setting("service_key", "gateway_service_key") or "").strip()
            owner = str(self.store.setting("gateway_state_owner") or "")
            if (stored and owner == self._gateway_identity()
                    and self.store.setting("gateway_service_key") is not None
                    and not str(self.store.setting("gateway_service_key") or "").strip()):
                # 兼容 service.py 在换 base_url 前清空旧全局 secret 的行为。
                stored = ""
                self._set_gateway_setting("service_key", "")
            keys = self.list_keys()
            match = None
            for entry in keys:
                if str(entry.get("name") or "") == self.service_key_name:
                    match = entry
                    break
            if match and stored:
                desired_realm = self.managed_realm(match.get("realm"))
                current_realm = str(match.get("realm") or "").strip().lower()
                if desired_realm != current_realm:
                    self.save_keys([self.key_row(str(match.get("id") or ""),
                                                 realm=desired_realm)])
                    match["realm"] = desired_realm
                elif current_realm and current_realm != str(self.realm or "").strip().lower():
                    self.log("服务 Key 绑定了手工 realm=%s，门户不覆盖；模型目录可能使用该出口"
                             % current_realm, level="WARN")
                self._save_service_key_state(stored, str(match.get("id") or ""))
                self._service_key = stored
                return stored
            secret = security.new_api_key()
            if match:
                # 名称在、secret 丢了（例如门户库重建）：原地换一把新的，保留既有权限字段。
                key_id = str(match.get("id") or "")
                row = self._service_key_row(key_id, secret, existing=match)
                self.save_keys([row])
                self._verify_service_key(key_id, log_extra="（%s）" % key_id)
            else:
                key_id = "p_svc_" + security.token_digest(secret)[:12]
                row = self._service_key_row(key_id, secret, existing=None, realm=self.realm)
                self.save_keys([row])
            self._save_service_key_state(secret, key_id)
            self._service_key = secret
            self.log("已在网关创建设备 Key：%s" % self.service_key_name, level="INFO")
            return secret

    def _reset_service_key(self, failed_secret):
        """服务 Key 返回 401 时清理本地缓存并从网关重建一次（并发去重）。"""
        with self._lock:
            current = self._service_key
            if current and failed_secret and current != failed_secret:
                return current
            self._service_key = ""
            self._clear_service_key_state(failed_secret)
            return self.service_key()

    def _service_panel_call(self, method, path, timeout=None):
        """带面板令牌与服务 Key 的调用；服务 Key 失效时自愈重试一次。"""
        secret = self.service_key()
        headers = {"Authorization": "Bearer " + secret}
        try:
            return self._panel_call(method, path, extra_headers=headers)
        except GatewayError as exc:
            if exc.status != 401:
                raise
            fresh = self._reset_service_key(secret)
            return self._panel_call(method, path,
                                    extra_headers={"Authorization": "Bearer " + fresh})

    def selected_models(self):
        """网关看板「网关模型清单」里已勾选的模型。

        ``configured=False`` 表示用户从未保存过勾选；门户按“空清单”处理，
        绝不退回全量目录，避免未勾选模型再次出现在管理后台/广场。
        """
        payload = self._panel_call("GET", "/agents/model-selection")
        if not isinstance(payload, dict) or not isinstance(payload.get("selected_models"), list):
            raise GatewayError("网关模型勾选响应格式异常", status=502,
                               code="gateway_bad_response", path="/agents/model-selection")
        selected = payload["selected_models"]
        return bool(payload.get("configured")), [
            str(item).strip() for item in selected if str(item or "").strip()
        ]

    def models(self):
        realm = ("?realm=%s" % self.realm) if self.realm else ""
        path = "/v1/models" + realm

        def call():
            secret = self.service_key()
            return self._raw("GET", path,
                             headers={"Authorization": "Bearer " + secret},
                             timeout=max(self.timeout, 30))

        try:
            payload = call()
        except GatewayError as exc:
            if exc.status != 401 or not str(exc.path or "").startswith("/v1/models"):
                raise
            # 网关侧服务 Key 被替换、停用或恢复备份后，本地 secret 会失效。
            # 只自愈一次，避免面板认证异常或持续 401 时无限轮换。
            failed = self._service_key
            self._reset_service_key(failed)
            payload = call()
        data = payload.get("data")
        if not isinstance(data, list):
            raise GatewayError("网关模型目录格式异常", status=502, code="gateway_bad_models",
                               path=path)
        self.last_catalog_meta = payload.get("catalog") if isinstance(payload.get("catalog"), dict) else {}
        return data

    def _realm_for_key(self, key_id, realm_map=None):
        if not key_id:
            return str(self.realm or "").strip().lower()
        cache = realm_map if realm_map is not None else getattr(self, "_key_realm_map", None)
        if isinstance(cache, dict):
            if str(key_id) in cache:
                return str(cache.get(str(key_id)) or "").strip().lower()
            return str(self.realm or "").strip().lower()
        return self.key_realm(key_id)

    def recent_calls(self, key_id, page=1, limit=20, realm_map=None):
        query = "?limit=%d&page=%d" % (max(1, min(1000, int(limit))), max(1, int(page)))
        if key_id:
            query += "&key=" + urllib.parse.quote(str(key_id))
            realm = self._realm_for_key(key_id, realm_map=realm_map)
            if realm:
                query += "&realm=" + urllib.parse.quote(realm)
        payload = self._service_panel_call("GET", "/usage/recent" + query)
        if not isinstance(payload, dict):
            raise GatewayError("网关最近请求响应格式异常", status=502,
                               code="gateway_bad_response", path="/usage/recent")
        rows = payload.get("rows")
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise GatewayError("网关最近请求响应格式异常", status=502,
                               code="gateway_bad_response", path="/usage/recent")
        return {
            "rows": rows,
            "total": _safe_int(payload.get("total"), 0),
            "page": _safe_int(payload.get("page"), page),
            "total_pages": _safe_int(payload.get("total_pages"), 1),
            "limit": _safe_int(payload.get("limit"), limit),
            "total_exact": payload.get("total_exact", True) is not False,
            "has_more": bool(payload.get("has_more")),
            "scanned": payload.get("scanned"),
        }

    def usage_rows(self, key_id, max_rows=5000, realm_map=None):
        """按 Key 拉取最近记录（HTTP 用量源用），返回带分页元数据的列表。

        旧实现固定最多翻 5 页并丢弃第 5000 行之后的记录，导致活跃 Key 永久
        漏记。现在按网关返回的 total_pages/has_more 翻完全部页，并保留元数据
        供摄入端判断是否截断；安全上限避免异常网关拖垮门户。
        """
        result = UsageRows()
        page = 1
        safe_max_pages = 200
        truncated = False
        while True:
            if realm_map is not None:
                chunk = self.recent_calls(key_id, page=page, limit=1000,
                                          realm_map=realm_map)
            else:
                chunk = self.recent_calls(key_id, page=page, limit=1000)
            rows = chunk["rows"]
            result.extend(rows)
            result.pages_fetched += 1
            total_pages = max(1, int(chunk.get("total_pages") or 1))
            total = int(chunk.get("total") or 0)
            result.total = max(result.total, total)
            result.total_pages = max(result.total_pages, total_pages)
            result.has_more = bool(chunk.get("has_more") or page < total_pages)
            if page >= total_pages or not rows:
                break
            if page >= safe_max_pages:
                truncated = True
                break
            page += 1
        if result.total and len(result) < result.total:
            truncated = True
        result.truncated = truncated or bool(result.has_more)
        return result
