"""门户业务层：注册 / 登录 / Key 开通 / 月度配额 / 模型同步 / 管理操作。

这里刻意把「HTTP 形状」全部留在 ``api.py``：本模块只处理业务与权限，
方便用单元测试直接调用（见 ``tests/test_portal.py``）。
"""

import contextlib
import copy
import functools
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time

import wbportal.channels as channel_module
import wbportal.config as config
import wbportal.credit_rates as credit_rates
import wbportal.entitlements as entitlements
import wbportal.gateway as gateway_module
import wbportal.gateway_admin as gateway_admin
import wbportal.gateway_management as gateway_management
import wbportal.gateway_results as gateway_results
import wbportal.gateways as gateways
import wbportal.ingest as ingest
import wbportal.invites as invites
import wbportal.model_sources as model_sources
import wbportal.payment_catalog as payment_catalog
import wbportal.payment_channels as payment_channels
import wbportal.payments as payments
import wbportal.period_resolver as period_resolver
import wbportal.plans as plans
import wbportal.pools as pools
import wbportal.runtime_settings as runtime_settings
import wbportal.security as security
import wbportal.timeutil as timeutil
import wbportal.usage_ledger as usage_ledger
from wbportal.gateway import GatewayClient, GatewayError


from wbportal.store import AnnouncementError, RedeemError


class PortalError(Exception):
    def __init__(self, message, status=400, code="bad_request", extra=None):
        Exception.__init__(self, message)
        self.message = message
        self.status = int(status)
        self.code = code
        self.extra = extra or {}


class _RejectNotifyProvider(object):
    """通道停用/不存在时用于记录可审计验签失败事件的占位 Provider。"""

    app_id = None
    seller_id = None
    supports_refund_api = False

    def __init__(self, name):
        self.name = name

    def verify_notify(self, form):
        raise PortalError("支付通道不可用", status=409, code="payment_channel_unavailable")


class _PaymentProviderBinding(object):
    """延迟解析真实 Provider：兼容测试注入，否则按订单/新订单解析支付通道。"""

    def __init__(self, portal, origin, provider=None):
        self.portal = portal
        self.origin = str(origin or "").rstrip("/")
        self.provider = provider

    def _legacy_provider(self):
        if self.provider is None:
            raise PortalError("支付渠道尚未配置", status=503, code="payment_not_configured")
        return self.provider

    def _channel_provider(self, channel):
        try:
            return payment_channels.build_provider(self.portal.cfg, channel, self.origin)
        except payment_channels.ChannelError as exc:
            raise payments.PaymentError(exc.message, exc.code, exc.status) from exc
        except PortalError as exc:
            raise payments.PaymentError(exc.message, exc.code, exc.status) from exc

    def prepare_new_order(self, channel_id=None):
        """返回 (通道行或 None, Provider)；测试注入 Provider 时沿用旧路径。"""
        if self.provider is not None:
            return None, self
        try:
            channel = payment_channels.resolve_for_new_order(self.portal.store, channel_id)
        except payment_channels.ChannelError as exc:
            raise payments.PaymentError(exc.message, exc.code, exc.status) from exc
        return channel, self._channel_provider(channel)

    def for_order(self, order):
        if self.provider is not None:
            return self
        try:
            channel = payment_channels.resolve_for_order(self.portal.store, order)
        except payment_channels.ChannelError as exc:
            raise payments.PaymentError(exc.message, exc.code, exc.status) from exc
        return self._channel_provider(channel)

    def create_payment(self, order, return_url, notify_url):
        provider = self._legacy_provider()
        return_url = str(getattr(provider, "return_url", "") or return_url or
                         (self.origin + "/api/payment/alipay/return"))
        notify_url = str(getattr(provider, "notify_url", "") or notify_url or
                         (self.origin + "/api/payment/alipay/notify"))
        want_qr = False
        if isinstance(order, dict):
            want_qr = order.pop("_want_qr", False) is True
        if str(getattr(provider, "name", "")) == "zhiweipay":
            try:
                return provider.create_payment(order, return_url, notify_url, want_qr=want_qr)
            except TypeError as exc:
                if "want_qr" not in str(exc):
                    raise
        return provider.create_payment(order, return_url, notify_url)

    def query_order(self, order, want_qr=False):
        provider = self._legacy_provider()
        query_order = getattr(provider, "query_order", None)
        if callable(query_order):
            if want_qr:
                try:
                    return query_order(order, want_qr=True)
                except TypeError as exc:
                    if "want_qr" not in str(exc):
                        raise
            return query_order(order)
        return provider.query_payment(order["order_no"])

    def verify_notify(self, form):
        return self._legacy_provider().verify_notify(form)

    def query_payment(self, order_no):
        return self._legacy_provider().query_payment(order_no)

    def refund(self, out_trade_no, out_request_no, amount_cents, reason):
        return self._legacy_provider().refund(out_trade_no, out_request_no, amount_cents, reason)

    def query_refund(self, out_trade_no, out_request_no):
        return self._legacy_provider().query_refund(out_trade_no, out_request_no)

    def __getattr__(self, name):
        if name in ("name", "label", "app_id", "seller_id", "supports_refund_api"):
            provider = self.provider
            if provider is None:
                return None
            return getattr(provider, name, None)
        raise AttributeError(name)


MIB = 1000000

CHANNEL_PROVIDERS = ("workbuddy", "codearts", "raccoon")
CHANNEL_NAMES = {"workbuddy": "饕鬄API", "codearts": "CodeArts", "raccoon": "Raccoon"}
CHANNEL_ACTIONS = ("enable", "disable", "test", "group", "weight", "delete")
CHANNEL_REQUEST_CONTROL_FIELDS = {"idempotency_key", "step_up_challenge_id", "step_up_code",
                                  "id", "code"}

# 站点展示设置独立于运行时设置模块，沿用相同的 DB 前缀与事务语义。
SITE_SETTINGS = {
    "home_tagline": ("str", 200),
    "models_public": ("bool", None),
    "docs_url": ("url", 500),
    "contact_info": ("str", 500),
}


def _validate_site_setting(name, value):
    kind, maximum = SITE_SETTINGS[name]
    if kind == "bool":
        if not isinstance(value, bool):
            raise runtime_settings.RuntimeSettingsError("%s 必须是布尔值" % name)
        return value
    if kind == "url":
        if len(str(value or "")) > maximum:
            raise runtime_settings.RuntimeSettingsError("%s 长度不正确" % name)
        try:
            return config.normalize_docs_url(value)
        except config.ConfigError as exc:
            raise runtime_settings.RuntimeSettingsError(str(exc))
    value = str(value or "").strip()
    if len(value) > maximum:
        raise runtime_settings.RuntimeSettingsError("%s 长度不正确" % name)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise runtime_settings.RuntimeSettingsError("%s 不能包含控制字符" % name)
    if "\\" in value:
        raise runtime_settings.RuntimeSettingsError("%s 不能包含反斜杠" % name)
    return value


def _apply_site_settings(cfg, store, defaults=None):
    if defaults is not None:
        for name in SITE_SETTINGS:
            if name in defaults:
                cfg[name] = copy.deepcopy(defaults[name])
    for name in SITE_SETTINGS:
        raw = store.setting(runtime_settings.PREFIX + name)
        if raw is None:
            continue
        try:
            cfg[name] = _validate_site_setting(name, json.loads(raw))
        except (ValueError, runtime_settings.RuntimeSettingsError):
            continue


def _sync_invite_runtime(cfg):
    """把运行时邀请设置同步到旧奖励模块读取的 growth 有效值。"""
    growth = cfg.setdefault("growth", {})
    enabled = cfg.get("invite_reward_enabled", growth.get("invite_reward_enabled", False)) is True
    # 顶层运行键缺失时回退 0（不从 growth 默认值抬升），避免测试/未初始化配置误发奖励；
    # admin 表单与 invites.invite_settings 在未配置键时单独提供 200/300/30 展示默认。
    try:
        amount = max(0, int(cfg.get("invite_reward_tokens", 0) or 0))
    except (TypeError, ValueError, OverflowError):
        amount = 0
    try:
        invitee_amount = max(0, int(cfg.get("invitee_reward_tokens", 0) or 0))
    except (TypeError, ValueError, OverflowError):
        invitee_amount = 0
    amount = min(amount, 10 ** 15)
    invitee_amount = min(invitee_amount, 10 ** 15)
    cfg["invite_reward_enabled"] = enabled
    # 保留已配置额度，关闭开关只让有效发奖数量归零，重新开启时无需重填。
    cfg["invite_reward_tokens"] = amount
    cfg["invitee_reward_tokens"] = invitee_amount
    growth["invite_reward_enabled"] = enabled
    growth["invite_reward_tokens"] = amount if enabled else 0
    growth["invitee_reward_tokens"] = invitee_amount if enabled else 0
    expire_days = cfg.get("invite_reward_expire_days", growth.get("invite_reward_expire_days", 30))
    try:
        expire_days = min(365, max(1, int(expire_days)))
    except (TypeError, ValueError, OverflowError):
        expire_days = 30
    cfg["invite_reward_expire_days"] = expire_days
    growth["invite_reward_expire_days"] = expire_days


def _maintenance_guarded(method):
    """兼容旧调用语义：同步任务只登记“在途”，不持有数据库门禁。

    网络 I/O 期间绝不持有门禁，避免阻塞 GET /api/me 或形成 Key/渠道锁 ABBA；
    恢复开始前由 ``wait_for_syncs`` 等待在途同步自然结束。
    """
    @contextlib.wraps(method)
    def guarded(self, *args, **kwargs):
        with self._sync_scope():
            return method(self, *args, **kwargs)
    return guarded


def _payment_serialized(method):
    """串行化管理面支付写操作，保证幂等重放检查与副作用在同一临界区。"""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._payment_write_lock:
            return method(self, *args, **kwargs)
    return wrapper


def month_key(when=None):
    return timeutil.month_key(when)


def day_key(when=None):
    return timeutil.day_key(when)


def month_bounds(when=None):
    return timeutil.month_bounds(when)


class _PortalGatewayRegistry(gateways.GatewayRegistry):
    """默认连接复用兼容单例，其余连接由注册表创建独立客户端。"""

    def __init__(self, cfg, store, log, default_client, settings_lock=None):
        super(_PortalGatewayRegistry, self).__init__(cfg, store, log)
        self.default_client = default_client
        self.settings_lock = settings_lock or threading.RLock()

    def client(self, gateway_row):
        with self.settings_lock:
            # 管理面可能已更新口令/realm；先读最新内部行，不能凭缓存 base_url 复用旧会话。
            if gateway_row.get("id") is not None:
                latest = self.store.gateway(gateway_row["id"])
                if latest is None:
                    raise ValueError("网关不存在")
                if latest.get("deleted_at") is not None:
                    raise ValueError("网关已删除")
                gateway_row = latest
            base = str(gateway_row.get("base_url") or "").rstrip("/")
            if base == str(getattr(self.default_client, "base", "") or "").rstrip("/"):
                row_verify_tls = gateway_admin.gateway_verify_tls(gateway_row)
                if (str(gateway_row.get("panel_password") or "") !=
                        str(getattr(self.default_client, "password", "") or "") or
                        str(gateway_row.get("realm") or "") !=
                        str(getattr(self.default_client, "realm", "") or "") or
                        row_verify_tls !=
                        bool(getattr(self.default_client, "verify_tls", True))):
                    cfg = copy.deepcopy(self.cfg)
                    cfg["gateway"].update({
                        "base_url": gateway_row["base_url"],
                        "panel_password": (gateway_row.get("panel_password") or
                                           getattr(self.default_client, "password", "")),
                        "realm": gateway_row.get("realm") or "",
                        "verify_tls": row_verify_tls,
                    })
                    self.default_client.reload_config(cfg)
                return self.default_client
            return super(_PortalGatewayRegistry, self).client(gateway_row)


class Portal(object):
    CHANNEL_SYNC_SECONDS = 60
    PAYMENT_RECONCILE_SECONDS = 300
    PAYMENT_RECONCILE_BUDGET_SECONDS = 120
    PAYMENT_RECONCILE_MAX_ORDERS = 1000

    def __init__(self, cfg, store, gateway, mailer, log=None, deployment_config=None):
        # 生产入口必须在应用 DB 设置前传入部署基线；直接构造时退回当前 cfg。
        self._deployment_config = copy.deepcopy(
            cfg if deployment_config is None else deployment_config)
        self.cfg = cfg
        _sync_invite_runtime(cfg)
        _apply_site_settings(cfg, store)
        self.store = store
        self.gateway = gateway
        self.mailer = mailer
        self.log = log or (lambda message, level="INFO": None)
        self._settings_lock = threading.RLock()
        self.gateway_registry = _PortalGatewayRegistry(
            cfg, store, self.log, gateway, settings_lock=self._settings_lock)
        self.gateway_registry.ensure_default()
        self._hydrate_default_gateway_config()
        self.limiter = security.RateLimiter()
        self._stop = threading.Event()
        self._thread = None
        self._payment_thread = None
        self._payment_reconcile_lock = threading.Lock()
        self._payment_write_lock = threading.RLock()
        self._dummy_hash = ""
        self._sync_lock = threading.RLock()
        self._key_lock = threading.RLock()
        self._channel_sync_lock = threading.RLock()
        self._dummy_lock = threading.Lock()
        self._step_up_grants = {}
        self._maintenance_gate = None
        self._sync_cond = threading.Condition()
        self._active_syncs = 0
        self._public_status_lock = threading.Lock()
        self._public_status_cache = (0.0, None)
        self._public_status_signature = ()
        # 测试或后续 Provider 扩展可注入；为空时按支付通道表解析。
        self.payment_provider = None
        payment_channels.ensure_default_channels(self.cfg, self.store)

    def set_maintenance_gate(self, gate):
        """注册恢复停写门禁；仅供测试或兼容旧调用，短事务门禁由 Store 守卫持有。

        维护门禁不得包裹整段同步函数或跨网络 I/O；所有 Store 写入已在各自的
        短事务内获取门禁，锁序固定为 业务锁（settings/key/channel_sync）→ 门禁。
        若 gate 来自 BackupManager，则恢复开始前先等待在途同步任务自然结束，
        这样恢复不会抢占门禁，也无需让同步在网络 I/O 期间持有门禁。
        """
        self._maintenance_gate = gate
        manager = getattr(gate, "__self__", None)
        if manager is not None and hasattr(manager, "before_restore"):
            manager.before_restore = self.wait_for_syncs

    @contextlib.contextmanager
    def _maintenance_access(self):
        if self._maintenance_gate is None:
            yield
        else:
            with self._maintenance_gate():
                yield

    @contextlib.contextmanager
    def _sync_scope(self):
        """标记同步任务在途（不持有数据库门禁）；恢复前会等待其自然结束。"""
        with self._sync_cond:
            self._active_syncs += 1
        try:
            yield
        finally:
            with self._sync_cond:
                self._active_syncs = max(0, self._active_syncs - 1)
                if self._active_syncs == 0:
                    self._sync_cond.notify_all()

    def wait_for_syncs(self, timeout=60.0):
        """等待在途同步结束；超时后仍由短事务门禁保证恢复一致性。"""
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._sync_cond:
            while self._active_syncs > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._sync_cond.wait(remaining)
        return True

    def _hydrate_default_gateway_config(self):
        """从默认网关行恢复连接字段，供启动与运行时重载共用。"""
        for row in self.store.list_gateways():
            if row.get("base_url") != self.cfg["gateway"]["base_url"]:
                continue
            internal = self.store.gateway(row["id"])
            if internal is None or internal.get("deleted_at") is not None:
                return False
            updates = {field: internal.get(field) or "" for field in
                       ("base_url", "public_base_url", "realm")}
            updates["verify_tls"] = gateway_admin.gateway_verify_tls(internal)
            # 备份会安全清空面板口令；空值必须保留部署/环境基线。
            if internal.get("panel_password"):
                updates["panel_password"] = internal["panel_password"]
            self.cfg["gateway"].update(updates)
            self.gateway.reload_config(self.cfg)
            return True
        return False

    def reload_runtime_config(self):
        """恢复后从部署基线重建运行时设置，并与设置保存串行化。"""
        with self._settings_lock:
            runtime_settings.apply(self.cfg, self.store, defaults=self._deployment_config)
            _sync_invite_runtime(self.cfg)
            _apply_site_settings(self.cfg, self.store, defaults=self._deployment_config)
            # 恢复的旧快照可能含明文 TOTP；重载即完成加密迁移，失败向上抛出。
            self.encrypt_legacy_totp_secrets()
            self.gateway_registry.ensure_default()
            self._hydrate_default_gateway_config()
            self.gateway_registry = _PortalGatewayRegistry(
                self.cfg, self.store, self.log, self.gateway,
                settings_lock=self._settings_lock)
            self.gateway_registry.ensure_default()

    # ------------------------------------------------------------ 启动
    def bootstrap(self):
        self._bootstrap_admin()
        # 启动迁移必须 fail-closed：无法把历史明文 TOTP 加密或创建主密钥时直接失败。
        self.encrypt_legacy_totp_secrets()
        try:
            for gateway_row in self.gateway_registry.list_enabled():
                try:
                    self.gateway_registry.client(gateway_row).service_key()
                except Exception as exc:
                    self.log("启动时未能准备网关 %s 服务 Key：%s" %
                             (gateway_row["name"], exc), level="WARN")
        except GatewayError as exc:
            self.log("启动时未能准备门户服务 Key：%s" % self._sync_error(exc), level="WARN")
        if self.store.setting("legacy_model_aliases_cleared") != "1":
            try:
                self.gateway.clear_legacy_model_aliases()
                self.store.set_setting("legacy_model_aliases_cleared", "1")
            except GatewayError as exc:
                self.log("清理旧模型别名失败：%s" % self._sync_error(exc), level="WARN")
        for step, func in (("模型目录", self.sync_models), ("用量", self.ingest_usage)):
            try:
                func()
            except Exception as exc:
                self.log("%s初始化失败：%s" % (step, exc), level="WARN")
        try:
            self.sync_quotas()
        except Exception as exc:
            self.log("配额初始化失败：%s" % exc, level="WARN")
        if str((self.cfg.get("usage") or {}).get("source") or "").strip().lower() == "portal":
            try:
                self.backfill_key_digests()
            except Exception as exc:
                self.log("门户计量 Key 摘要启动补齐失败：%s" % type(exc).__name__, level="WARN")

    def _bootstrap_admin(self):
        if self.store.count_admins() > 0:
            return
        bootstrap = self.cfg["bootstrap"]
        email = security.normalize_email(bootstrap.get("admin_email") or "") or "admin@portal.local"
        password = str(bootstrap.get("admin_password") or "")
        generated = False
        if not password:
            password = security.new_token(12)
            generated = True
        quota = 0  # 管理员默认不限量
        user_id = self.store.create_user(
            email=email, password_hash=security.hash_password(password), role="admin",
            quota=quota, ip="127.0.0.1", fp="", ua="bootstrap", verified=True,
            note="首次启动自动创建", plan="pro", concurrency_limit=10)
        if generated:
            # 自动生成的初始口令必须强制首次登录修改，绝不能长期留用。
            self.store.update_user(user_id, must_change_password=1)
        self.store.audit(user_id, email, "admin_bootstrap", target=str(user_id),
                         ip="127.0.0.1", detail="首次启动自动创建管理员")
        if generated:
            path = os.path.join(os.path.dirname(self.store.path), "bootstrap-admin.txt")
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                content = ("管理员账号：%s\n初始密码：%s\n"
                           "登录后请立即修改密码，并删除本文件。\n" % (email, password))
                temp_path = path + ".%s.tmp" % secrets.token_hex(6)
                fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(content)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temp_path, path)
                except Exception:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
                    raise
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            except OSError:
                path = "（写入失败，请检查 data 目录权限）"
            self.log("=" * 62, level="WARN")
            self.log("已创建门户管理员：%s" % email, level="WARN")
            self.log("初始密码已写入：%s（仅文件属主可读，登录后请修改密码并删除该文件）"
                     % path, level="WARN")
            self.log("=" * 62, level="WARN")
        # 给管理员也开一把 Key，方便直接试调
        try:
            user = self.store.user_by_id(user_id)
            self.provision_key(user)
        except Exception as exc:
            self.log("管理员 Key 开通失败：%s" % exc, level="WARN")

    def start_background(self):
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="portal-sync", daemon=True)
        self._thread.start()

    def stop_background(self):
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5)
        self._thread = None
        payment_thread = self._payment_thread
        if payment_thread is not None:
            payment_thread.join(timeout=5)
        self._payment_thread = None

    def _run_payment_reconcile(self):
        """独立 worker 目标；对账与日志异常都必须被限制在线程内。"""
        try:
            try:
                self.reconcile_payments()
            except BaseException as exc:
                try:
                    self.log("支付订单对账失败：%s" % type(exc).__name__, level="WARN")
                except BaseException:
                    pass
        finally:
            self._payment_reconcile_lock.release()

    def _start_payment_reconcile(self):
        """非阻塞启动独立对账 worker；创建/启动失败不得影响主同步循环。"""
        if not self._payment_reconcile_lock.acquire(False):
            return False
        try:
            thread = threading.Thread(target=self._run_payment_reconcile,
                                      name="portal-payment-reconcile", daemon=True)
            self._payment_thread = thread
            thread.start()
        except Exception as exc:
            self._payment_thread = None
            self._payment_reconcile_lock.release()
            try:
                self.log("支付对账线程启动失败：%s" % type(exc).__name__, level="WARN")
            except Exception:
                pass
            return False
        return True

    def _loop(self):
        cfg = self.cfg
        # bootstrap() 已经做过一轮同步，后台线程从下一个周期开始，避免启动瞬间
        # 把模型目录和用量账本各读两遍。
        last_usage = time.time()
        last_quota = time.time()
        last_entitlements = time.time() - 60
        last_models = time.time()
        last_channels = time.time()
        last_payment_close = time.time() - 60
        last_payment_reconcile = time.time() - 300
        last_prune = time.time() - 3600
        while not self._stop.is_set():
            now = time.time()
            if now - last_entitlements >= 60:
                try:
                    # 必须先应用预计算降级，再让剩余到期周期回 Free。
                    entitlements.apply_due_changes(self.store)
                    entitlements.expire_periods(self.store)
                    entitlements.expire_bonus_lots(self.store)
                except Exception as exc:
                    self.log("支付权益周期任务失败：%s" % exc, level="WARN")
                last_entitlements = now
            if now - last_usage >= cfg["usage"]["poll_seconds"]:
                try:
                    self.ingest_usage()
                except Exception as exc:
                    self.log("用量同步失败：%s" % exc, level="WARN")
                last_usage = now
            if now - last_quota >= cfg["quota"]["sync_seconds"]:
                try:
                    self.sync_quotas()
                except Exception as exc:
                    self.log("配额同步失败：%s" % exc, level="WARN")
                last_quota = now
            if now - last_models >= cfg["models"]["sync_seconds"]:
                try:
                    self.sync_models()
                except Exception as exc:
                    self.log("模型目录同步失败：%s" % exc, level="WARN")
                last_models = now
            channel_interval = max(15, int(cfg.get("channels", {}).get(
                "sync_seconds", self.CHANNEL_SYNC_SECONDS)))
            if now - last_channels >= channel_interval:
                try:
                    self.sync_channel_control()
                except Exception as exc:
                    self.log("渠道控制面同步失败：%s" % exc, level="WARN")
                last_channels = now
            if now - last_payment_close >= 60:
                try:
                    payments.close_expired_orders(self.store)
                except Exception as exc:
                    self.log("过期支付订单关闭失败：%s" % exc, level="WARN")
                last_payment_close = now
            if now - last_payment_reconcile >= self.PAYMENT_RECONCILE_SECONDS:
                self._start_payment_reconcile()
                last_payment_reconcile = now
            if now - last_prune >= 3600:
                try:
                    self.store.prune_sessions()
                    self.store.prune_codes()
                    self.store.prune_audit()
                    self.store.prune_idempotency_records()
                except Exception as exc:
                    self.log("清理过期数据失败：%s" % exc, level="WARN")
                last_prune = now
            self._stop.wait(5)

    # ------------------------------------------------------------ 注册
    def _check_registration_limits(self, email, fingerprint, ip):
        """检查已建号配额；verify 必须在写事务内调用，串行化批量 pending 复核。"""
        registration = self.cfg["registration"]
        since = time.time() - registration["window_days"] * 86400
        exempt_networks = security.parse_networks(registration.get("exempt_ips") or [])
        if (ip and not security.ip_in_networks(ip, exempt_networks)
                and registration["max_accounts_per_ip"] > 0):
            used = self.store.count_registrations("ip", ip, since)
            if used >= registration["max_accounts_per_ip"]:
                raise PortalError("当前网络环境注册的账号数已达上限", status=403,
                                  code="ip_limit")
        if fingerprint and registration["max_accounts_per_fp"] > 0:
            used = self.store.count_registrations("fp", fingerprint, since)
            if used >= registration["max_accounts_per_fp"]:
                raise PortalError("当前设备注册的账号数已达上限", status=403,
                                  code="device_limit")

    def _audit_registration_limit(self, email, fingerprint, ip, error):
        if error.code not in ("ip_limit", "device_limit"):
            return
        by_ip = error.code == "ip_limit"
        field, value = ("ip", ip) if by_ip else ("fp", fingerprint)
        since = time.time() - self.cfg["registration"]["window_days"] * 86400
        try:
            used = self.store.count_registrations(field, value, since)
            self.store.audit(
                None, email, "register_blocked_ip" if by_ip else "register_blocked_fp",
                target=ip if by_ip else fingerprint[:16], ip=ip,
                detail=("该 IP 已注册 %d 个账号" if by_ip else "该设备指纹已注册 %d 个账号") % used)
        except Exception as exc:
            # 审计失败不能把可预期的注册拒绝变成 500，也不能绕过原拒绝。
            self.log("注册上限审计写入失败：%s" % type(exc).__name__, level="WARN")

    def _validate_registration(self, email, password, fingerprint, invite_code, ip):
        cfg = self.cfg
        registration = cfg["registration"]
        security_cfg = cfg["security"]
        if not registration["enabled"]:
            raise PortalError("站点暂未开放注册", status=403, code="registration_closed")
        email = security.normalize_email(email)
        if not email:
            raise PortalError("请输入有效的邮箱地址", code="invalid_email")
        problem = security.password_problem(password, email, security_cfg["password_min_length"])
        if problem:
            raise PortalError(problem, code="weak_password")
        if security.email_domain_blocked(email, registration["blocked_email_domains"]):
            raise PortalError("不支持使用一次性邮箱注册", code="blocked_email_domain")
        if not security.email_domain_allowed(email, registration.get("allowed_email_domains")):
            raise PortalError("当前仅支持指定邮箱域名注册，请使用常用邮箱或联系管理员",
                              status=403, code="email_domain_not_allowed")
        if registration["invite_code_required"]:
            if not str(invite_code or "").strip() or not hmac_ok(
                    registration["invite_code"], invite_code):
                raise PortalError("邀请码不正确", code="invalid_invite")
        wait = self.limiter.hit("register_ip", ip,
                                security_cfg["register_max_per_hour_per_ip"], 3600)
        if wait:
            raise PortalError("注册过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})
        fingerprint = str(fingerprint or "")[:128]
        try:
            self._check_registration_limits(email, fingerprint, ip)
        except PortalError as exc:
            self._audit_registration_limit(email, fingerprint, ip, exc)
            raise
        return email, fingerprint

    @staticmethod
    def _combine_warnings(*messages):
        return "；".join(message for message in messages if message)

    def _log_referral_warning(self, message):
        try:
            self.log(message, level="WARN")
        except Exception:
            pass

    def _audit_referral(self, user_id, email, action, ip, detail):
        try:
            self.store.audit(user_id, email, action, target=str(user_id), ip=ip, detail=detail)
        except Exception as exc:
            self._log_referral_warning("邀请关系审计失败：%s" % exc)

    def _attach_registration_referral(self, user_id, email, invite_code, ip):
        """邀请关系是注册后的附加动作，失败不得影响已创建的账号。"""
        try:
            invite_code = str(invite_code or "").strip()
            if not invite_code:
                return ""
            attached = invites.attach_invite(self.store, user_id, invite_code)
        except Exception as exc:
            warning = "账号已创建，但邀请关系同步失败：%s" % exc
            self._audit_referral(user_id, email, "register_referral_failed", ip, str(exc)[:500])
            self._log_referral_warning(warning)
            return warning
        if attached is None:
            warning = "账号已创建，但邀请码无效或不可用"
            self._audit_referral(user_id, email, "register_referral_invalid", ip,
                                 "邀请码无效或不可用")
            return warning
        try:
            invites.grant_invitee_reward(self.store, user_id, self.cfg)
        except Exception as exc:
            # 受邀注册奖励失败不阻断注册；下次首次成功调用仍会补偿发放。
            self.log("受邀注册奖励发放失败，用户 %s：%s" % (user_id, exc), level="WARN")
            self._audit_referral(user_id, email, "register_invitee_reward_failed", ip,
                                 str(exc)[:500])
        return ""

    def register_start(self, email, password, fingerprint, invite_code, ip, ua,
                       referral_invite_code=""):
        cfg = self.cfg
        security_cfg = cfg["security"]
        email, fingerprint = self._validate_registration(
            email, password, fingerprint, invite_code, ip)

        referral_invite_code = invites.normalize_referral_code(referral_invite_code)
        # 已注册的邮箱：不发验证码，但也不告诉调用方「存在 / 不存在」。
        # 两条分支共用同一套数据库冷却/小时计数，杜绝 429 类型成为邮箱枚举信号。
        if self.store.user_by_email(email):
            # 独立用途避免账号当初注册时的已用验证码影响本次提醒的冷却/小时计数；
            # 该用途永远不能通过 register_verify（后者只接受 purpose=register）。
            code, code_id = self._issue_code(email, "register_existing", ip, fingerprint)
            try:
                self.mailer.send_template(email, "already_registered")
            except Exception as exc:
                # 发送失败删除本次计数记录，不占用冷却或小时配额。
                try:
                    self.store.delete_code(code_id)
                except Exception:
                    pass
                self.log("发送「已注册」提醒失败：%s" % type(exc).__name__, level="WARN")
                raise PortalError("验证码邮件发送失败，请稍后重试", status=503,
                                  code="mail_failed")
            self.store.audit(None, email, "register_start", target=security.mask_email(email),
                             ip=ip, detail="已注册提醒邮件已发送")
            return {"next": "verify", "email": security.mask_email(email),
                    "resend_after": security_cfg["code_resend_seconds"], "verified": False}

        code, code_id = self._issue_code(email, "register", ip, fingerprint)
        try:
            self.mailer.send_template(
                email, "register_code", code=code,
                minutes=security_cfg["code_ttl_minutes"])
        except Exception as exc:
            # 发送失败清理验证码记录，不占用冷却与小时配额，也不留下 pending。
            try:
                self.store.delete_code(code_id)
            except Exception:
                pass
            self.log("验证码邮件发送失败：%s" % type(exc).__name__, level="WARN")
            raise PortalError("验证码邮件发送失败，请稍后重试", status=503,
                              code="mail_failed")
        self.store.upsert_pending(email, security.hash_password(password), ip, fingerprint, ua,
                                  referral_invite_code)
        self.store.audit(None, email, "register_start", target=security.mask_email(email),
                         ip=ip, detail="验证码已发送")
        return {"next": "verify", "email": security.mask_email(email),
                "resend_after": security_cfg["code_resend_seconds"], "verified": False}

    def _issue_code(self, email, purpose, ip, fingerprint):
        cfg = self.cfg["security"]
        with self.store.transaction():
            latest = self.store.latest_code(email, purpose)
            if latest:
                age = time.time() - float(latest["created_at"] or 0)
                if age < cfg["code_resend_seconds"]:
                    wait = max(1, int(cfg["code_resend_seconds"] - age + 1))
                    raise PortalError(
                        "请 %d 秒后再获取验证码" % wait,
                        status=429, code="code_cooldown", extra={"retry_after": wait})
            recent = self.store.code_recent_count(email, purpose, time.time() - 3600)
            if recent >= cfg["code_max_per_hour_per_email"]:
                raise PortalError("本小时验证码请求过多，请稍后再试", status=429,
                                  code="code_rate_limited")
            code = security.new_email_code()
            code_id = self.store.create_code(
                email, purpose, security.code_digest(email, code),
                cfg["code_ttl_minutes"] * 60, ip, fingerprint)
        return code, code_id

    def register_resend(self, email, ip):
        if not self.cfg["registration"]["enabled"]:
            raise PortalError("站点暂未开放注册", status=403, code="registration_closed")
        email = security.normalize_email(email)
        if not email:
            raise PortalError("请输入有效的邮箱地址", code="invalid_email")
        # 无论是否处于 pending 状态都限流，避免把接口当邮件轰炸器
        wait = self.limiter.hit("resend_ip", ip, 10, 3600)
        if wait:
            raise PortalError("重发过于频繁，请稍后再试", status=429, code="rate_limited")
        wait = self.limiter.hit("resend_email", email, 3, 3600)
        if wait:
            raise PortalError("该邮箱重发过于频繁，请稍后再试", status=429, code="rate_limited")
        pending = self.store.pending(email)
        if not pending:
            # 不暴露「这个邮箱没有待验证注册」，也绝不发信
            return {"ok": True, "resend_after": self.cfg["security"]["code_resend_seconds"]}
        code, code_id = self._issue_code(email, "register", ip, pending.get("fp") or "")
        try:
            self.mailer.send_template(email, "register_code", code=code,
                                      minutes=self.cfg["security"]["code_ttl_minutes"])
        except Exception:
            try:
                self.store.delete_code(code_id)
            except Exception:
                pass
            raise PortalError("验证码邮件发送失败，请稍后重试", status=503, code="mail_failed")
        return {"ok": True, "resend_after": self.cfg["security"]["code_resend_seconds"]}

    def register_verify(self, email, code, fingerprint, ip, ua, referral_invite_code=""):
        if not self.cfg["registration"]["enabled"]:
            raise PortalError("站点暂未开放注册", status=403, code="registration_closed")
        email = security.normalize_email(email)
        code = str(code or "").strip()
        if not email or not security.CODE_RE.match(code):
            raise PortalError("请输入 6 位验证码", code="invalid_code")
        pending = self.store.pending(email)
        latest = self.store.latest_code(email, "register")
        now = time.time()
        if not pending or not latest:
            raise PortalError("验证码已失效，请重新注册", code="code_expired")
        # 注册风控只信 pending 首次保存的连接 IP / 指纹，verify 请求不得覆盖。
        trusted_ip = str(pending.get("ip") or "")
        trusted_fp = str(pending.get("fp") or "")[:128]
        if latest["used_at"]:
            raise PortalError("验证码已使用，请重新获取", code="code_used")
        if float(latest["expires_at"] or 0) < now:
            raise PortalError("验证码已过期，请重新获取", code="code_expired")
        max_attempts = int(self.cfg["security"]["code_max_attempts"])
        attempts = self.store.bump_code_attempts(latest["id"], max_attempts)
        if attempts is None:
            raise PortalError("验证码已失效，请重新注册", code="code_expired")
        if attempts < 0:
            raise PortalError("验证码尝试次数过多，请重新获取", code="code_locked")
        if not security.code_matches(email, code, latest["code_hash"]):
            left = max(0, max_attempts - attempts)
            raise PortalError("验证码不正确，还可尝试 %d 次" % left,
                              code="invalid_code")
        free_plan = self.store.plans().get("free") or {}
        quota = int(free_plan.get("monthly_tokens") or self.cfg["registration"]["default_monthly_tokens"])
        concurrency = int(free_plan.get("concurrency_limit") if free_plan else
                          self.cfg["quota"]["default_concurrency"])
        referral_warning = ""
        user_id = None
        try:
            with self.store.transaction():
                # 配置可能在验证码校验期间被管理员关闭；写库前再复核一次。
                if not self.cfg["registration"]["enabled"]:
                    raise PortalError("站点暂未开放注册", status=403, code="registration_closed")
                self._check_registration_limits(email, trusted_fp, trusted_ip)
                used = self.store.execute(
                    "UPDATE email_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
                    (now, latest["id"]))
                if used.rowcount != 1:
                    raise PortalError("验证码已使用，请重新获取", code="code_used")
                if self.store.user_by_email(email):
                    self.store.delete_pending(email)
                    raise PortalError("该邮箱已注册，请直接登录", status=409, code="email_exists")
                try:
                    user_id = self.store.create_user(
                        email=email, password_hash=pending["password_hash"], role="user",
                        quota=quota, ip=trusted_ip, fp=trusted_fp,
                        ua=ua or pending["ua"], verified=True, plan="free",
                        concurrency_limit=concurrency)
                except sqlite3.IntegrityError:
                    raise PortalError("该邮箱已注册，请直接登录", status=409, code="email_exists")
                self.store.add_registration(user_id, email, trusted_ip, trusted_fp)
                self.store.audit(user_id, email, "register", target=str(user_id), ip=trusted_ip,
                                 detail="邮箱验证通过，账号已创建")
                referral_warning = self._attach_registration_referral(
                    user_id, email, pending.get("referral_invite_code") or "", trusted_ip)
                try:
                    self.store.delete_pending(email)
                except Exception as exc:
                    referral_warning = self._combine_warnings(
                        referral_warning, "账号已创建，但待验证注册清理失败：%s" % exc)
                    self._log_referral_warning(referral_warning)
        except PortalError as exc:
            # 上限检查在事务内完成；拒绝审计在回滚后独立写入。
            self._audit_registration_limit(email, trusted_fp, trusted_ip, exc)
            raise

        user = self.store.user_by_id(user_id)
        api_key, warning = "", referral_warning
        try:
            api_key = self.provision_key(user)
            user = self.store.user_by_id(user_id)
        except (GatewayError, PortalError) as exc:
            warning = self._combine_warnings(
                warning, "账号已创建，但 API Key 暂时未能开通，请登录后重试")
            self.log("注册用户 %s API Key 开通失败：%s" % (email, self._sync_error(exc)), level="WARN")
            self.store.update_user(user_id, key_state="error")
            user = self.store.user_by_id(user_id)
        # 注册已完成邮箱验证：当前浏览器指纹与出口 IP 视为该账号的常用登录环境。
        self._remember_login_trust(user, trusted_fp, trusted_ip)
        return {"user": user, "api_key": api_key, "warning": warning}

    def register_direct(self, email, password, fingerprint, invite_code, ip, ua,
                        referral_invite_code=""):
        """已废弃：邮箱验证码始终强制启用，保留该入口仅用于旧调用兼容。

        新代码必须走 ``register_start`` -> ``register_verify``。
        """
        email, fingerprint = self._validate_registration(
            email, password, fingerprint, invite_code, ip)
        if self.store.user_by_email(email):
            raise PortalError("该邮箱已注册，请直接登录", status=409, code="email_exists")
        free_plan = self.store.plans().get("free") or {}
        quota = int(free_plan.get("monthly_tokens") or self.cfg["registration"]["default_monthly_tokens"])
        concurrency = int(free_plan.get("concurrency_limit") if free_plan else
                          self.cfg["quota"]["default_concurrency"])
        try:
            user_id = self.store.create_user(
                email=email, password_hash=security.hash_password(password), role="user",
                quota=quota, ip=ip, fp=fingerprint, ua=ua, verified=False, plan="free",
                concurrency_limit=concurrency)
        except sqlite3.IntegrityError:
            raise PortalError("该邮箱已注册，请直接登录", status=409, code="email_exists")
        self.store.add_registration(user_id, email, ip, fingerprint)
        self.store.audit(user_id, email, "register", target=str(user_id), ip=ip,
                         detail="未启用邮箱验证，直接建号")
        referral_warning = self._attach_registration_referral(
            user_id, email, referral_invite_code, ip)
        user = self.store.user_by_id(user_id)
        api_key, warning = "", referral_warning
        try:
            api_key = self.provision_key(user)
        except (GatewayError, PortalError) as exc:
            warning = self._combine_warnings(
                warning, "账号已创建，但 API Key 暂时未能开通，请登录后重试")
            self.log("注册用户 %s API Key 开通失败：%s" % (email, self._sync_error(exc)), level="WARN")
            self.store.update_user(user_id, key_state="error")
        return {"user": self.store.user_by_id(user_id), "api_key": api_key,
                "warning": warning}

    # ------------------------------------------------------------ 登录
    def _check_login_credentials(self, email, password, totp_code, ip):
        email = security.normalize_email(email)
        cfg = self.cfg["security"]
        if not email or not password:
            raise PortalError("请输入邮箱和密码", code="invalid_credentials")
        wait = self.limiter.hit("login_ip", ip, cfg["login_max_per_minute"], 60)
        if wait:
            raise PortalError("尝试过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})
        wait = self.limiter.hit("login_email", email, cfg["login_max_per_hour_per_email"], 3600)
        if wait:
            raise PortalError("该账号尝试次数过多，请稍后再试", status=429,
                              code="rate_limited")
        user = self.store.user_by_email(email)
        stored = user["password_hash"] if user else self._dummy()
        ok = security.verify_password(password, stored)
        if not user or not ok:
            self.store.audit(user["id"] if user else None, email, "login_failed",
                             target=email, ip=ip, detail="口令不正确")
            raise PortalError("邮箱或密码不正确", status=401, code="invalid_credentials")
        if user["status"] != "active":
            raise PortalError("该账号已被停用，请联系管理员", status=403, code="account_suspended")
        if user.get("totp_enabled"):
            if not totp_code:
                raise PortalError("请输入动态验证码", status=401, code="totp_required")
            if not self._totp_verify_replay(user["id"], user.get("totp_secret") or "", totp_code):
                self.store.audit(user["id"], email, "login_failed", target=email, ip=ip,
                                 detail="动态验证码不正确")
                # 与密码错误统一提示，避免通过响应差异探测口令是否正确。
                raise PortalError("邮箱或密码不正确", status=401, code="invalid_credentials")
        return email, user

    def _totp_verify_replay(self, user_id, secret, code, consume=True):
        """校验 TOTP 并持久化最近 counter，拒绝同一时间步重放；秘密损坏返回 False。"""
        counter = security.totp_verify_counter(secret or "", code)
        if counter is None:
            return False
        if not consume:
            return True
        key = "totp_last_counter:%d" % int(user_id)
        with self.store.transaction():
            raw = self.store.setting(key)
            try:
                last = int(raw) if raw not in (None, "") else -1
            except (TypeError, ValueError):
                last = -1
            if counter <= last:
                return False
            self.store.set_setting(key, str(counter))
        return True

    @staticmethod
    def _parse_totp_counter(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def login(self, email, password, totp_code, ip, ua):
        """内部兼容入口：返回挑战信息或直接登录凭据（会话建立由调用方完成）。"""
        return self.start_login_otp(email, password, totp_code, ip, ua)

    # 常用登录设备/出口 IP 信任窗口：90 天，账号级持久化在 settings（随主备同步）。
    LOGIN_TRUST_TTL_SECONDS = 90 * 86400
    LOGIN_TRUST_MAX_ENTRIES = 20
    KEY_REVEAL_DAILY_LIMIT = 3

    @staticmethod
    def _login_trust_active(entry, now):
        if not isinstance(entry, dict):
            return False
        try:
            seen = float(entry.get("last_seen") or 0)
        except (TypeError, ValueError):
            return False
        return seen > now - Portal.LOGIN_TRUST_TTL_SECONDS

    def _is_trusted_login_context(self, user, fingerprint, ip):
        now = time.time()
        fp = str(fingerprint or "").strip()[:128]
        ip = str(ip or "").strip()
        for store_key, needle in (("login_trust_fp:%d" % int(user["id"]), fp),
                                  ("login_trust_ip:%d" % int(user["id"]), ip)):
            if not needle:
                continue
            rows = self.store.setting_json(store_key, {}) or {}
            if isinstance(rows, dict) and self._login_trust_active(rows.get(needle), now):
                return True
        return False

    def _remember_login_trust(self, user, fingerprint, ip):
        now = time.time()
        for store_key, needle in (("login_trust_fp:%d" % int(user["id"]), str(fingerprint or "").strip()[:128]),
                                  ("login_trust_ip:%d" % int(user["id"]), str(ip or "").strip())):
            if not needle:
                continue
            with self.store.transaction():
                rows = self.store.setting_json(store_key, {}) or {}
                if not isinstance(rows, dict):
                    rows = {}
                rows = {k: v for k, v in rows.items() if self._login_trust_active(v, now)}
                rows[needle] = {"last_seen": now}
                while len(rows) > self.LOGIN_TRUST_MAX_ENTRIES:
                    oldest = min(rows, key=lambda k: float(rows[k].get("last_seen") or 0))
                    del rows[oldest]
                self.store.set_setting(store_key, rows)

    def _complete_login_record(self, user, login_ip, detail):
        email = user["email"]
        login_ip = str(login_ip or "")
        self.limiter.clear("login_ip", login_ip)
        self.limiter.clear("login_email", email)
        self.store.update_user(user["id"], last_login_at=time.time(), last_login_ip=login_ip)
        self.store.audit(user["id"], email, "login", target=str(user["id"]), ip=login_ip,
                         detail=detail)
        return self.store.user_by_id(user["id"])

    def start_login_otp(self, email, password, totp_code, ip, ua, fingerprint=""):
        """按角色与设备/出口可信度分流登录二次验证。

        - 管理员：密码 + 邮箱 OTP；若开启 TOTP，填对密码 + 动态码后可直接建立会话
          （返回 ``authenticated=True``，由调用方签发会话 Cookie）。
        - 普通用户：开启 TOTP 仍需先通过动态码；常用设备指纹或常用登录 IP 免邮箱 OTP，
          新设备/新出口 IP 仍需邮箱 OTP，验证通过后该设备指纹与 IP 进入 90 天信任期。
        """
        import wbportal.auth_otp as auth_otp
        email, user = self._check_login_credentials(email, password, totp_code, ip)
        # 注意：_check_login_credentials 对 TOTP 用户已消费过一次动态码 counter，
        # 本函数后续不得再次校验同一个 totp_code（同时间步会被防重放拒绝）。
        if user.get("role") == "admin" and user.get("totp_enabled"):
            user = self._complete_login_record(
                user, ip, "管理员密码与动态验证码校验通过")
            self._remember_login_trust(user, fingerprint, ip)
            return {"authenticated": True, "method": "password_totp",
                    "user": user}
        if user.get("role") != "admin" and self._is_trusted_login_context(user, fingerprint, ip):
            user = self._complete_login_record(
                user, ip, "密码校验通过（常用设备或常用登录 IP）")
            self._remember_login_trust(user, fingerprint, ip)
            return {"authenticated": True, "method": "trusted_context",
                    "user": user}
        challenge = auth_otp.create_login_challenge(
            self.store, self.mailer, self.cfg, email, ip, ua)
        challenge["authenticated"] = False
        challenge["requires_email_otp"] = True
        return challenge

    def verify_login_otp(self, challenge_id, email, code, fingerprint=""):
        import wbportal.auth_otp as auth_otp
        user_id = auth_otp.verify_login_challenge(self.store, challenge_id, email, code)
        user = self.store.user_by_id(user_id) if user_id else None
        if user is None or user["status"] != "active":
            raise PortalError("邮箱或密码不正确", status=401, code="invalid_credentials")
        challenge = self.store.otp_challenge(int(challenge_id))
        login_ip = challenge.get("ip") if challenge else ""
        user = self._complete_login_record(user, login_ip, "密码与邮箱验证码校验通过")
        self._remember_login_trust(user, fingerprint, login_ip)
        return user

    def _totp_key_file(self):
        return os.path.join(os.path.dirname(os.path.abspath(self.store.path)), "totp.key")

    def encrypt_legacy_totp_secrets(self):
        """启动/恢复时把历史明文 TOTP 密钥迁移为应用层密文（幂等、失败即抛错）。"""
        import wbportal.store as store_module
        return store_module.encrypt_legacy_totp_secrets(
            self.store, key_file=self._totp_key_file())

    def start_totp(self, user, password, totp_code, ip=""):
        user = self.store.user_by_id(user["id"])
        if user is None:
            raise PortalError("用户不存在", status=404, code="not_found")
        wait = self.limiter.hit("totp_password", str(user["id"]), 5, 900)
        if wait:
            raise PortalError("尝试过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})
        if not security.verify_password(password or "", user.get("password_hash") or ""):
            self.store.audit(user["id"], user["email"], "totp_reauth_failed",
                             target=str(user["id"]), ip=ip, detail="密码不正确")
            raise PortalError("密码不正确", status=400, code="invalid_password")
        if user.get("totp_enabled"):
            if not totp_code:
                raise PortalError("请输入当前动态验证码", status=400, code="totp_required")
            if not self._totp_verify_replay(
                    user["id"], user.get("totp_secret") or "", totp_code):
                self.store.audit(user["id"], user["email"], "totp_reauth_failed",
                                 target=str(user["id"]), ip=ip, detail="动态验证码不正确")
                raise PortalError("动态验证码不正确", status=400, code="totp_invalid")
        secret = security.new_totp_secret()
        self.store.update_user(
            user["id"],
            totp_pending_secret=security.encrypt_totp_secret(
                secret, key_file=self._totp_key_file()))
        self.store.audit(user["id"], user["email"], "totp_rebind_started",
                         target=str(user["id"]), ip=ip, detail="开始绑定两步验证")
        return {"secret": secret,
                "uri": security.totp_uri(secret, user["email"], self.cfg["site_name"])}

    def enable_totp(self, user, code, ip=""):
        user = self.store.user_by_id(user["id"])
        if user is None:
            raise PortalError("用户不存在", status=404, code="not_found")
        wait = self.limiter.hit("totp_enable", str(user["id"]), 10, 3600)
        if wait:
            raise PortalError("尝试过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})
        pending = user.get("totp_pending_secret") or ""
        if not pending:
            raise PortalError("请先开始绑定两步验证", code="totp_not_pending")
        counter = security.totp_verify_counter(pending, code)
        if counter is None:
            self.store.audit(user["id"], user["email"], "totp_enable_failed",
                             target=str(user["id"]), ip=ip, detail="动态验证码不正确")
            raise PortalError("动态验证码不正确", code="totp_invalid")
        encrypted_secret = security.encrypt_totp_secret(pending, key_file=self._totp_key_file())
        # 启用与重放计数必须同库同事务提交，启用码随即不能再次用于登录。
        with self.store.transaction():
            current = self.store.user_by_id(user["id"])
            if current is None or (current.get("totp_pending_secret") or "") != pending:
                raise PortalError("绑定状态已变化，请重新绑定", code="totp_not_pending")
            self.store.update_user(
                user["id"], totp_secret=encrypted_secret,
                totp_pending_secret="", totp_enabled=1)
            self.store.set_setting("totp_last_counter:%d" % int(user["id"]), str(counter))
        self.store.audit(user["id"], user["email"], "totp_enable",
                         target=str(user["id"]), ip=ip, detail="开启两步验证")
        self._notify_security(user, "totp_changed", action="开启")
        return {"ok": True}

    def disable_totp(self, user, password, totp_code, ip=""):
        user = self.store.user_by_id(user["id"])
        if user is None:
            raise PortalError("用户不存在", status=404, code="not_found")
        wait = self.limiter.hit("totp_password", str(user["id"]), 5, 900)
        if wait:
            raise PortalError("尝试过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})
        if not security.verify_password(password or "", user.get("password_hash") or ""):
            self.store.audit(user["id"], user["email"], "totp_reauth_failed",
                             target=str(user["id"]), ip=ip, detail="密码不正确")
            raise PortalError("密码不正确", status=401, code="invalid_password")
        if user.get("totp_enabled"):
            if not totp_code:
                raise PortalError("请输入当前动态验证码", status=400, code="totp_required")
            if not self._totp_verify_replay(
                    user["id"], user.get("totp_secret") or "", totp_code):
                self.store.audit(user["id"], user["email"], "totp_reauth_failed",
                                 target=str(user["id"]), ip=ip, detail="动态验证码不正确")
                raise PortalError("动态验证码不正确", status=400, code="totp_invalid")
        self.store.update_user(user["id"], totp_enabled=0, totp_secret="",
                               totp_pending_secret="")
        with self.store.transaction():
            self.store.set_setting("totp_last_counter:%d" % int(user["id"]), "")
        self.store.audit(user["id"], user["email"], "totp_disable",
                         target=str(user["id"]), ip=ip, detail="关闭两步验证")
        self._notify_security(user, "totp_changed", action="关闭")
        return {"ok": True}

    def start_step_up_otp(self, user, session_hash, action, ip, ua):
        import wbportal.auth_otp as auth_otp
        return auth_otp.create_step_up_challenge(
            self.store, self.mailer, self.cfg, user, session_hash, action, ip, ua)

    def verify_step_up_otp(self, challenge_id, session_hash, action, code):
        import wbportal.auth_otp as auth_otp
        return auth_otp.verify_step_up_challenge(
            self.store, challenge_id, session_hash, action, code)

    # 常规运营写操作：同一管理员会话完成一次邮箱验证后，30 分钟内免重复 OTP；
    # 高风险动作（改密/TOTP/API Key/用户角色/重置密码/赠送余额/备份/退款/人工权益/
    # 网关口令/会话下线等）不共享该宽限。网关写入仍保留独立的 120 秒同动作宽限。
    STEP_UP_ROUTINE_ACTIONS = frozenset({
        "admin_settings_write",
        "admin_models_bulk",
        "admin_model_write",
        "admin_weight_policy",
        "admin_plan_write",
        "admin_redeem_write",
        "admin_announcement_write",
        "admin_sync_write",
        "admin_channel_config",
        "admin_channel_account",
        "pool_manage",
        "user_pool",
        "model_mapping",
        "admin_invite_settings",
        "admin_user_quota",
        "admin_payment_channel_write",
        "admin_payment_catalog_write",
        "admin_payment_reconcile",
    })
    STEP_UP_ROUTINE_GRACE_SECONDS = 30 * 60
    STEP_UP_GRACE_ACTIONS = {"admin_gateway_write": 120}

    def grant_step_up_grace(self, session_hash, action):
        if not session_hash:
            return
        action = str(action or "")
        if action == "key_rotate":
            return
        now = time.time()
        changed = False
        seconds = self.STEP_UP_GRACE_ACTIONS.get(action)
        if seconds:
            self._step_up_grants[(str(session_hash), action)] = now + seconds
            changed = True
        if action in self.STEP_UP_ROUTINE_ACTIONS:
            self._step_up_grants[(str(session_hash), "*")] = (
                now + self.STEP_UP_ROUTINE_GRACE_SECONDS)
            changed = True
        if changed and len(self._step_up_grants) > 2000:
            self._step_up_grants = {key: expiry for key, expiry in self._step_up_grants.items()
                                    if expiry > now}

    def step_up_grace_valid(self, session_hash, action):
        if str(action or "") == "key_rotate":
            # 轮换 API Key 属于用户明确要求每次验证的高危操作，绝不复用会话宽限。
            return False
        if not session_hash or not action:
            return False
        session_hash = str(session_hash)
        action = str(action)
        now = time.time()
        keys = [(session_hash, action)]
        if action in self.STEP_UP_ROUTINE_ACTIONS:
            keys.append((session_hash, "*"))
        for key in keys:
            expiry = self._step_up_grants.get(key, 0)
            if expiry > now:
                return True
            self._step_up_grants.pop(key, None)
        return False

    def _dummy(self):
        with self._dummy_lock:
            if not self._dummy_hash:
                self._dummy_hash = security.hash_password(security.new_token(8))
            return self._dummy_hash

    # ------------------------------------------------------------ 会话
    def create_session(self, user, ip, ua):
        cfg = self.cfg["security"]
        token = security.new_token(32)
        csrf = security.new_token(24)
        self.store.create_session(
            security.token_digest(token), user["id"], csrf,
            cfg["session_ttl_hours"] * 3600, ip=ip, ua=ua)
        return token, csrf

    def session_user(self, token, ip=""):
        if not token:
            return None
        digest = security.token_digest(token)
        session = self.store.session(digest)
        if not session:
            return None
        now = time.time()
        idle_limit = self.cfg["security"]["session_idle_minutes"] * 60
        if float(session["expires_at"]) < now or now - float(session["last_seen"]) > idle_limit:
            self.store.delete_session(digest)
            return None
        user = self.store.user_by_id(session["user_id"])
        if not user or user["status"] != "active":
            self.store.delete_session(digest)
            return None
        if now - float(session["last_seen"]) > 60:
            self.store.touch_session(digest, now)
        return {"user": user, "session": session, "token_digest": digest}

    def logout(self, token):
        if token:
            self.store.delete_session(security.token_digest(token))

    def change_password(self, user, current, new, revoke_keys=False, ip=""):
        if not security.verify_password(current, user["password_hash"]):
            raise PortalError("当前密码不正确", status=400, code="invalid_password")
        problem = security.password_problem(new, user["email"],
                                            self.cfg["security"]["password_min_length"])
        if problem:
            raise PortalError(problem, code="weak_password")
        self.store.update_user(user["id"], password_hash=security.hash_password(new),
                               must_change_password=0)
        self.store.delete_user_sessions(user["id"])
        rotated, failed = 0, 0
        if revoke_keys:
            try:
                keys = self.store.list_api_keys(user["id"])
            except Exception:
                keys = []
            for row in keys:
                key_id = str(row.get("gateway_key_id") or "")
                if not key_id:
                    continue
                try:
                    self.rotate_api_key(
                        user, key_id,
                        "pwd-revoke:%d:%s:%s" % (user["id"], key_id, secrets.token_hex(4)), ip)
                    rotated += 1
                except Exception as exc:
                    failed += 1
                    self.log("修改密码后轮换 API Key 失败：%s" % type(exc).__name__, level="WARN")
        self.store.audit(user["id"], user["email"], "password_change",
                         target=str(user["id"]), ip=ip,
                         detail=json.dumps({"revoke_keys": bool(revoke_keys),
                                            "keys_rotated": rotated,
                                            "keys_failed": failed}, ensure_ascii=False))
        self._notify_security(user, "password_changed")
        return {"revoke_keys": bool(revoke_keys), "keys_rotated": rotated,
                "keys_failed": failed}

    def revoke_other_sessions(self, user, keep_token_digest, ip=""):
        keep_hash = str(keep_token_digest or "")
        if not keep_hash:
            raise PortalError("当前会话无效，请重新登录", status=401, code="unauthorized")
        before = int(self.store.value(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND token_hash <> ?",
            (user["id"], keep_hash), 0))
        self.store.delete_user_sessions(user["id"], keep_hash=keep_hash)
        self.store.audit(user["id"], user["email"], "sessions_revoked",
                         target=str(user["id"]), ip=ip,
                         detail=json.dumps({"revoked": before}, ensure_ascii=False))
        return {"revoked": before}

    def _notify_security(self, user_or_email, template, **values):
        """安全通知邮件后台发送，失败只记日志，绝不阻塞或影响主流程。"""
        email = (user_or_email.get("email") if isinstance(user_or_email, dict)
                 else str(user_or_email or ""))
        if not email:
            return

        def _send():
            try:
                self.mailer.send_template(email, template, **values)
            except Exception as exc:
                self.log("安全通知邮件发送失败：%s" % type(exc).__name__, level="WARN")

        try:
            threading.Thread(target=_send, name="portal-security-mail", daemon=True).start()
        except Exception:
            pass

    # ------------------------------------------------------------ Key
    def plan_config(self, plan_id):
        plan = self.store.plans().get(str(plan_id or "free"))
        if plan:
            return plan
        return dict(plans.PLAN_DEFAULTS.get(str(plan_id or "free"),
                                            plans.PLAN_DEFAULTS["free"]))

    def weight_policy(self):
        return plans.normalize_policy(self.store.setting_json("weight_policy", {}) or {})

    def effective_weight(self, model_id, at=None):
        model = self.store.model(model_id)
        if not model:
            return 1.0
        policy = self.weight_policy()
        base = float(model.get("weight") or 1.0)
        peak = float(model.get("peak_multiplier") or 1.0)
        multiplier = peak if plans.is_peak(at if at is not None else time.time(), policy) else 1.0
        return max(0.0, base * multiplier * float(policy.get("pressure_multiplier") or 1.0))

    def standard_weight(self, model_id, at):
        return self.effective_weight(model_id, at)

    def standard_weight_resolver(self):
        policy = self.weight_policy()
        model_rows = {row["id"]: row for row in self.store.query("SELECT * FROM models")}
        pressure = float(policy.get("pressure_multiplier") or 1.0)
        def resolve(model_id, at):
            model = model_rows.get(model_id)
            rates = credit_rates.rates_for(model_id)
            is_peak_now = plans.is_peak(at, policy)
            # 积分制高峰策略：deepseek-v4.1-flash / deepseek-v4-pro 高峰 ×2，其余 1.0；
            # 不读取历史遗留的 DB peak_multiplier（2.2/1.5 等旧值）。
            peak_rate = (float(rates.get("peak_multiplier") or 1.0)
                         if rates is not None and "peak_multiplier" in rates else
                         (2.0 if model_id in ("deepseek-v4.1-flash", "deepseek-v4-pro") else 1.0))
            multiplier = (peak_rate if is_peak_now else 1.0) * pressure
            fallback_weight = (float(model["weight"] or 0.0) if model
                               else float(plans.PLAN_AVERAGE_WEIGHT.get("free", 0.003186)))
            if rates is not None:
                # 回退权重按积分/千原始 Token 与内部单位自洽（DB weight 数值为毫积分/Token）
                base_fallback = float(model["weight"] or 0.0) if model else fallback_weight
                return {
                    "rates": rates,
                    "multiplier": multiplier,
                    "fallback": max(0.0, base_fallback * multiplier),
                }
            return max(0.0, fallback_weight * multiplier)
        return resolve

    def allowed_model_ids(self, user):
        """当前用户 Key 可调用的模型：可见 + 套餐档位允许。"""
        rows = self.store.query(
            "SELECT id, tier FROM models WHERE available=1 AND visible=1 ORDER BY sort, id")
        rank = plans.plan_rank(user.get("plan") or "free")
        return [str(row["id"]) for row in rows
                if plans.plan_rank(row["tier"] or "free") <= rank]

    def model_access_context(self, user):
        """返回当前用户的池与全局回退顺序，供客户端模板说明来源。"""
        pool = pools.resolve_pool(self.store, user)
        if not pool or not int(pool.get("enabled") or 0):
            return {"pool": None, "channel_order": []}
        channels = [dict(row) for row in self.store.query(
            """SELECT pc.channel_id, pc.priority, c.name, c.realm
               FROM pool_channels pc JOIN channels c ON c.id=pc.channel_id
               WHERE pc.pool_id=? AND pc.enabled=1 AND c.enabled=1
               ORDER BY pc.priority, pc.channel_id""", (pool["id"],))]
        order = [row["realm"] for row in channels]
        return {"pool": {"id": pool["id"], "name": pool["name"],
                         "scope": pool.get("scope") or "text", "channels": channels},
                "channel_order": order}

    def models_for_user(self, user):
        allowed = set(self.allowed_model_ids(user))
        pool = pools.resolve_pool(self.store, user)
        if not pools.has_pools(self.store):
            # 无池迁移前保持旧版目录行为，但始终提供稳定的 sources 契约。
            return [dict(item, sources=[]) for item in self.store.models(only_visible=True)
                    if item["id"] in allowed]
        if not pool or not int(pool.get("enabled") or 0):
            return []
        channel_ids = {int(row["channel_id"]) for row in self.store.query(
            """SELECT DISTINCT a.channel_id FROM pool_members m
               JOIN channel_accounts a ON a.id=m.account_id
               JOIN pool_channels pc ON pc.pool_id=m.pool_id AND pc.channel_id=a.channel_id
               JOIN channels c ON c.id=a.channel_id
               WHERE m.pool_id=? AND m.enabled=1 AND pc.enabled=1 AND c.enabled=1
                 AND a.enabled=1 AND a.scope=? AND lower(c.health) IN ('ok','healthy')
                 AND lower(a.health) IN ('ok','healthy')""", (pool["id"], pool.get("scope") or "text"))}
        grouped = model_sources._source_rows(self.store)
        result = []
        for item in self.store.models(only_visible=True):
            if item["id"] not in allowed:
                continue
            sources = [source for source in grouped.get(item["id"], [])
                       if source["available"] and source["channel_id"] in channel_ids
                       and source["account_count"] > 0]
            if sources:
                result.append(dict(item, sources=sources))
        return result

    def public_models(self):
        """匿名目录：默认关闭，只返回明确允许公开的安全字段。"""
        if self.cfg.get("models_public") is not True:
            return []
        fields = ("id", "name", "description", "context_length", "max_output",
                  "capabilities", "tags", "vendor")
        models = []
        for item in self.store.models(only_visible=True):
            model = {name: item.get(name) for name in fields}
            model["id"] = str(model["id"])
            model["name"] = str(model["name"] or model["id"])
            model["description"] = str(model["description"] or "")
            model["vendor"] = str(model["vendor"] or "")
            model["context_length"] = int(model["context_length"] or 0)
            model["max_output"] = int(model["max_output"] or 0)
            model["capabilities"] = {
                name: bool((model["capabilities"] or {}).get(name))
                for name in ("vision", "tool_calls", "reasoning")}
            model["tags"] = [str(tag) for tag in (model["tags"] or [])
                             if isinstance(tag, str)]
            models.append(model)
        return models

    def public_status(self):
        """匿名状态：只暴露可达性与同步摘要，绝不返回内部错误详情。

        使用短 TTL 缓存 + 单飞锁，避免匿名请求放大为对全部网关的健康探测。
        """
        now = time.time()
        with self._public_status_lock:
            cached_at, cached = self._public_status_cache
            rows = self.gateway_registry.list_enabled()
            signature = tuple(
                (row.get("id"), row.get("base_url"), int(row.get("enabled", 0) or 0))
                for row in rows)
            cache_signature = getattr(self, "_public_status_signature", None)
            if (cached is not None and now - cached_at < 15
                    and cache_signature == signature):
                return copy.deepcopy(cached)
            reachable = bool(rows)
            for row in rows:
                try:
                    self.gateway_registry.client(row).health()
                except Exception:
                    reachable = False
            sync = self.store.setting_json("models_sync", {}) or {}
            if not isinstance(sync, dict):
                sync = {}
            at = sync.get("at")
            try:
                at = float(at) if at is not None else None
            except (TypeError, ValueError, OverflowError):
                at = None
            ok = sync.get("ok") is True
            result = {"gateway_reachable": reachable,
                      "models_sync": {"at": at, "ok": ok, "stale": not ok},
                      "checked_at": time.time()}
            self._public_status_cache = (time.time(), copy.deepcopy(result))
            self._public_status_signature = signature
            return result

    def public_announcements(self, now=None):
        """匿名公告：只返回当前生效内容的纯文本 / Markdown 源。"""
        return self.store.active_announcements(now=now, limit=100)

    def _announcement_limit(self, key, actor, maximum=120):
        wait = self.limiter.hit(key, str(actor["id"]), maximum, 3600)
        if wait:
            raise PortalError("操作过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})

    @staticmethod
    def _announcement_time(value, name):
        if value in (None, ""):
            return None
        if isinstance(value, bool):
            raise PortalError("%s必须是有效时间戳" % name, code="bad_announcement")
        try:
            timestamp = float(value)
        except (TypeError, ValueError):
            raise PortalError("%s必须是有效时间戳" % name, code="bad_announcement")
        if not math.isfinite(timestamp) or timestamp < 0:
            raise PortalError("%s必须是有效时间戳" % name, code="bad_announcement")
        return timestamp

    @classmethod
    def _announcement_values(cls, payload, partial=False):
        values = {}
        if not partial or "title" in payload:
            title = str(payload.get("title") or "").strip()
            if not 1 <= len(title) <= 120:
                raise PortalError("公告标题长度必须为 1–120", code="bad_announcement")
            values["title"] = title
        if not partial or "content" in payload:
            content = str(payload.get("content") or "")
            if not content.strip() or len(content) > 20000:
                raise PortalError("公告内容长度必须为 1–20000", code="bad_announcement")
            values["content"] = content
        for name in ("pinned", "enabled"):
            if name in payload or (not partial and name in payload):
                if not isinstance(payload.get(name), bool):
                    raise PortalError("公告%s状态必须是布尔值" % name, code="bad_announcement")
                values[name] = payload[name]
        if not partial:
            values.setdefault("pinned", False)
            values.setdefault("enabled", True)
        for name in ("starts_at", "ends_at"):
            if name in payload or not partial:
                values[name] = cls._announcement_time(payload.get(name), name)
        starts_at, ends_at = values.get("starts_at"), values.get("ends_at")
        if starts_at is not None and ends_at is not None and starts_at >= ends_at:
            raise PortalError("结束时间必须晚于开始时间", code="bad_announcement")
        return values

    @staticmethod
    def _announcement_result(result):
        item = result.get("announcement")
        if item is not None:
            item["content_format"] = "markdown"
        return result

    def admin_create_announcement(self, actor, payload, idempotency_key, ip=""):
        self._require_admin(actor)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        self._announcement_limit("announcement_admin_create", actor, maximum=30)
        values = self._announcement_values(payload or {})
        try:
            result = self.store.create_announcement(
                actor, values, idempotency_key, self._key_request_hash(values), ip)
        except AnnouncementError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code)
        return self._announcement_result(result)

    def admin_update_announcement(self, actor, announcement_id, payload, idempotency_key, ip=""):
        self._require_admin(actor)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        self._announcement_limit("announcement_admin_update", actor)
        values = self._announcement_values(payload or {}, partial=True)
        if not values:
            raise PortalError("没有需要更新的公告字段", code="bad_announcement")
        request = {"id": int(announcement_id), "values": values}
        try:
            result = self.store.update_announcement(
                actor, int(announcement_id), values, idempotency_key,
                self._key_request_hash(request), ip)
        except AnnouncementError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code)
        return self._announcement_result(result)

    def admin_delete_announcement(self, actor, announcement_id, idempotency_key, ip=""):
        self._require_admin(actor)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        self._announcement_limit("announcement_admin_delete", actor)
        request = {"id": int(announcement_id)}
        try:
            return self.store.delete_announcement(
                actor, int(announcement_id), idempotency_key,
                self._key_request_hash(request), ip)
        except AnnouncementError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code)

    def admin_list_announcements(self, search="", enabled=None, pinned=None, state="",
                                 page=1, page_size=50):
        if state not in ("", "upcoming", "active", "expired"):
            raise PortalError("公告状态筛选无效", code="bad_announcement")
        page = max(1, int(page))
        page_size = max(1, min(100, int(page_size)))
        rows, total = self.store.list_announcements(
            search, enabled, pinned, state, page_size, (page - 1) * page_size)
        return {"announcements": rows, "total": total, "page": page,
                "pages": max(1, (total + page_size - 1) // page_size)}

    def _quota_context(self, user, at=None):
        """返回 Resolver 选中的当前配额周期；Free 周期固定使用 UTC+8 自然月。"""
        now = int(time.time() if at is None else at)
        spans = period_resolver.resolve_spans(self.store, user["id"])
        try:
            span = period_resolver.span_for_time(spans, now)
        except ValueError:
            span = None
        if span is not None and span.kind == "paid":
            period = self.store.one(
                "SELECT * FROM user_plan_periods WHERE id=? AND user_id=?",
                (span.source_id, user["id"]))
            if period is None:
                raise ValueError("无效的付费周期")
            row = self.store.one("SELECT * FROM user_plan_periods WHERE id=?", (span.source_id,))
            count = entitlements._sub_count(dict(row)) if row is not None else 1
            k = max(0, int((now - float(span.start_at)) // entitlements.SUB_PERIOD_SECONDS))
            k = min(k, count - 1)
            sub_start = int(span.start_at) + k * int(entitlements.SUB_PERIOD_SECONDS)
            sub_end = int(span.end_at) if k == count - 1 else min(
                int(span.end_at), sub_start + int(entitlements.SUB_PERIOD_SECONDS))
            return {"period": dict(period), "key": "paid:%s:sub:%d" % (span.source_id, k),
                    "main_key": span.key, "start_at": sub_start, "end_at": sub_end,
                    "quota": int(span.quota_tokens)}
        free_key = entitlements._free_period_key(now)
        current_free_key = entitlements._free_period_key(None)
        if free_key == current_free_key:
            current_user = self.store.user_by_id(user["id"]) or user
            # 仅 Free 用户的 users.quota_monthly_tokens 是当前免费周期权威额度。
            # 付费周期已到期但 expire_periods 尚未运行时，users 仍保留付费套餐
            # 额度，不能用它覆盖 Free 快照；此时沿用快照或 Free 套餐默认值。
            if str(current_user.get("plan") or "free") == "free":
                desired_quota = int(current_user.get("quota_monthly_tokens") or 0)
                existing = self.store.one(
                    "SELECT quota_tokens FROM entitlement_quota_periods WHERE user_id=? AND period_key=?",
                    (user["id"], free_key))
                if existing is None or int(existing["quota_tokens"] or 0) != desired_quota:
                    entitlements.update_free_quota_period(
                        self.store, user["id"], desired_quota, at=now)
        span = entitlements._span_for_key(self.store, user["id"], free_key)
        return {"period": None, "key": span.key,
                "start_at": int(span.start_at), "end_at": int(span.end_at),
                "quota": int(span.quota_tokens)}

    def _desired_key_settings_base(self, user, month_standard_used=None):
        """返回 (enabled, daily_limit_m, models, concurrency)，不含池白名单。"""
        if user["status"] != "active":
            return False, 0, None, int(user["concurrency_limit"] or 0)
        plan = self.plan_config(user.get("plan") or "free")
        if not int(plan.get("enabled") or 0):
            return False, 0, None, int(user["concurrency_limit"] or 0)
        context = self._quota_context(user)
        quota = context["quota"]
        models = None
        if self.cfg["models"]["enforce_visibility"]:
            models = self.allowed_model_ids(user)
        concurrency = max(0, int(user["concurrency_limit"] or 0))
        if self.cfg["models"]["enforce_visibility"] and not models:
            # 网关把空 models 解释为“不限制模型”。门户不能用它表达
            # “拒绝全部模型”，只能停用 Key，等模型重新开放后再恢复。
            return False, 0, models, concurrency
        plan_daily = max(0, int(plan.get("daily_tokens") or 0))
        if month_standard_used is None:
            usage = self.store.usage_period_sum(
                user["id"], context["start_at"], context["end_at"])
            used_month = int(usage.get("standard_tokens") or 0)
        else:
            used_month = int(month_standard_used or 0)
        if quota <= 0:
            return True, 0, models, concurrency
        if not self.cfg["quota"]["enforce"]:
            return True, 0, models, concurrency
        entitlements.reconcile_usage(
            self.store, user["id"], context["key"], used_month)
        user = self.store.user_by_id(user["id"])
        today = day_key()
        used_today_raw = int(self.store.usage_sum(user["id"], today, today).get("total_tokens") or 0)
        remaining = entitlements.effective_remaining(
            self.store, user, context["key"], used_month)
        if remaining <= 0:
            return False, 0, models, concurrency
        # 网关日上限是原始 Token；门户按最低积分单价把剩余内部额度折算成宽松的
        # 原始 Token 预算。真实积分超支由下一轮配额同步停用 Key 兜底。
        average_weight = max(0.0001, float(plans.PLAN_AVERAGE_WEIGHT.get(
            user.get("plan") or "free", 0.003186)))
        # 保守预算：取当前允许模型中最贵的参考权重，避免高价模型在同步间隔内大幅透支。
        try:
            candidate_models = models if models is not None else self.allowed_model_ids(user)
            for model_id in candidate_models or []:
                ref_weight = credit_rates.reference_weight(model_id)
                if ref_weight and ref_weight > average_weight:
                    average_weight = float(ref_weight)
        except Exception:
            pass
        raw_remaining = remaining / average_weight
        daily = int(math.ceil((raw_remaining + used_today_raw) / float(MIB)))
        if plan_daily:
            daily = min(daily, int(math.ceil((plan_daily / average_weight) / float(MIB))))
        return True, max(1, daily), models, concurrency

    def desired_key_settings(self, user, month_standard_used=None):
        enabled, daily, models, concurrency = self._desired_key_settings_base(
            user, month_standard_used)
        pool = pools.resolve_pool(self.store, user)
        # 完全无池保留旧版语义；有池但无归属、空池或无健康成员均拒绝全部。
        if pools.has_pools(self.store) and not pools.key_accounts(self.store, user):
            return False, 0, models, concurrency
        return enabled, daily, models, concurrency

    @staticmethod
    def _key_pool_fields(user, store):
        return pools.key_access(store, user)

    def _gateway_targets(self):
        """返回启用网关及独立客户端；单个客户端构造失败不阻断其他网关。"""
        targets, errors = [], []
        for row in self.gateway_registry.list_enabled():
            try:
                targets.append((row, self.gateway_registry.client(row)))
            except Exception as exc:
                errors.append({"gateway_id": row.get("id"), "name": row.get("name", ""),
                               "ok": False, "error": self._sync_error(exc)})
        return targets, errors

    def _channel_gateway(self):
        """渠道与模型来源控制面客户端：扇出到全部启用网关。

        默认单例可能仍指向已停用的网关（例如历史配置），渠道同步绝不能
        继续用它；没有任何启用网关时显式失败，由同步循环记录诊断。
        """
        targets, errors = self._gateway_targets()
        if not targets:
            raise GatewayError("；".join(item["error"] for item in errors)
                               if errors else "没有启用的网关")
        return gateways.GatewayFanout([client for _row, client in targets])

    def _fanout_key_write(self, operation, increment_global=False):
        """同一业务操作按网关执行；Key 明文由调用方仅生成一次。"""
        targets, errors = self._gateway_targets()
        for row, client in targets:
            try:
                result = operation(client, row) or {}
                result.update({"gateway_id": row.get("id"), "name": row.get("name", ""),
                               "ok": True, "error": ""})
                errors.append(result)
                self.store.update_gateway_health(row["id"], ok=True)
            except Exception as exc:
                errors.append({"gateway_id": row.get("id"), "name": row.get("name", ""),
                               "ok": False, "error": self._sync_error(exc)})
                self.store.update_gateway_health(row["id"], ok=False,
                                                 error=self._sync_error(exc))
        sync = gateway_results.merge_sync_results(errors)
        if sync.get("gateway_synced"):
            self._bump_key_generations(sync, increment_global=increment_global)
        return sync

    def _bump_key_generations(self, sync, increment_global=False):
        """凭据版本：全局创建/轮换加一，成功网关对齐当前全局版本。"""
        with self.store.transaction():
            if increment_global:
                current = int(self.store.setting("portal_key_generation", "0") or 0)
                current += 1
                self.store.set_setting("portal_key_generation", str(current))
            else:
                current = int(self.store.setting("portal_key_generation", "0") or 0)
            for item in sync.get("gateways") or []:
                if item.get("ok"):
                    self.store.set_setting(
                        "gateway_key_generation:%s" % item.get("gateway_id"), str(current))

    @staticmethod
    def _require_gateway_sync(sync):
        if sync.get("status") == "failed":
            raise GatewayError("；".join(item["error"] for item in sync.get("errors") or [])
                               or "网关暂时不可用，请稍后重试", status=502)
        if sync.get("gateway_synced"):
            return
        raise PortalError("部分网关未能完成 Key 操作，请重试或检查网关状态",
                          status=502, code="gateway_sync_partial", extra={"sync": {
                              "status": "partial", "partial": True,
                              "gateway_synced": False,
                              "gateways": [{"gateway_id": item.get("gateway_id"),
                                            "name": item.get("name", ""), "ok": item.get("ok")}
                                           for item in sync.get("gateways") or []]}})

    def provision_key(self, user, only_if_missing=False):
        """创建 / 轮换用户 Key，返回**只出现这一次**的明文。

        ``only_if_missing=True`` 用于用户自助补开：已有有效 Key 时返回
        ``None``，避免把补开接口误用成免密轮换接口。
        """
        if only_if_missing and user.get("key_id") and user.get("key_state") == "active":
            pool, accounts, unrestricted = self._key_pool_fields(user, self.store)
            enabled, daily, models, concurrency = self.desired_key_settings(user)
            row = {"id": user["key_id"], "key": "", "accounts": list(accounts),
                   "enabled": bool(enabled and (unrestricted or accounts))}

            def refresh(client, gateway_row):
                exists = any(str(entry.get("id") or "") == str(user["key_id"])
                             for entry in client.list_keys())
                if exists:
                    client.save_keys([dict(row, realm=gateway_row.get("realm", ""))])
                return {"missing": int(not exists)}

            sync = self._fanout_key_write(refresh)
            if sync.get("errors"):
                self._require_gateway_sync(sync)
            if sync.get("gateway_synced"):
                return None
            # 任一网关缺失时下落为统一重建，同一明文分发到全部网关。
        key_id = user.get("key_id") or ("p_" + secrets.token_hex(8))
        secret = security.new_api_key()
        digest = security.token_digest(secret)
        enabled, daily, models, concurrency = self.desired_key_settings(user)
        pool, accounts, unrestricted = self._key_pool_fields(user, self.store)
        row = {
            "id": key_id,
            "name": "portal:%s" % (user["email"],),
            "key": secret,
            "realm": self.cfg["gateway"]["realm"],
            "models": models if models is not None else [],
            "accounts": list(accounts),
            "concurrency_limit": concurrency,
            "daily_token_limit": daily,
            "credit_limit": 0,
            "enabled": enabled,
        }
        def save(client, gateway_row):
            client.save_keys([dict(row, realm=gateway_row.get("realm", row["realm"]))])

        self._require_gateway_sync(self._fanout_key_write(save, increment_global=True))
        self.store.update_user(user["id"], key_id=key_id,
                               key_masked=security.mask_key(secret),
                               key_state="active", key_created_at=time.time())
        if self.store.api_key(user["id"], key_id):
            self.store.update_api_key(user["id"], key_id,
                                      key_masked=security.mask_key(secret), state="active",
                                      key_digest=digest)
        else:
            self.store.insert_api_key(user["id"], "主 Key", key_id,
                                      security.mask_key(secret), is_primary=True,
                                      digest=digest)
        self.store.audit(user["id"], user["email"], "key_provision",
                         target=key_id, detail="门户开通/轮换 API Key")
        return secret

    def rotate_key(self, user):
        return self.provision_key(self.store.user_by_id(user["id"]))

    # ------------------------------------------------------------ 支付订单
    def available_payment_channels(self):
        if self.payment_provider is not None:
            provider = self.payment_provider
            name = str(getattr(provider, "name", "") or "alipay")
            label = str(getattr(provider, "label", "") or
                        ("支付宝直连" if name == "alipay" else name))
            return [{"id": None, "provider": name, "provider_label": label,
                     "name": label, "enabled": True, "sort": 0,
                     "supports_refund_api": bool(
                         getattr(provider, "supports_refund_api", True))}]
        return payment_channels.available_channels(self.store)

    def payment_products(self, user):
        products = payment_catalog.list_products(self.store, user)
        products["channels"] = self.available_payment_channels()
        return products

    def _payment_rate(self, user, scope, maximum):
        wait = self.limiter.hit(scope, str(user["id"]), maximum, 60)
        if wait:
            raise PortalError("支付操作过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})


    def create_payment_order(self, user, payload, idempotency_key, ip="", origin=""):
        self._payment_rate(user, "payment_order_create", 10)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        payload = payload or {}
        want_qr = payload.get("want_qr") is True
        request = {
            "product_type": str(payload.get("product_type") or "").strip().lower(),
            "plan_id": str(payload.get("plan_id") or "").strip().lower(),
            "billing_cycle": str(payload.get("billing_cycle") or "").strip().lower(),
            "addon_id": str(payload.get("addon_id") or "").strip().lower(),
            "channel_id": payload.get("channel_id"),
        }
        binding = _PaymentProviderBinding(self, origin, self.payment_provider)
        try:
            channel, provider = binding.prepare_new_order(request.get("channel_id"))
            options = {
                "ip": ip, "channel": channel,
                # 幂等重放时按原订单 channel_id/provider 解析 Provider，禁止改用新通道。
                "resolver": (binding.for_order if self.payment_provider is None else None),
            }
            return payments.create_order(
                self.store, provider, user, request, idempotency_key,
                self._key_request_hash({
                    key: value for key, value in request.items() if key != "channel_id"
                    or value not in (None, "")}), want_qr=want_qr, **options)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc
        except PortalError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def list_payment_orders(self, user, limit=50, offset=0):
        self._payment_rate(user, "payment_orders_list", 60)
        rows, total = payments.list_user_orders(self.store, user["id"], limit, offset)
        return {"orders": rows, "total": total, "limit": int(limit), "offset": int(offset)}

    def resume_payment_checkout(self, user, order_no, want_qr=False, ip=""):
        self._payment_rate(user, "payment_order_checkout", 20)
        binding = _PaymentProviderBinding(self, self.cfg.get("public_url") or "",
                                          self.payment_provider)
        try:
            return payments.resume_order_checkout(
                self.store, binding, user, order_no, want_qr=bool(want_qr), ip=ip)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def cancel_payment_order(self, user, order_no, ip=""):
        self._payment_rate(user, "payment_order_cancel", 15)
        binding = _PaymentProviderBinding(self, self.cfg.get("public_url") or "",
                                          self.payment_provider)
        try:
            result = payments.cancel_user_order(self.store, binding, user, order_no)
            return dict(result, order_no=str(order_no or ""))
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def _schedule_zhiwei_event_processing(self):
        """通知已可靠入库后异步触发智维查单交付，避免 10s 回调超时与重投风暴。"""
        lock = self._payment_reconcile_lock
        if not lock.acquire(False):
            return False

        def _worker():
            try:
                binding = _PaymentProviderBinding(self, self.cfg.get("public_url") or "",
                                                  self.payment_provider)
                payments.process_zhiwei_events(self.store, binding)
            except Exception as exc:
                try:
                    self.log("智维支付异步事件处理失败：%s" % type(exc).__name__, level="WARN")
                except Exception:
                    pass
            finally:
                lock.release()

        try:
            thread = threading.Thread(target=_worker, name="portal-zhiwei-notify", daemon=True)
            thread.start()
            return True
        except Exception as exc:
            lock.release()
            try:
                self.log("智维支付异步处理线程启动失败：%s" % type(exc).__name__, level="WARN")
            except Exception:
                pass
            return False

    def refresh_payment_order(self, user, order_no):
        self._payment_rate(user, "payment_order_refresh", 30)
        try:
            payments.get_user_order(self.store, user["id"], order_no)
            order = self.store.order_by_no(order_no)
            binding = _PaymentProviderBinding(self, self.cfg.get("public_url") or "",
                                              self.payment_provider)
            if order is not None and order["status"] in ("pending", "paid"):
                result = payments.query_and_deliver(
                    self.store, binding.for_order(order), order_no)
            else:
                result = {"ok": True, "status": "not_queryable"}
            return {"order": payments.get_user_order(self.store, user["id"], order_no),
                    "result": result}
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def get_payment_order(self, user, order_no):
        self._payment_rate(user, "payment_order_detail", 60)
        try:
            return payments.get_user_order(self.store, user["id"], order_no)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def request_payment_refund(self, user, order_no, reason, idempotency_key, ip=""):
        self._payment_rate(user, "payment_refund_request", 10)
        key = self._normalize_idempotency_key(idempotency_key)
        request = {"order_no": str(order_no or ""), "reason": str(reason or "").strip()}
        try:
            return payments.request_refund(self.store, user, order_no, reason, key,
                                           self._key_request_hash(request))
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def admin_payment_orders(self, actor, limit=50, offset=0, search="", status="",
                             channel_id=None):
        self._channel_actor(actor)
        self._payment_rate(actor, "admin_payment_orders", 60)
        rows, total = payments.list_admin_orders(
            self.store, limit, offset, search, status, channel_id=channel_id)
        return {"orders": rows, "total": total, "limit": int(limit), "offset": int(offset)}

    def _admin_payment_write(self, actor, payload, scope, maximum=20, resource=None,
                             reserve=False):
        self._channel_actor(actor)
        if not isinstance(payload, dict):
            raise PortalError("支付管理请求必须是 JSON 对象", status=400, code="invalid_payment_request")
        self._payment_rate(actor, scope, maximum)
        key = self._normalize_idempotency_key(
            payload.get("idempotency_key") or payload.get("_header_idempotency_key"))
        clean = self._channel_request(payload)
        if resource:
            clean = {"payload": clean, "resource": resource}
        request = clean
        request_hash = self._key_request_hash(request)
        cached = self._channel_replay(actor, scope, key, request)
        if cached is not None:
            return key, request_hash, dict(cached, replayed=True)
        if reserve:
            acquired = self.store.reserve_idempotency_record(
                actor["id"], scope, key, request_hash, {"status": "pending"})
            if not acquired:
                cached = self._channel_replay(actor, scope, key, request)
                if cached is not None:
                    return key, request_hash, dict(cached, replayed=True)
                raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                                  code="idempotency_in_progress",
                                  extra={"retry_after": 5})
        return key, request_hash, None

    def _release_payment_claim(self, actor, scope, key, request_hash):
        """仅清理本次请求创建的未完成占位，避免误删其他请求终态。"""
        try:
            row = self.store.idempotency_record(actor["id"], scope, key)
            if row is not None and int(row.get("status") or 0) in (102, 103) \
                    and row.get("request_hash") == request_hash:
                self.store.delete_idempotency_record(actor["id"], scope, key)
        except Exception:
            pass

    @_payment_serialized
    def admin_payment_query(self, actor, payload, order_id, ip="", origin=""):
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, "admin_payment_query", 60, resource={"order_id": int(order_id)})
        if cached is not None:
            return cached
        try:
            result = payments.admin_query_order(
                self.store, _PaymentProviderBinding(self, origin, self.payment_provider), order_id)
            response = dict(result, replayed=False)
            self.store.save_idempotency_record(actor["id"], "admin_payment_query", key,
                                               request_hash, response)
            self.store.audit(actor["id"], actor["email"], "admin_payment_order_queried",
                             target=str(order_id), ip=ip)
            return response
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    @_payment_serialized
    def admin_payment_refund(self, actor, payload, order_id, ip="", origin=""):
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, "admin_payment_refund", resource={"order_id": int(order_id)})
        if cached is not None:
            return cached
        try:
            payment_payload = self._channel_request(payload)
            return payments.admin_refund(
                self.store, _PaymentProviderBinding(self, origin, self.payment_provider), actor,
                order_id, payment_payload, key, request_hash, ip=ip)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    @_payment_serialized
    def admin_payment_adjust_entitlement(self, actor, payload, order_id, ip=""):
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, "admin_payment_entitlement_adjustment",
            resource={"order_id": int(order_id)})
        if cached is not None:
            return cached
        try:
            payment_payload = self._channel_request(payload)
            return payments.admin_adjust_entitlement(
                self.store, actor, order_id, payment_payload, key, request_hash, ip=ip)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    @_payment_serialized
    def admin_payment_mark_refund(self, actor, payload, order_id, ip="", origin=""):
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, "admin_payment_mark_refund",
            resource={"order_id": int(order_id), "action": "mark_refund"})
        if cached is not None:
            return cached
        try:
            payment_payload = self._channel_request(payload)
            return payments.admin_mark_refund(
                self.store, _PaymentProviderBinding(self, origin, self.payment_provider), actor,
                order_id, payment_payload, key, request_hash, ip=ip)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def admin_payment_events(self, actor, limit=50, offset=0, search="", provider="",
                             verify_status="", process_status=""):
        self._channel_actor(actor)
        self._payment_rate(actor, "admin_payment_events", 60)
        items, total = payments.list_admin_events(
            self.store, limit, offset, search, provider, verify_status, process_status)
        return {"events": items, "total": total, "limit": int(limit), "offset": int(offset)}

    def admin_payment_channels(self, actor):
        self._channel_actor(actor)
        self._payment_rate(actor, "admin_payment_channels", 60)
        return {"channels": payment_channels.list_channels(self.store)}

    @_payment_serialized
    def admin_payment_channel_create(self, actor, payload, ip=""):
        scope = "admin_payment_channel_write"
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, scope, resource={"channel_id": None, "action": "create"}, reserve=True)
        if cached is not None:
            return cached
        try:
            clean = self._channel_request(payload)
            with self.store.transaction():
                row = payment_channels.create_channel(self.store, clean)
                response = {"channel": payment_channels.public_channel(row)}
                self.store.audit(actor["id"], actor["email"], "payment_channel_created",
                                 target=str(row["id"]), ip=ip,
                                 detail=json.dumps({"provider": row["provider"], "name": row["name"]},
                                                   ensure_ascii=False))
                self.store.save_idempotency_record(actor["id"], scope, key, request_hash, response)
            return response
        except payment_channels.ChannelError as exc:
            self._release_payment_claim(actor, scope, key, request_hash)
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc
        except Exception as exc:
            self._release_payment_claim(actor, scope, key, request_hash)
            if isinstance(exc, PortalError):
                raise
            raise PortalError("支付通道创建失败，请稍后重试", status=400,
                              code="payment_channel_error") from exc

    @_payment_serialized
    def admin_payment_channel_update(self, actor, payload, channel_id, ip=""):
        scope = "admin_payment_channel_write"
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, scope,
            resource={"channel_id": int(channel_id), "action": "update"}, reserve=True)
        if cached is not None:
            return cached
        try:
            clean = self._channel_request(payload)
            clean.pop("id", None)
            clean.pop("code", None)
            with self.store.transaction():
                row = payment_channels.update_channel(self.store, channel_id, clean)
                response = {"channel": payment_channels.public_channel(row)}
                self.store.audit(actor["id"], actor["email"], "payment_channel_updated",
                                 target=str(channel_id), ip=ip,
                                 detail=json.dumps({"provider": row["provider"], "name": row["name"],
                                                    "enabled": bool(row["enabled"])}, ensure_ascii=False))
                self.store.save_idempotency_record(actor["id"], scope, key, request_hash, response)
            return response
        except payment_channels.ChannelError as exc:
            self._release_payment_claim(actor, scope, key, request_hash)
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc
        except Exception as exc:
            self._release_payment_claim(actor, scope, key, request_hash)
            if isinstance(exc, PortalError):
                raise
            raise PortalError("支付通道更新失败，请稍后重试", status=400,
                              code="payment_channel_error") from exc

    @_payment_serialized
    def admin_payment_channel_delete(self, actor, payload, channel_id, ip=""):
        scope = "admin_payment_channel_write"
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, scope,
            resource={"channel_id": int(channel_id), "action": "delete"}, reserve=True)
        if cached is not None:
            return cached
        try:
            with self.store.transaction():
                payment_channels.delete_channel(self.store, channel_id)
                response = {"deleted": True, "id": int(channel_id)}
                self.store.audit(actor["id"], actor["email"], "payment_channel_deleted",
                                 target=str(channel_id), ip=ip)
                self.store.save_idempotency_record(actor["id"], scope, key, request_hash, response)
            return response
        except payment_channels.ChannelError as exc:
            self._release_payment_claim(actor, scope, key, request_hash)
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc
        except Exception as exc:
            self._release_payment_claim(actor, scope, key, request_hash)
            if isinstance(exc, PortalError):
                raise
            raise PortalError("支付通道删除失败，请稍后重试", status=400,
                              code="payment_channel_error") from exc

    def admin_payment_catalog(self, actor):
        self._channel_actor(actor)
        self._payment_rate(actor, "admin_payment_catalog", 60)
        rows = {row["id"]: dict(row) for row in
                self.store.query("SELECT * FROM plans ORDER BY id")}
        plan_items = []
        for plan_id in plans.PLAN_ORDER:
            row = rows.get(plan_id) or payment_catalog._plan_row(self.store, plan_id)
            prices = payment_catalog.plan_prices(row)
            plan_items.append({
                "plan_id": plan_id,
                "name": row.get("name") or plans.PLAN_DEFAULTS[plan_id]["name"],
                "price_month_cents": int(prices.get("month", 0)),
                "price_year_cents": int(prices.get("year", 0)),
                "enabled": True if plan_id == "free" else bool(row.get("enabled", 1)),
                "monthly_tokens": int(row.get("monthly_tokens") or 0),
                "daily_tokens": int(row.get("daily_tokens") or 0),
                "concurrency_limit": int(row.get("concurrency_limit") or 0),
            })
        addon_items = []
        for row in self.store.payment_addons():
            addon_items.append({
                "id": row["id"], "title": row["title"], "tokens": int(row["tokens"]),
                "amount_cents": int(row["amount_cents"]), "enabled": bool(row["enabled"]),
                "sort": int(row.get("sort") or 0),
                "reference_count": self.store.payment_addon_reference_count(row["id"]),
            })
        return {"plans": plan_items, "addons": addon_items}

    @staticmethod
    def _catalog_int(value, name, minimum):
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise PortalError("%s 必须是大于等于 %d 的整数" % (name, minimum),
                              status=400, code="invalid_payment_catalog")
        return value

    @_payment_serialized
    def admin_update_payment_catalog(self, actor, payload, ip=""):
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, "admin_payment_catalog_write", maximum=30, reserve=False)
        if cached is not None:
            return cached
        clean = self._channel_request(payload)
        if not isinstance(clean, dict):
            raise PortalError("商品配置必须是对象", status=400, code="invalid_payment_catalog")
        unknown = set(clean) - {"plans", "addons", "delete_addon_ids"}
        if unknown:
            raise PortalError("不支持的配置字段：%s" % ", ".join(sorted(unknown)),
                              status=400, code="invalid_payment_catalog")
        plan_updates = clean.get("plans") or []
        addon_updates = clean.get("addons") or []
        delete_ids = clean.get("delete_addon_ids") or []
        if not isinstance(plan_updates, list) or not isinstance(addon_updates, list) \
                or not isinstance(delete_ids, list):
            raise PortalError("plans/addons/delete_addon_ids 必须是数组",
                              status=400, code="invalid_payment_catalog")
        if len(plan_updates) > 10 or len(addon_updates) > 100 or len(delete_ids) > 100:
            raise PortalError("商品配置数量超出限制", status=400, code="invalid_payment_catalog")
        normalized_plans = []
        seen_plan_ids = set()
        for item in plan_updates:
            if not isinstance(item, dict):
                raise PortalError("套餐配置必须是对象", status=400,
                                  code="invalid_payment_catalog")
            unknown = set(item) - {"plan_id", "price_month_cents", "price_year_cents", "enabled"}
            if unknown:
                raise PortalError("套餐配置包含不支持的字段", status=400,
                                  code="invalid_payment_catalog")
            plan_id = str(item.get("plan_id") or "").strip().lower()
            if plan_id not in plans.PLAN_ORDER:
                raise PortalError("套餐不存在：%s" % plan_id, status=400,
                                  code="invalid_payment_catalog")
            if plan_id in seen_plan_ids:
                raise PortalError("套餐配置重复：%s" % plan_id, status=400,
                                  code="invalid_payment_catalog")
            seen_plan_ids.add(plan_id)
            month = self._catalog_int(item.get("price_month_cents", 0), "月付价格", 0)
            year = self._catalog_int(item.get("price_year_cents", 0), "年付价格", 0)
            enabled = item.get("enabled", True)
            if not isinstance(enabled, bool):
                raise PortalError("enabled 必须是布尔值", status=400,
                                  code="invalid_payment_catalog")
            if plan_id == "free" and (month != 0 or year != 0):
                raise PortalError("免费套餐价格固定为 0", status=400,
                                  code="invalid_payment_catalog")
            normalized_plans.append((plan_id, month, year, enabled))
        normalized_addons = []
        seen_addon_ids = set()
        for item in addon_updates:
            if not isinstance(item, dict):
                raise PortalError("加量包配置必须是对象", status=400,
                                  code="invalid_payment_catalog")
            unknown = set(item) - {"id", "title", "tokens", "amount_cents", "enabled", "sort"}
            if unknown:
                raise PortalError("加量包配置包含不支持的字段", status=400,
                                  code="invalid_payment_catalog")
            addon_id = str(item.get("id") or "").strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", addon_id):
                raise PortalError("加量包标识格式无效", status=400,
                                  code="invalid_payment_catalog")
            if addon_id in seen_addon_ids:
                raise PortalError("加量包标识重复：%s" % addon_id, status=400,
                                  code="invalid_payment_catalog")
            seen_addon_ids.add(addon_id)
            title = str(item.get("title") or "").strip()
            if not title or len(title) > 80:
                raise PortalError("加量包标题长度必须为 1–80", status=400,
                                  code="invalid_payment_catalog")
            tokens = self._catalog_int(item.get("tokens"), "Token 数", 1)
            amount = self._catalog_int(item.get("amount_cents"), "售价", 1)
            enabled = item.get("enabled", True)
            if not isinstance(enabled, bool):
                raise PortalError("enabled 必须是布尔值", status=400,
                                  code="invalid_payment_catalog")
            sort = item.get("sort", 0)
            if isinstance(sort, bool) or not isinstance(sort, int):
                raise PortalError("sort 必须是整数", status=400,
                                  code="invalid_payment_catalog")
            normalized_addons.append((addon_id, title, tokens, amount, enabled, sort))
        normalized_delete = []
        for raw_id in delete_ids:
            addon_id = str(raw_id or "").strip().lower()
            if not addon_id:
                raise PortalError("删除的加量包标识无效", status=400,
                                  code="invalid_payment_catalog")
            if addon_id in normalized_delete:
                raise PortalError("删除的加量包标识重复：%s" % addon_id, status=400,
                                  code="invalid_payment_catalog")
            normalized_delete.append(addon_id)
        if set(normalized_delete) & {item[0] for item in normalized_addons}:
            raise PortalError("不能同时更新并删除同一个加量包", status=400,
                              code="invalid_payment_catalog")
        # 所有字段先校验再插入 102 占位；失败请求可沿用原幂等键修正后重试。
        acquired = self.store.reserve_idempotency_record(
            actor["id"], "admin_payment_catalog_write", key, request_hash,
            {"status": "pending"})
        if not acquired:
            cached = self._channel_replay(
                actor, "admin_payment_catalog_write", key,
                self._channel_request(payload))
            if cached is not None:
                return dict(cached, replayed=True)
            raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                              code="idempotency_in_progress", extra={"retry_after": 5})
        try:
            with self.store.transaction():
                for plan_id, month, year, enabled in normalized_plans:
                    self.store.set_plan(plan_id, enabled=1 if enabled else 0,
                                        price_month_cents=month, price_year_cents=year)
                for addon_id, title, tokens, amount, enabled, sort in normalized_addons:
                    self.store.upsert_payment_addon(
                        addon_id, title, tokens, amount, enabled=enabled, sort=sort)
                for addon_id in normalized_delete:
                    if self.store.payment_addon(addon_id) is None:
                        raise PortalError("加量包不存在：%s" % addon_id, status=404,
                                          code="payment_addon_not_found")
                    if self.store.payment_addon_reference_count(addon_id) > 0:
                        raise PortalError("加量包已有历史订单，只能停用不能删除",
                                          status=409, code="payment_addon_in_use")
                    self.store.delete_payment_addon(addon_id)
        except PortalError:
            self._release_payment_claim(actor, "admin_payment_catalog_write", key, request_hash)
            raise
        except Exception as exc:
            self._release_payment_claim(actor, "admin_payment_catalog_write", key, request_hash)
            raise PortalError("商品配置保存失败，请稍后重试", status=400,
                              code="invalid_payment_catalog") from exc
        response = self.admin_payment_catalog(actor)
        self.store.save_idempotency_record(actor["id"], "admin_payment_catalog_write",
                                           key, request_hash, response)
        self.store.audit(actor["id"], actor["email"], "payment_catalog_updated",
                         target="payment_catalog", ip=ip,
                         detail=json.dumps({"plans": len(normalized_plans),
                                            "addons": len(normalized_addons),
                                            "deleted": len(normalized_delete)}))
        return response

    @_payment_serialized
    def admin_trigger_payment_reconcile(self, actor, payload, ip=""):
        key, request_hash, cached = self._admin_payment_write(
            actor, payload, "admin_payment_reconcile", maximum=10)
        if cached is not None:
            return cached
        if not self._payment_reconcile_lock.acquire(False):
            raise PortalError("支付对账正在进行中，请稍后再试", status=409,
                              code="reconcile_in_progress")
        try:
            result = self.reconcile_payments()
        finally:
            self._payment_reconcile_lock.release()
        response = dict(result, replayed=False)
        self.store.save_idempotency_record(actor["id"], "admin_payment_reconcile",
                                           key, request_hash, response)
        self.store.audit(actor["id"], actor["email"], "payment_reconcile_triggered",
                         target="payment", ip=ip)
        return response

    @_payment_serialized
    def admin_payment_cancel_refund(self, actor, payload, refund_id, ip=""):
        self._channel_actor(actor)
        if not isinstance(payload, dict):
            raise PortalError("退款取消请求必须是 JSON 对象", status=400,
                              code="invalid_refund_request")
        scope = "admin_payment_refund_cancel"
        key = self._normalize_idempotency_key(
            payload.get("idempotency_key") or payload.get("_header_idempotency_key"))
        request = {"payload": self._channel_request(payload),
                   "resource": {"refund_id": str(refund_id)}}
        request_hash = self._key_request_hash(request)
        cached = self._channel_replay(actor, scope, key, request)
        if cached is not None:
            return cached
        try:
            result = payments.admin_cancel_refund(
                self.store, actor, refund_id, self._channel_request(payload),
                key, request_hash, ip=ip)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc
        response = dict(result)
        self.store.audit(actor["id"], actor["email"], "payment_refund_cancelled",
                         target=str(refund_id), ip=ip,
                         detail=json.dumps({"status": response.get("status") or "cancelled"},
                                           ensure_ascii=False))
        return response

    @_payment_serialized
    def admin_payment_event_retry(self, actor, payload, event_id, ip="", origin=""):
        self._channel_actor(actor)
        payload = payload if isinstance(payload, dict) else {}
        self._payment_rate(actor, "admin_payment_event_retry", 30)
        event = self.store.one("SELECT * FROM payment_events WHERE id=?", (int(event_id),))
        if event is None:
            raise PortalError("支付事件不存在", status=404, code="payment_event_not_found")
        event = dict(event)
        if event.get("verify_status") != "verified":
            raise PortalError("未通过验签的支付事件不能重试", status=409,
                              code="payment_event_not_retryable")
        status = str(event.get("process_status") or "")
        if status not in ("received", "failed", "rejected"):
            raise PortalError("当前支付事件状态无需重试", status=409,
                              code="payment_event_not_retryable")
        if status == "rejected":
            if event.get("provider") != "zhiweipay":
                raise PortalError("已拒绝的支付事件需要人工核实，不能直接重放", status=409,
                                  code="payment_event_not_retryable")
            # 智维退款先到等场景：订单后续已交付时可重新入队；由事件处理逻辑再次判定。
            with self.store.transaction():
                self.store.execute(
                    """UPDATE payment_events SET process_status='received', error='',
                           processed_at=NULL
                       WHERE id=? AND process_status='rejected' AND verify_status='verified'""",
                    (int(event_id),))
        if event.get("provider") == "zhiweipay":
            binding = _PaymentProviderBinding(self, origin, self.payment_provider)
            try:
                processed = payments.process_zhiwei_events(self.store, binding)
            except Exception as exc:
                raise PortalError("智维支付事件处理失败：%s" % self._sync_error(exc),
                                  status=500, code="payment_event_retry_failed") from exc
            result = {"processed": processed if isinstance(processed, (int, list, dict)) else 1}
        else:
            retry = payments.retry_pending_deliveries(self.store)
            result = dict(retry)
        current = self.store.one("SELECT * FROM payment_events WHERE id=?", (int(event_id),))
        event_payload = {"id": int(event_id),
                         "process_status": (current["process_status"] if current is not None else "")}
        if current is not None and hasattr(payments, "_event_summary"):
            event_payload.update(payments._event_summary(dict(current)))
        response = {"event": event_payload, "result": result}
        self.store.audit(actor["id"], actor["email"], "payment_event_retry",
                         target=str(event_id), ip=ip,
                         detail=json.dumps({"provider": event.get("provider"),
                                            "previous_status": status}, ensure_ascii=False))
        return response

    @_payment_serialized
    def admin_payment_manual_deliver(self, actor, payload, order_id, ip="", origin=""):
        self._channel_actor(actor)
        payload = payload if isinstance(payload, dict) else {}
        self._payment_rate(actor, "admin_payment_manual_deliver", 20)
        order = self.store.one("SELECT * FROM payment_orders WHERE id=?", (int(order_id),))
        if order is None:
            raise PortalError("订单不存在", status=404, code="order_not_found")
        order = dict(order)
        if order.get("status") not in ("paid", "delivered") and not (
                order.get("status") == "pending" and int(order.get("amount_cents") or 0) == 0):
            raise PortalError("仅已支付订单可人工交付", status=409,
                              code="order_not_payable")
        reason = str(payload.get("reason") or "管理员人工确认交付").strip()[:200]
        try:
            result = entitlements.deliver_order(self.store, order)
        except ValueError as exc:
            raise PortalError(str(exc), status=409, code="order_not_deliverable") from exc
        sync_result = self._sync_after_change()
        self.store.audit(actor["id"], actor["email"], "payment_manual_deliver",
                         target=str(order_id), ip=ip,
                         detail=json.dumps({"reason": reason,
                                            "already_delivered": bool(result.get("already_delivered")),
                                            "order_no": order.get("order_no") or ""},
                                           ensure_ascii=False))
        response = {"order": payments._safe_order(result["order"], self.store)
                    if hasattr(payments, "_safe_order") else result["order"],
                    "period": result.get("period"), "addon": result.get("addon"),
                    "already_delivered": bool(result.get("already_delivered")),
                    "sync": sync_result}
        return response

    def request_plan_change(self, user, payload, ip=""):
        """用户自助预约降级：在当前付费周期结束后切换目标套餐。"""
        if not isinstance(payload, dict):
            raise PortalError("套餐变更请求必须是对象", code="invalid_plan_change")
        to_plan_id = plans.normalize_plan_id(payload.get("plan_id"))
        billing_cycle = str(payload.get("billing_cycle") or "month").strip().lower()
        try:
            change = entitlements.schedule_downgrade(
                self.store, user["id"], to_plan_id, billing_cycle)
        except ValueError as exc:
            raise PortalError(str(exc), status=409, code="plan_change_rejected") from exc
        self.store.audit(user["id"], user["email"], "payment_plan_change",
                         target=str(user["id"]), ip=ip,
                         detail=json.dumps({"to_plan_id": to_plan_id,
                                            "billing_cycle": billing_cycle,
                                            "effective_at": change.get("effective_at")},
                                           ensure_ascii=False))
        return {"change": change}

    @_payment_serialized
    def admin_payment_plan_change(self, actor, payload, target_id, ip=""):
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise PortalError("套餐变更请求必须是对象", code="invalid_plan_change")
        target = self.store.user_by_id(target_id)
        if target is None:
            raise PortalError("用户不存在", status=404, code="not_found")
        to_plan_id = plans.normalize_plan_id(payload.get("plan_id"))
        billing_cycle = str(payload.get("billing_cycle") or "month").strip().lower()
        try:
            change = entitlements.schedule_downgrade(
                self.store, target_id, to_plan_id, billing_cycle)
        except ValueError as exc:
            raise PortalError(str(exc), status=409, code="plan_change_rejected") from exc
        self.store.audit(actor["id"], actor["email"], "admin_payment_plan_change",
                         target=str(target_id), ip=ip,
                         detail=json.dumps({"to_plan_id": to_plan_id,
                                            "billing_cycle": billing_cycle,
                                            "effective_at": change.get("effective_at")},
                                           ensure_ascii=False))
        return {"change": change}

    def _zhiwei_verify_provider(self, order, binding):
        if order is not None:
            if str(order.get("provider") or "") != "zhiweipay":
                return None
            try:
                provider = binding.for_order(order)
            except Exception:
                provider = None
            if provider is not None and hasattr(provider, "verify_webhook"):
                return provider
        if self.payment_provider is not None:
            if hasattr(self.payment_provider, "verify_webhook"):
                return self.payment_provider
            return None
        for row in self.store.payment_channels():
            parsed = payment_channels.parse_row(row)
            if parsed.get("provider") != "zhiweipay" or not payment_channels.channel_configured(parsed):
                continue
            try:
                return payment_channels.build_provider(self.cfg, parsed, "")
            except payment_channels.ChannelError:
                continue
        return None

    def handle_zhiweipay_notify(self, raw_body, headers, ip=""):
        wait = self.limiter.hit("payment_notify", ip, 120, 60)
        if wait:
            raise PortalError("支付通知过于频繁，请稍后再试", status=429,
                              code="rate_limited", extra={"retry_after": wait})
        headers = headers if hasattr(headers, "get") else {}
        payload = {}
        try:
            raw_text = raw_body.decode("utf-8") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body or "")
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, UnicodeError, TypeError):
            payload = {}
        remote_no = str(payload.get("remote_no") or "").strip()
        order = self.store.order_by_no(remote_no) if remote_no else None
        binding = _PaymentProviderBinding(self, "", self.payment_provider)
        provider = self._zhiwei_verify_provider(order, binding)
        if provider is None:
            payments.reject_zhiwei_webhook(self.store, payload, headers, "provider_unavailable", ip)
            return {"ok": False, "status": "provider_unavailable"}
        try:
            verified = provider.verify_webhook(raw_body, headers)
        except Exception as exc:
            verified = {"ok": False, "error_type": type(exc).__name__}
        if not isinstance(verified, dict) or verified.get("ok") is not True:
            reason = (verified.get("error_type") if isinstance(verified, dict) else "") or "verify_failed"
            payments.reject_zhiwei_webhook(self.store, payload, headers, str(reason)[:64], ip)
            return {"ok": False, "status": "verify_failed"}
        # 已入库事件由幂等事件键去重；新写入事件触发后台查单交付，通知接口立即返回。
        payments.accept_zhiwei_event(self.store, verified, ip=ip)
        self._schedule_zhiwei_event_processing()
        return {"ok": True, "status": "accepted"}

    def handle_alipay_notify(self, form, ip=""):
        wait = self.limiter.hit("payment_notify", ip, 120, 60)
        if wait:
            raise PortalError("支付通知过于频繁，请稍后再试", status=429,
                              code="rate_limited", extra={"retry_after": wait})
        form = form if hasattr(form, "get") else {}
        if self.payment_provider is not None:
            # 测试/兼容注入 Provider 的旧路径保持不变。
            provider = _PaymentProviderBinding(self, "", self.payment_provider)
            try:
                return payments.handle_notify(self.store, provider, form, ip=ip)
            except payments.PaymentError as exc:
                raise PortalError(exc.message, status=exc.status, code=exc.code) from exc
        order_no = str(form.get("out_trade_no") or "").strip()[:64]
        order = self.store.order_by_no(order_no) if order_no else None
        if order is not None and str(order.get("provider") or "") != "alipay":
            provider = _RejectNotifyProvider("alipay")
            return payments.handle_notify(self.store, provider, form, ip=ip)
        if order is not None and order.get("channel_id") is not None:
            channel_row = self.store.payment_channel(order.get("channel_id"))
            if channel_row is None or not int(channel_row.get("enabled") or 0):
                # 停用/删除通道的订单回调不验签交付，仅记录可审计失败事件。
                provider = _RejectNotifyProvider("alipay")
                return payments.handle_notify(self.store, provider, form, ip=ip)
        # 通道模式：传给 payments.handle_notify 的绑定会在验签前按订单
        # channel_id/provider 解析真实通道 Provider（含 app_id/seller_id 校验），
        # 订单不存在时遍历启用且配置完整的 alipay 通道逐一尝试验签。
        binding = _PaymentProviderBinding(self, "", None)
        try:
            return payments.handle_notify(self.store, binding, form, ip=ip)
        except payments.PaymentError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code) from exc

    def reconcile_payments(self):
        provider = _PaymentProviderBinding(self, "", self.payment_provider)
        result = payments.reconcile_orders(
            self.store, provider, max_orders=self.PAYMENT_RECONCILE_MAX_ORDERS,
            time_budget=self.PAYMENT_RECONCILE_BUDGET_SECONDS)
        try:
            result["refunds"] = payments.reconcile_refunds(
                self.store, provider, limit=100, time_budget=self.PAYMENT_RECONCILE_BUDGET_SECONDS)
        except Exception as exc:
            self.log("支付退款对账失败：%s" % type(exc).__name__, level="WARN")
        payments.retry_pending_deliveries(self.store)
        return result

    # ------------------------------------------------------------ 兑换码
    def _redeem_limit(self, key, identity, maximum, window):
        wait = self.limiter.hit(key, identity, maximum, window)
        if wait:
            raise PortalError("操作过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})

    @staticmethod
    def _redeem_time(value, name):
        if value in (None, ""):
            return None
        if isinstance(value, bool):
            raise PortalError("%s必须是有效时间戳" % name, code="bad_redeem_code")
        try:
            timestamp = float(value)
        except (TypeError, ValueError):
            raise PortalError("%s必须是有效时间戳" % name, code="bad_redeem_code")
        if not math.isfinite(timestamp) or timestamp < 0:
            raise PortalError("%s必须是有效时间戳" % name, code="bad_redeem_code")
        return timestamp

    def admin_generate_redeem_codes(self, actor, payload, idempotency_key, ip=""):
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise PortalError("兑换码参数必须是对象", code="bad_redeem_code")
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        self._redeem_limit("redeem_admin_create", str(actor["id"]), 20, 3600)
        kind = str(payload.get("kind") or "quota")
        if kind not in ("quota", "plan"):
            raise PortalError("兑换码类型只能是 quota / plan", code="bad_redeem_kind")
        count = self._strict_int(payload.get("count", 1),
                                 "生成数量为 1–100 的整数", "bad_redeem_code", 1, 100)
        max_uses = self._strict_int(payload.get("max_uses", 1),
                                    "最大使用次数为 1–1000000 的整数", "bad_redeem_code",
                                    1, 1000000)
        plan_id = str(payload.get("plan_id") or "").strip()
        if kind == "plan" and plan_id:
            plan_id = plans.normalize_plan_id(plan_id)
        if kind == "quota":
            amount = self._strict_int(payload.get("amount"),
                                      "额度券额度必须是 1–10^15 的整数",
                                      "bad_redeem_amount", 1, 10 ** 15)
            if plan_id:
                raise PortalError("额度券不能指定套餐", code="bad_redeem_amount")
        else:
            plan = self.store.plan(plan_id)
            if not plan or not int(plan.get("enabled") or 0):
                raise PortalError("套餐不存在或已停用", code="bad_redeem_plan")
            amount = 0
        starts_at = self._redeem_time(payload.get("starts_at"), "生效时间")
        expires_at = self._redeem_time(payload.get("expires_at"), "过期时间")
        if starts_at is not None and expires_at is not None and starts_at >= expires_at:
            raise PortalError("过期时间必须晚于生效时间", code="bad_redeem_code")
        note = str(payload.get("note") or "").strip()[:200]
        request = {"kind": kind, "amount": amount, "plan_id": plan_id,
                   "count": count, "max_uses": max_uses, "starts_at": starts_at,
                   "expires_at": expires_at, "note": note}
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        codes = [{"code": "".join(secrets.choice(alphabet) for _ in range(16)),
                  "kind": kind, "amount": amount, "plan_id": plan_id,
                  "max_uses": max_uses, "starts_at": starts_at, "expires_at": expires_at,
                  "note": note} for _ in range(count)]
        try:
            return self.store.create_redeem_codes(
                actor, codes, idempotency_key, self._key_request_hash(request), ip)
        except RedeemError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code)

    def admin_list_redeem_codes(self, search="", kind="", enabled=None, page=1, page_size=50):
        page = max(1, int(page))
        page_size = max(1, min(100, int(page_size)))
        rows, total = self.store.list_redeem_codes(search, kind, enabled, page_size,
                                                   (page - 1) * page_size)
        return {"codes": rows, "total": total, "page": page,
                "pages": max(1, (total + page_size - 1) // page_size)}

    def admin_set_redeem_code_enabled(self, actor, code_id, enabled, idempotency_key, ip=""):
        self._require_admin(actor)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        self._redeem_limit("redeem_admin_toggle", str(actor["id"]), 120, 3600)
        if not isinstance(enabled, bool):
            raise PortalError("启用状态必须是布尔值", code="bad_redeem_state")
        request = {"id": int(code_id), "enabled": enabled}
        try:
            return self.store.set_redeem_code_enabled(
                actor, int(code_id), enabled, idempotency_key,
                self._key_request_hash(request), ip)
        except RedeemError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code)

    def redeem_code(self, user, code, idempotency_key, ip=""):
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        code = str(code or "").strip().upper()
        if not 4 <= len(code) <= 64:
            raise PortalError("请输入有效的兑换码", code="bad_redeem_code")
        self._redeem_limit("redeem_user", str(user["id"]), 10, 300)
        request = {"code": code}
        try:
            result = self.store.redeem_code(
                user["id"], code, idempotency_key, self._key_request_hash(request), ip)
        except RedeemError as exc:
            raise PortalError(exc.message, status=exc.status, code=exc.code)
        sync = self._sync_after_change()
        audit_id = result.pop("_audit_id", None)
        if audit_id:
            note = "兑换%s #%d" % (result["event"]["kind"], result["event"]["redeem_code_id"])
            self.store.update_audit_detail(
                audit_id, self._audit_sync_detail(note, sync))
        result["sync"] = sync
        return result

    # ------------------------------------------------------------ 多 API Key
    def list_api_keys(self, user):
        return self.store.list_api_keys(user["id"])

    def key_reveal_quota(self, user):
        key = "key_reveal_quota:%s:%d" % (day_key(), int(user["id"]))
        try:
            used = int(self.store.setting(key) or 0)
        except (TypeError, ValueError):
            used = 0
        used = max(0, used)
        limit = self.KEY_REVEAL_DAILY_LIMIT
        return {"limit": limit, "used": min(used, limit),
                "remaining": max(0, limit - used)}

    def _fetch_gateway_key_secret(self, gateway_key_id):
        """从启用网关中定位并取回 Key 明文；不写日志、不落库明文。"""
        targets, _errors = self._gateway_targets()
        last_error = None
        # 优先选择列表里确实存在该 key_id 的网关，避免向所有网关无意义 reveal。
        candidates = []
        fallback = []
        for _row, client in targets:
            try:
                entries = client.list_keys()
            except Exception as exc:
                last_error = exc
                candidates.append(client)
                continue
            if any(str(entry.get("id") or "") == str(gateway_key_id) for entry in entries):
                candidates.insert(0, client)
            else:
                fallback.append(client)
        for client in candidates + fallback:
            try:
                secret = client.reveal_key(gateway_key_id)
            except Exception as exc:
                last_error = exc
                continue
            if secret:
                return str(secret)
        if last_error is not None:
            self.log("用户查看 API Key 明文失败：%s" % self._sync_error(last_error),
                     level="WARN")
        return ""

    def reveal_api_key(self, user, gateway_key_id, ip=""):
        """用户查看自己名下 Key 的明文：每账号每业务日（UTC+8）最多成功 3 次。"""
        gateway_key_id = str(gateway_key_id or "").strip()
        user = self.store.user_by_id(user["id"]) or user
        row = self._owned_api_key(user, gateway_key_id)
        wait = self.limiter.hit("key_reveal", str(user["id"]), 10, 60)
        if wait:
            raise PortalError("查看操作过于频繁，请 %d 秒后再试" % wait, status=429,
                              code="rate_limited", extra={"retry_after": wait})
        quota_key = "key_reveal_quota:%s:%d" % (day_key(), int(user["id"]))
        limit = self.KEY_REVEAL_DAILY_LIMIT
        # 在写事务内原子占位，防止并发连点突破 3 次上限；网关失败时回退本次占位。
        with self.store.transaction():
            try:
                used = int(self.store.setting(quota_key) or 0)
            except (TypeError, ValueError):
                used = 0
            used = max(0, used)
            if used >= limit:
                raise PortalError(
                    "今日查看 Key 明文次数已用完（%d/%d），请明日再试或轮换 Key" % (limit, limit),
                    status=403, code="key_reveal_daily_limit",
                    extra={"limit": limit, "used": used, "remaining": 0})
            self.store.set_setting(quota_key, str(used + 1))
        try:
            secret = self._fetch_gateway_key_secret(row["gateway_key_id"])
        except Exception as exc:
            secret = ""
            self.log("用户查看 API Key 明文异常：%s" % self._sync_error(exc), level="WARN")
        if not secret:
            with self.store.transaction():
                try:
                    current = int(self.store.setting(quota_key) or 0)
                except (TypeError, ValueError):
                    current = 0
                self.store.set_setting(quota_key, str(max(used, current - 1)))
            raise PortalError("暂时无法从网关获取该 Key 的明文，请稍后重试或轮换 Key",
                              status=502, code="key_reveal_unavailable",
                              extra={"limit": limit, "used": used,
                                     "remaining": max(0, limit - used)})
        new_used = used + 1
        remaining = max(0, limit - new_used)
        self.store.audit(user["id"], user["email"], "key_reveal",
                         target=row["gateway_key_id"], ip=ip,
                         detail=json.dumps({"masked": row["masked"],
                                            "used": new_used, "limit": limit},
                                           ensure_ascii=False, sort_keys=True))
        return {"api_key": secret, "masked": row["masked"],
                "limit": limit, "used": new_used, "remaining": remaining}

    def _normalize_idempotency_key(self, idempotency_key):
        idempotency_key = str(idempotency_key or "").strip()
        if not idempotency_key or len(idempotency_key) > 128:
            raise PortalError("缺少有效的幂等键", code="idempotency_key_required")
        return idempotency_key

    def _key_request_hash(self, request):
        return security.token_digest(json.dumps(
            request, ensure_ascii=False, sort_keys=True, separators=(",", ":")))

    # ------------------------------------------------------------ 渠道与账号
    @staticmethod
    def _channel_actor(actor):
        if not actor or actor.get("role") != "admin":
            raise PortalError("需要管理员权限", status=403, code="forbidden")
        return actor

    @classmethod
    def _require_admin(cls, actor):
        return cls._channel_actor(actor)

    @staticmethod
    def _strict_int(value, message, code, minimum=None, maximum=None):
        if isinstance(value, bool):
            raise PortalError(message, code=code)
        if isinstance(value, float):
            if not math.isfinite(value) or not value.is_integer():
                raise PortalError(message, code=code)
            number = int(value)
        elif isinstance(value, int):
            number = value
        elif isinstance(value, str):
            text = value.strip()
            if not text or not (text.isdigit() or (text.startswith("-") and text[1:].isdigit())):
                raise PortalError(message, code=code)
            number = int(text)
        else:
            raise PortalError(message, code=code)
        if minimum is not None and number < minimum:
            raise PortalError(message, code=code)
        if maximum is not None and number > maximum:
            raise PortalError(message, code=code)
        return number

    @staticmethod
    def _channel_request(payload):
        """幂等请求哈希不包含验证码和幂等键本身。"""
        payload = payload if isinstance(payload, dict) else {}
        return {key: value for key, value in payload.items()
                if key not in CHANNEL_REQUEST_CONTROL_FIELDS}

    def _channel_replay(self, user, scope, idempotency_key, request):
        cached = self._key_idempotency(user, scope, idempotency_key, request)
        if cached is None:
            return None
        if cached.get("__pending__"):
            raise PortalError("渠道操作状态尚未确认，请检查渠道状态后使用新的幂等键",
                              status=409, code="idempotency_in_progress",
                              extra={"retry_after": 5})
        return cached

    def _channel_rate(self, actor):
        wait = self.limiter.hit("channel_write", str(actor["id"]), 60, 60)
        if wait:
            raise PortalError("渠道操作过于频繁，请稍后再试", status=429,
                              code="channel_rate_limited", extra={"retry_after": wait})

    def _run_channel_write(self, actor, scope, idempotency_key, request, ip,
                           audit_action, operation, apply, after_commit=None, serialize=False):
        """所有渠道写与周期同步共用串行化锁，避免快照重插期间读写旧账号 ID。"""
        with self._channel_sync_lock:
            return self._run_channel_write_locked(
                actor, scope, idempotency_key, request, ip, audit_action,
                operation, apply, after_commit, serialize)

    def _run_channel_write_locked(self, actor, scope, idempotency_key, request, ip,
                                  audit_action, operation, apply, after_commit=None, serialize=False):
        """网关读回成功后才原子写缓存、审计和幂等终态。

        operation 只调用网关并返回脱敏结果；apply 只在本地事务中更新缓存。
        serialize=True 时先用短事务持久化跨进程操作意图，提交后再调用网关；
        终态仍在短事务内校验意图版本并写审计/幂等结果，绝不跨网络持有写锁。
        副作用后异常保留 started 记录。
        """
        actor = self._channel_actor(actor)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        self._channel_rate(actor)
        cached = self._channel_replay(actor, scope, idempotency_key, request)
        if cached is not None:
            return cached
        pending = self._reserve_key_idempotency(
            actor, scope, idempotency_key, request, {"status": "gateway_pending"})
        if pending is not None:
            if not pending.get("__pending__"):
                return pending
            raise PortalError("渠道操作状态尚未确认，请检查渠道状态后使用新的幂等键",
                              status=409, code="idempotency_in_progress",
                              extra={"retry_after": 5})
        self._start_key_side_effect(actor, scope, idempotency_key)
        audit_id = None
        operation_failed = False
        lease = None
        try:
            if serialize:
                try:
                    lease = self.store.claim_gateway_operation(scope, wait_seconds=30)
                except Exception:
                    operation_failed = True
                    raise
            try:
                if lease is not None:
                    with self.store.keep_gateway_operation_alive(lease) as lost:
                        guarded = pools.LeasedGateway(self.store, self._channel_gateway(), lease, lost)
                        try:
                            result = operation(guarded)
                        except Exception:
                            operation_failed = True
                            raise
                        guarded.check()
                else:
                    result = operation()
            except Exception:
                operation_failed = True
                raise
            response = result["response"]
            succeeded = bool(result.get("ok", True))
            with self.store.transaction():
                if lease is not None:
                    self.store.finish_gateway_operation(lease)
                apply(result)
                audit_id = self.store.audit(
                    actor["id"], actor["email"],
                    audit_action + ("_success" if succeeded else "_failed"),
                    target=scope, ip=ip,
                    detail=json.dumps({"status": "success" if succeeded else "failed"},
                                      ensure_ascii=False))
                if after_commit is None:
                    self._save_key_idempotency(actor, scope, idempotency_key, request, response)
        except Exception as exc:
            if lease is not None:
                try:
                    with self.store.transaction():
                        self.store.release_gateway_operation(lease)
                except Exception:
                    pass
            try:
                status = "failed" if operation_failed or lease is None else "uncertain"
                detail = json.dumps({"status": status, "error_type": type(exc).__name__},
                                    ensure_ascii=False)
                if not operation_failed and audit_id is not None:
                    self.store.update_audit_outcome(audit_id, audit_action + "_uncertain", detail)
                else:
                    self.store.audit(actor["id"], actor["email"], audit_action + "_" + status,
                                     target=scope, ip=ip, detail=detail)
            except Exception:
                pass
            raise
        if after_commit is not None:
            try:
                after_commit(response)
                with self.store.transaction():
                    self._save_key_idempotency(actor, scope, idempotency_key, request, response)
            except Exception as exc:
                try:
                    self.store.update_audit_outcome(
                        audit_id, audit_action + "_uncertain",
                        json.dumps({"status": "uncertain", "error_type": type(exc).__name__},
                                   ensure_ascii=False))
                except Exception:
                    pass
                raise
        return response

    @staticmethod
    def _channel_json(value, default):
        if value is None:
            return copy.deepcopy(default)
        if isinstance(value, (dict, list)):
            return copy.deepcopy(value)
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return copy.deepcopy(default)

    def _channel_summary(self, provider, realm, name, config, credentials_set,
                         accounts, models, health="healthy", last_sync_at=None,
                         last_error="", channel_id=None):
        safe_config, unused = gateway_module._public_value(dict(config or {}))
        safe_config.pop("provider", None)
        safe_config.pop("credentials_set", None)
        safe_config.pop("unified_models", None)
        safe_config.pop("realm_fallback_chain", None)
        display_name = str(name or CHANNEL_NAMES[provider])
        if provider == "workbuddy" or "workbuddy" in display_name.lower():
            display_name = "饕鬄API（%s）" % ("国际" if realm == "intl" else "国内")
        return {
            "id": channel_id, "provider": provider, "provider_label": CHANNEL_NAMES[provider],
            "display_name": display_name, "realm": realm,
            "enabled": bool(config.get("enabled", True)), "config": safe_config,
            "credentials_set": dict(credentials_set or {}),
            "account_count": len(accounts or []), "model_count": len(models or []),
            "health": health or "unknown", "last_sync_at": last_sync_at,
            "last_error": str(last_error or ""),
            "capabilities": {"group": provider != "codearts", "weight": provider != "codearts"},
        }

    def _public_channel(self, row):
        config = self._channel_json(row.get("config_json"), {})
        credentials = self._channel_json(row.get("secrets_set"), {})
        account_count = self.store.value(
            "SELECT COUNT(*) FROM channel_accounts WHERE channel_id=?", (row["id"],), 0)
        model_count = self.store.value(
            "SELECT COUNT(*) FROM model_sources WHERE channel_id=?", (row["id"],), 0)
        summary = self._channel_summary(
            row["provider"], row["realm"], row["name"], config, credentials, [None] * account_count,
            [None] * model_count, row.get("health"), row.get("last_sync_at"),
            row.get("last_error"), row["id"])
        summary["enabled"] = bool(row.get("enabled"))
        return summary

    @staticmethod
    def _public_channel_account(account):
        item = dict(account or {})
        metadata = Portal._channel_json(item.pop("metadata_json", {}), {})
        item["metadata"] = metadata
        return gateway_module._public_value(item)[0]

    def _channel_by_id(self, channel_id):
        try:
            channel_id = int(channel_id)
        except (TypeError, ValueError, OverflowError):
            raise PortalError("渠道不存在", status=404, code="channel_not_found")
        for row in self.store.list_channels():
            if row["id"] == channel_id:
                return row
        raise PortalError("渠道不存在", status=404, code="channel_not_found")

    def _read_channel_snapshot(self, provider, realm=None):
        gateway = self._channel_gateway()
        config = gateway.channel_config(provider)
        if not isinstance(config, dict):
            raise GatewayError("渠道配置响应格式异常", code="gateway_bad_response")
        actual_realm = str(config.get("realm") or (provider if provider != "workbuddy" else "cn"))
        if provider != "workbuddy":
            actual_realm = provider
        if realm is not None and actual_realm != realm:
            raise GatewayError("渠道出口与请求不一致", code="channel_realm_mismatch")
        accounts = gateway.channel_accounts(provider)
        if not isinstance(accounts, dict) or not isinstance(accounts.get("accounts"), list):
            raise GatewayError("渠道账号响应格式异常", code="gateway_bad_response")
        account_realm = str(accounts.get("realm") or "")
        if account_realm and account_realm != actual_realm:
            raise GatewayError("渠道账号出口不一致", code="channel_realm_mismatch")
        return config, accounts

    @staticmethod
    def _snapshot_health(accounts):
        # 与周期渠道同步共用同一口径：unknown / 缺省健康不视为坏账号。
        return channel_module.snapshot_health(accounts)

    def _cache_channel_snapshot(self, provider, realm, name, config, accounts, synced_at):
        safe_config, unused = gateway_module._public_value(dict(config or {}))
        for key in ("provider", "credentials_set", "unified_models", "realm_fallback_chain"):
            safe_config.pop(key, None)
        health, health_error = self._snapshot_health(accounts)
        with self.store.transaction():
            channel = self.store.upsert_channel(
                provider, realm, name, enabled=config.get("enabled", True) is not False,
                config=safe_config, secrets=config.get("credentials_set") or {},
                health=health, last_sync_at=synced_at, last_error=health_error)
            self.store.replace_channel_accounts(channel["id"], accounts.get("accounts") or [])
        return channel

    def list_channels(self, actor):
        self._channel_actor(actor)
        sync = self.store.setting_json("channel_sync", {}) or {}
        return {"channels": [self._public_channel(row) for row in self.store.list_channels()],
                "sync": sync, "sync_interval_seconds": self.CHANNEL_SYNC_SECONDS}

    @staticmethod
    def _pool_int(value, name, minimum=1, maximum=100):
        if isinstance(value, bool):
            raise PortalError("%s 必须是整数" % name, code="invalid_pool")
        try:
            value = int(value)
        except (TypeError, ValueError, OverflowError):
            raise PortalError("%s 必须是整数" % name, code="invalid_pool")
        if not minimum <= value <= maximum:
            raise PortalError("%s 超出允许范围" % name, code="invalid_pool")
        return value

    @staticmethod
    def _pool_bool(value, name):
        if not isinstance(value, bool):
            raise PortalError("%s 必须是布尔值" % name, code="invalid_pool")
        return value

    def _public_pool(self, pool):
        item = dict(pool)
        item["channels"] = [dict(row) for row in self.store.query(
            """SELECT pc.*, c.provider, c.realm, c.name, c.enabled AS channel_enabled
               FROM pool_channels pc JOIN channels c ON c.id=pc.channel_id
               WHERE pc.pool_id=? ORDER BY pc.priority""", (pool["id"],))]
        item["members"] = [dict(row) for row in self.store.query(
            """SELECT m.*, a.channel_id, a.uid, a.nickname, a.group_name, a.scope,
                      a.health, a.enabled AS account_enabled, c.provider, c.realm
               FROM pool_members m JOIN channel_accounts a ON a.id=m.account_id
               JOIN channels c ON c.id=a.channel_id
               WHERE m.pool_id=? ORDER BY m.position, m.account_id""", (pool["id"],))]
        return item

    def list_pools(self, actor):
        self._channel_actor(actor)
        accounts = []
        for channel in self.store.list_channels():
            accounts.extend(self._public_channel_account(row) for row in self.store.query(
                "SELECT * FROM channel_accounts WHERE channel_id=? ORDER BY id", (channel["id"],)))
        return {"pools": [self._public_pool(row) for row in self.store.list_pools()],
                "channels": [self._public_channel(row) for row in self.store.list_channels()],
                "accounts": accounts, "plans": self.store.plans()}

    def save_pool(self, actor, payload, idempotency_key, ip=""):
        actor = self._channel_actor(actor)
        payload = payload if isinstance(payload, dict) else {}
        pool_id = payload.get("id")
        if pool_id in (None, ""):
            pool_id = None
        else:
            pool_id = self._pool_int(pool_id, "池 ID", 1, 2 ** 31 - 1)
            if self.store.pool(pool_id) is None:
                raise PortalError("负载池不存在", status=404, code="pool_not_found")
        current = self.store.pool(pool_id) if pool_id is not None else {}
        name = str(payload.get("name", current.get("name", "")) or "").strip()
        if not name or len(name) > 60:
            raise PortalError("池名称长度不正确", code="invalid_pool")
        scope = str(payload.get("scope", current.get("scope", "text")) or "text")
        if scope not in ("text", "media"):
            raise PortalError("池范围只能是 text / media", code="invalid_pool")
        values = {
            "name": name, "scope": scope,
            "enabled": self._pool_bool(payload.get("enabled", bool(current.get("enabled", True))), "池启停"),
            "auto_health_enabled": self._pool_bool(
                payload.get("auto_health_enabled", bool(current.get("auto_health_enabled", True))), "自动健康开关"),
            "failure_threshold": self._pool_int(
                payload.get("failure_threshold", current.get("failure_threshold", 5)), "失败阈值", 1, 100),
            "recovery_threshold": self._pool_int(
                payload.get("recovery_threshold", current.get("recovery_threshold", 3)), "恢复阈值", 1, 100),
            "description": str(payload.get("description", current.get("description", "")) or "")[:500],
        }
        if "channels" in payload:
            raw_channels = payload.get("channels")
        elif pool_id is not None:
            raw_channels = [dict(row) for row in self.store.query(
                "SELECT channel_id, priority, enabled FROM pool_channels "
                "WHERE pool_id=? ORDER BY priority", (pool_id,))]
        else:
            raw_channels = []
        if "members" in payload:
            raw_members = payload.get("members")
        elif pool_id is not None:
            raw_members = [dict(row) for row in self.store.query(
                "SELECT account_id, weight, enabled, position FROM pool_members "
                "WHERE pool_id=? ORDER BY position, account_id", (pool_id,))]
        else:
            raw_members = []
        if not isinstance(raw_channels, list) or len(raw_channels) > 20:
            raise PortalError("池渠道必须是列表（最多 20 个）", code="invalid_pool")
        if not isinstance(raw_members, list) or len(raw_members) > 500:
            raise PortalError("池成员必须是列表（最多 500 个）", code="invalid_pool")
        channels, channel_ids, priorities = [], set(), set()
        for raw in raw_channels:
            if not isinstance(raw, dict):
                raise PortalError("池渠道格式无效", code="invalid_pool")
            channel_id = self._pool_int(raw.get("channel_id"), "渠道 ID", 1, 2 ** 31 - 1)
            priority = self._pool_int(raw.get("priority"), "渠道优先级", 1, 1000)
            channel = self.store.one("SELECT * FROM channels WHERE id=?", (channel_id,))
            if channel is None or channel_id in channel_ids or priority in priorities:
                raise PortalError("池渠道无效或重复", code="invalid_pool")
            channel_ids.add(channel_id)
            priorities.add(priority)
            channel_scopes = {row[0] for row in self.store.query(
                "SELECT DISTINCT scope FROM channel_accounts WHERE channel_id=?", (channel_id,))}
            if channel_scopes - {scope}:
                raise PortalError("池渠道范围与池不匹配", code="invalid_pool")
            channels.append({"channel_id": channel_id, "priority": priority,
                             "enabled": self._pool_bool(raw.get("enabled", True), "渠道启停")})
        members, account_ids = [], set()
        for position, raw in enumerate(raw_members):
            if not isinstance(raw, dict):
                raise PortalError("池成员格式无效", code="invalid_pool")
            account_id = self._pool_int(raw.get("account_id"), "账号 ID", 1, 2 ** 31 - 1)
            account = self.store.one(
                """SELECT a.*, c.provider, c.realm, c.enabled AS channel_enabled
                   FROM channel_accounts a JOIN channels c ON c.id=a.channel_id WHERE a.id=?""",
                (account_id,))
            if account is None or account_id in account_ids:
                raise PortalError("池成员无效或重复", code="invalid_pool")
            if account["channel_id"] not in channel_ids or account["scope"] != scope:
                raise PortalError("池成员渠道或范围与池不匹配", code="invalid_pool")
            account_ids.add(account_id)
            metadata = self._channel_json(dict(account).get("metadata_json"), {})
            in_pool = self.store.value("SELECT 1 FROM pool_members WHERE account_id=?", (account_id,))
            retained_group = metadata.get("desired_group", account["group_name"]) if in_pool else account["group_name"]
            desired_group = raw.get("group_name", raw.get("desired_group", retained_group))
            if not isinstance(desired_group, str) or len(desired_group) > 64:
                raise PortalError("账号分组无效", code="invalid_group")
            members.append({"account_id": account_id, "position": position,
                            "weight": self._pool_int(raw.get("weight", 1), "成员权重", 1, 100),
                            "enabled": self._pool_bool(raw.get("enabled", True), "成员启停"),
                            "desired_group": desired_group})
        desired_pool = dict(current)
        desired_pool.update(values)
        channel_rows = []
        for item in channels:
            row = dict(self.store.one("SELECT * FROM channels WHERE id=?", (item["channel_id"],)))
            row["channel_enabled"] = int(row.get("enabled") or 0)
            row.update(item)
            channel_rows.append(row)
        member_rows = []
        for item in members:
            row = dict(self.store.one(
                """SELECT a.*, c.provider, c.realm, c.enabled AS channel_enabled
                   FROM channel_accounts a JOIN channels c ON c.id=a.channel_id WHERE a.id=?""",
                (item["account_id"],)))
            row["account_enabled"] = int(row.get("enabled") or 0)
            row.update(item)
            member_rows.append(row)
        removed_members = []
        if pool_id is not None:
            removed_members = [dict(row) for row in self.store.query(
                """SELECT m.*, a.channel_id, a.uid, a.group_name,
                          a.weight AS account_weight, a.enabled AS account_enabled,
                          c.provider, c.realm
                   FROM pool_members m JOIN channel_accounts a ON a.id=m.account_id
                   JOIN channels c ON c.id=a.channel_id WHERE m.pool_id=?""", (pool_id,))
                if int(row["account_id"]) not in account_ids]
        request = {"payload": self._channel_request(payload)}
        scope_name = "pool_manage:%s" % (pool_id if pool_id is not None else "new")

        def operation(gateway):
            try:
                candidate_chain = pools.global_fallback_chain(
                    self.store, desired_pool=desired_pool, desired_channels=channel_rows)
            except GatewayError as exc:
                raise PortalError(exc.message, status=exc.status, code=exc.code)
            synced = pools._sync_snapshot(self.store, gateway, desired_pool,
                                          channel_rows, member_rows, removed_members,
                                          realm_fallback_chain=candidate_chain)
            return {"response": {"pool": None, "sync": synced}, "snapshot": None}

        def apply(result):
            nonlocal pool_id
            if pool_id is None:
                pool_id = self.store.create_pool(name, scope, **{key: value for key, value in values.items()
                                                                 if key not in ("name", "scope")})["id"]
            else:
                self.store.update_pool(pool_id, **values)
            self.store.set_pool_channels(pool_id, channels)
            self.store.set_pool_members(pool_id, members)
            pools._apply_sync_snapshot(self.store, result["response"]["sync"])
            result["response"]["pool"] = self._public_pool(self.store.pool(pool_id))

        def after_commit(response):
            response["key_sync"] = self._sync_pool_keys_or_raise()

        return self._run_channel_write(actor, scope_name, idempotency_key, request, ip,
                                       "pool_manage", operation, apply, after_commit,
                                       serialize=True)

    def assign_user_pool(self, actor, target_id, payload, idempotency_key, ip=""):
        actor = self._channel_actor(actor)
        target = self.store.user_by_id(target_id)
        if not target:
            raise PortalError("用户不存在", status=404, code="not_found")
        payload = payload if isinstance(payload, dict) else {}
        pool_id = payload.get("pool_id")
        if pool_id in (None, ""):
            pool_id = None
        else:
            pool_id = self._pool_int(pool_id, "池 ID", 1, 2 ** 31 - 1)
            if self.store.pool(pool_id) is None:
                raise PortalError("负载池不存在", status=404, code="pool_not_found")
        request = {"user_id": int(target_id), "pool_id": pool_id}

        def operation():
            return {"response": {"user": self.public_user(self.store.user_by_id(target_id))}}

        def apply(result):
            self.store.update_user(target_id, pool_id=pool_id)
            result["response"]["user"] = self.public_user(self.store.user_by_id(target_id))

        def after_commit(response):
            response["sync"] = self._sync_pool_keys_or_raise()

        return self._run_channel_write(actor, "user_pool:%d" % target_id, idempotency_key,
                                       request, ip, "user_pool", operation, apply, after_commit)

    def list_model_sources(self, actor):
        self._channel_actor(actor)
        grouped = model_sources._source_rows(self.store)
        channels = {int(row["id"]): row for row in self.store.list_channels()}
        aliases = []
        for alias in self.store.list_model_aliases():
            item = dict(alias)
            channel = channels.get(int(alias["channel_id"]))
            item["provider"] = channel["provider"] if channel else None
            item["realm"] = channel["realm"] if channel else None
            item["provider_label"] = (CHANNEL_NAMES.get(item["provider"], "未知")
                                      if channel else "未知")
            item["available"] = bool(channel and int(alias.get("enabled") or 0)
                                     and int(channel.get("enabled") or 0)
                                     and str(channel.get("health") or "").lower() != "retired")
            aliases.append(item)
        mapping_error = ""
        try:
            mapping = model_sources.unified_models_payload(self.store)
        except ValueError as exc:
            mapping = {}
            mapping_error = str(exc)
        return {"models": [{"id": model_id, "sources": sources}
                           for model_id, sources in sorted(grouped.items())],
                "aliases": aliases,
                "unified_models": mapping,
                "mapping_error": mapping_error}

    def save_model_alias(self, actor, payload, idempotency_key, ip=""):
        actor = self._channel_actor(actor)
        payload = payload if isinstance(payload, dict) else {}
        allowed = {"canonical_model", "display_name", "channel_id", "source_model", "enabled", "note"}
        unknown = set(payload) - allowed - CHANNEL_REQUEST_CONTROL_FIELDS
        if unknown:
            raise PortalError("字段不可写：%s" % ", ".join(sorted(unknown)), code="invalid_model_alias")
        canonical = str(payload.get("canonical_model") or "").strip()
        source = str(payload.get("source_model") or "").strip()
        if not 1 <= len(canonical) <= 160 or not 1 <= len(source) <= 160:
            raise PortalError("统一模型 ID 与真实模型 ID 必须为 1–160 字符", code="invalid_model_alias")
        channel_id = self._pool_int(payload.get("channel_id"), "渠道 ID", 1, 2 ** 31 - 1)
        channel = self._channel_by_id(channel_id)
        if (not int(channel.get("enabled") or 0)
                or str(channel.get("health") or "").lower() == "retired"):
            raise PortalError("退役或停用渠道不能保存模型映射", status=409, code="channel_unavailable")
        try:
            model_sources.validate_alias_source(self.store, channel_id, source)
        except ValueError as exc:
            raise PortalError(str(exc), status=409, code="model_mapping_conflict") from exc
        display_name = str(payload.get("display_name") or "").strip()
        note = str(payload.get("note") or "").strip()
        if len(display_name) > 160 or len(note) > 500:
            raise PortalError("模型展示名称或说明过长", code="invalid_model_alias")
        if "workbuddy" in display_name.lower():
            raise PortalError("模型展示名称必须使用站点品牌", code="invalid_model_alias")
        enabled = self._pool_bool(payload.get("enabled", True), "映射启停")
        request = {"canonical_model": canonical, "channel_id": channel_id,
                   "source_model": source, "display_name": display_name,
                   "enabled": enabled, "note": note}
        scope = "model_mapping:%s:%d:%s" % (canonical, channel_id, source)

        def operation(gateway):
            aliases = [dict(row) for row in self.store.list_model_aliases()
                       if not (row["canonical_model"] == canonical
                               and int(row["channel_id"]) == channel_id
                               and row["source_model"] == source)]
            candidate = dict(request)
            candidate.update({"id": 0, "canonical_model": canonical,
                              "channel_id": channel_id, "source_model": source})
            aliases.append(candidate)
            try:
                mapping = model_sources.unified_models_payload(self.store, aliases=aliases)
            except ValueError as exc:
                raise PortalError(str(exc), status=409, code="model_mapping_conflict")
            # GatewayClient.save_unified_models 自己执行保存后 GET /settings 读回校验。
            gateway.save_unified_models(mapping)
            return {"response": {"alias": None, "unified_models": mapping}}

        def apply(result):
            alias = self.store.upsert_model_alias(
                canonical, channel_id, source, display_name=display_name,
                enabled=enabled, note=note)
            result["response"]["alias"] = alias

        return self._run_channel_write(actor, scope, idempotency_key, request, ip,
                                       "model_mapping", operation, apply, serialize=True)

    def save_channel(self, actor, payload, idempotency_key, ip=""):
        actor = self._channel_actor(actor)
        payload = payload if isinstance(payload, dict) else {}
        provider = str(payload.get("provider") or "").strip().lower()
        if provider not in CHANNEL_PROVIDERS:
            raise PortalError("不支持的渠道供应商", code="invalid_provider")
        realm = str(payload.get("realm") or provider).strip().lower()
        if provider == "workbuddy":
            if realm not in ("cn", "intl"):
                raise PortalError("渠道出口无效", code="invalid_realm")
        elif realm != provider:
            raise PortalError("渠道出口与供应商不匹配", code="invalid_realm")
        config = payload.get("config")
        if not isinstance(config, dict):
            raise PortalError("渠道配置必须是对象", code="invalid_config")
        try:
            encoded = json.dumps(config, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            raise PortalError("渠道配置必须是合法 JSON", code="invalid_config")
        if len(encoded.encode("utf-8")) > 32768:
            raise PortalError("渠道配置过大", code="invalid_config")
        forbidden = {"provider", "credentials_set", "unified_models", "realm_fallback_chain",
                     "api_keys", "deleted_api_key_ids"}
        if forbidden.intersection(config):
            raise PortalError("渠道配置包含不可写字段", code="invalid_config")
        enabled = payload.get("enabled", config.get("enabled", True))
        if not isinstance(enabled, bool) or not isinstance(config.get("enabled", True), bool):
            raise PortalError("渠道启用状态必须是布尔值", code="invalid_config")
        name = str(payload.get("name") or CHANNEL_NAMES[provider]).strip()
        if not name or len(name) > 60:
            raise PortalError("渠道名称长度不正确", code="invalid_name")
        if "workbuddy" in name.lower():
            raise PortalError("渠道名称必须使用站点品牌", code="invalid_name")
        gateway_payload = copy.deepcopy(config)
        gateway_payload["enabled"] = enabled
        if provider == "workbuddy":
            gateway_payload.pop("realm", None)
        safe_sent, secrets_sent = gateway_module._public_value(gateway_payload)
        request = {"payload": self._channel_request(payload)}
        scope = "channel_config"
        synced_at = time.time()

        def operation():
            saved = self._channel_gateway().save_channel_config(provider, gateway_payload)
            if isinstance(saved, dict) and saved.get("ok") is False:
                raise GatewayError("网关未确认渠道配置保存", code="channel_save_unconfirmed")
            current, accounts = self._read_channel_snapshot(provider, realm)
            for key, value in safe_sent.items():
                if current.get(key) != value:
                    raise GatewayError("网关渠道配置保存未生效", code="channel_save_unconfirmed")
            credentials = current.get("credentials_set") or {}
            for path in secrets_sent:
                if credentials.get(path) is not True:
                    raise GatewayError("网关渠道秘密保存未生效", code="channel_save_unconfirmed")
            return {"response": {"channel": None, "sync": {"gateway_synced": True}},
                    "snapshot": (current, accounts)}

        def apply(result):
            current, accounts = result["snapshot"]
            channel = self._cache_channel_snapshot(
                provider, realm, name, current, accounts, synced_at)
            result["response"]["channel"] = self._public_channel(channel)

        return self._run_channel_write(actor, scope, idempotency_key, request, ip,
                                       "channel_config", operation, apply)

    def test_channel(self, actor, channel_id, payload, idempotency_key, ip=""):
        actor = self._channel_actor(actor)
        channel = self._channel_by_id(channel_id)
        request = {"channel_id": channel["id"], "payload": self._channel_request(payload)}
        scope = "channel_test:%d" % channel["id"]
        synced_at = time.time()

        def operation():
            current, accounts = self._read_channel_snapshot(channel["provider"], channel["realm"])
            health, health_error = self._snapshot_health(accounts)
            return {"ok": health == "healthy",
                    "response": {"ok": health == "healthy", "channel": None,
                                 "health": health, "error": health_error,
                                 "account_count": len(accounts["accounts"]),
                                 "model_count": len(accounts.get("models") or []),
                                 "sync": {"gateway_synced": True}},
                    "snapshot": (current, accounts)}

        def apply(result):
            current, accounts = result["snapshot"]
            cached = self._cache_channel_snapshot(
                channel["provider"], channel["realm"], channel["name"], current, accounts, synced_at)
            result["response"]["channel"] = self._public_channel(cached)

        return self._run_channel_write(actor, scope, idempotency_key, request, ip,
                                       "channel_test", operation, apply)

    def list_channel_accounts(self, actor, channel_id):
        self._channel_actor(actor)
        channel = self._channel_by_id(channel_id)
        rows = self.store.query(
            "SELECT * FROM channel_accounts WHERE channel_id=? ORDER BY id", (channel["id"],))
        return {"channel": self._public_channel(channel),
                "accounts": [self._public_channel_account(row) for row in rows]}

    def _set_manual_account_intent(self, channel_id, uid, action):
        row = self.store.one(
            "SELECT * FROM channel_accounts WHERE channel_id=? AND uid=?", (channel_id, uid))
        if row is None:
            raise PortalError("账号不存在或已变更，请刷新后重试", status=404,
                              code="account_not_found")
        row = dict(row)
        metadata = self._channel_json(row.get("metadata_json"), {})
        metadata["pending_action"] = action
        metadata["pending_at"] = time.time()
        self.store.update_channel_account(row["id"], metadata_json=json.dumps(metadata, ensure_ascii=False))

    def _clear_manual_account_intent(self, channel_id, uid):
        row = self.store.one(
            "SELECT * FROM channel_accounts WHERE channel_id=? AND uid=?", (channel_id, uid))
        if row is None:
            return
        row = dict(row)
        metadata = self._channel_json(row.get("metadata_json"), {})
        metadata.pop("pending_action", None)
        metadata.pop("pending_at", None)
        self.store.update_channel_account(row["id"], metadata_json=json.dumps(metadata, ensure_ascii=False))

    def channel_account_action(self, actor, channel_id, action, payload, idempotency_key,
                               ip="", account_id=None):
        # 校验、快照读取与写回都要在渠道写串行锁内完成，避免校验后账号被替换。
        with self._channel_sync_lock:
            return self._channel_account_action_unlocked(
                actor, channel_id, action, payload, idempotency_key, ip, account_id)

    def _channel_account_action_unlocked(self, actor, channel_id, action, payload,
                                         idempotency_key, ip="", account_id=None):
        actor = self._channel_actor(actor)
        channel = self._channel_by_id(channel_id)
        action = str(action or "").strip().lower()
        if action not in CHANNEL_ACTIONS:
            raise PortalError("不支持的账号动作", code="invalid_action")
        if channel["provider"] == "codearts" and action in ("group", "weight"):
            raise PortalError("CodeArts 不支持分组或权重动作", code="unsupported_action")
        payload = payload if isinstance(payload, dict) else {}
        uid = str(account_id or payload.get("uid") or "").strip()
        if account_id is not None and payload.get("uid") and str(payload["uid"]).strip() != uid:
            raise PortalError("账号 UID 与路径不一致", code="account_mismatch")
        if not uid or len(uid) > 200:
            raise PortalError("账号 UID 无效", code="invalid_account")
        cached_account = self.store.one(
            "SELECT * FROM channel_accounts WHERE channel_id=? AND uid=?", (channel["id"], uid))
        if cached_account is None:
            raise PortalError("账号不存在", status=404, code="account_not_found")
        action_payload = {"uid": uid}
        if action == "group":
            group = str(payload.get("group_name") or payload.get("group") or "").strip()
            if not group or len(group) > 64:
                raise PortalError("账号分组无效", code="invalid_group")
            action_payload["group"] = group
        elif action == "weight":
            weight = payload.get("weight")
            if isinstance(weight, bool):
                raise PortalError("账号权重必须是 1 到 100 的整数", code="invalid_weight")
            try:
                weight = int(weight)
            except (TypeError, ValueError, OverflowError):
                raise PortalError("账号权重必须是 1 到 100 的整数", code="invalid_weight")
            if not 1 <= weight <= 100:
                raise PortalError("账号权重必须是 1 到 100 的整数", code="invalid_weight")
            action_payload["weight"] = weight
        elif action == "test" and payload.get("model"):
            model = str(payload["model"]).strip()
            if not model or len(model) > 200:
                raise PortalError("测试模型无效", code="invalid_model")
            action_payload["model"] = model
        elif action == "disable" and payload.get("reason"):
            reason = str(payload["reason"]).strip()
            if len(reason) > 200:
                raise PortalError("停用原因过长", code="invalid_reason")
            action_payload["reason"] = reason
        request = {"channel_id": channel["id"], "account_id": uid, "action": action,
                   "payload": self._channel_request(payload)}
        scope = "channel_account:%d:%s:%s" % (channel["id"], uid, action)
        synced_at = time.time()

        def operation():
            if action in ("enable", "disable"):
                self._set_manual_account_intent(channel["id"], uid, action)
            try:
                acted = self._channel_gateway().channel_account_action(
                    channel["provider"], action, action_payload)
                if isinstance(acted, dict) and acted.get("ok") is False:
                    raise GatewayError("网关未确认账号操作", code="account_action_unconfirmed")
            except Exception:
                if action in ("enable", "disable"):
                    self._clear_manual_account_intent(channel["id"], uid)
                raise
            # 读回失败时保留 pending；下一次成功快照按网关实际状态补齐手动来源。
            current, accounts = self._read_channel_snapshot(channel["provider"], channel["realm"])
            fresh = next((item for item in accounts["accounts"]
                          if str(item.get("uid") or "") == uid), None)
            if action == "delete":
                verified = fresh is None
            elif action in ("enable", "disable"):
                verified = fresh is not None and bool(fresh.get("enabled")) == (action == "enable")
            elif action == "group":
                verified = fresh is not None and str(fresh.get("group_name") or "") == action_payload["group"]
            elif action == "weight":
                verified = fresh is not None and int(fresh.get("weight") or 0) == action_payload["weight"]
            else:
                verified = fresh is not None
            if action == "test":
                if fresh is None:
                    raise GatewayError("网关账号操作未生效", code="account_action_unconfirmed")
                test_ok = str(fresh.get("health") or "ok").lower() in ("ok", "healthy")
            else:
                if not verified:
                    if action in ("enable", "disable") and fresh is not None:
                        # 已读到明确账号状态且与请求相反，证明动作未生效；不能保留 pending
                        # 永久压制自动健康。读回失败或账号缺失仍保留 pending 等待下次快照。
                        self._clear_manual_account_intent(channel["id"], uid)
                    raise GatewayError("网关账号操作未生效", code="account_action_unconfirmed")
                test_ok = True
            return {"ok": test_ok,
                    "response": {"ok": test_ok, "action": action, "channel": None,
                                 "account": self._public_channel_account(fresh) if fresh else None},
                    "snapshot": (current, accounts)}

        def apply(result):
            current, accounts = result["snapshot"]
            cached = self._cache_channel_snapshot(
                channel["provider"], channel["realm"], channel["name"], current, accounts, synced_at)
            if action == "group":
                row = dict(self.store.one("SELECT * FROM channel_accounts WHERE channel_id=? AND uid=?",
                                          (channel["id"], uid)))
                in_pool = self.store.value("SELECT 1 FROM pool_members WHERE account_id=?",
                                           (row["id"],))
                if in_pool:
                    metadata = self._channel_json(row.get("metadata_json"), {})
                    metadata["desired_group"] = action_payload["group"]
                    metadata["gateway_group"] = action_payload["group"]
                    self.store.update_channel_account(row["id"], metadata_json=json.dumps(
                        metadata, ensure_ascii=False))
            if action in ("enable", "disable"):
                fresh = next((item for item in accounts["accounts"]
                              if str(item.get("uid") or "") == uid), {})
                row = dict(self.store.one("SELECT * FROM channel_accounts WHERE channel_id=? AND uid=?",
                                          (channel["id"], uid)))
                metadata = self._channel_json(row.get("metadata_json"), {})
                if action == "disable":
                    metadata["disabled_source"] = "manual"
                else:
                    metadata.pop("disabled_source", None)
                metadata.pop("pending_action", None)
                metadata.pop("pending_at", None)
                metadata["gateway_enabled"] = bool((fresh or {}).get("enabled"))
                self.store.update_channel_account(row["id"], enabled=int(action == "enable"),
                    consecutive_failures=0, consecutive_successes=0,
                    metadata_json=json.dumps(metadata, ensure_ascii=False))
            result["response"]["channel"] = self._public_channel(
                self.store.channel(channel["provider"], channel["realm"]))

        return self._run_channel_write(actor, scope, idempotency_key, request, ip,
                                       "channel_account", operation, apply)

    def _key_idempotency(self, user, scope, idempotency_key, request):
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        request_hash = self._key_request_hash(request)
        cached = self.store.idempotency_record(user["id"], scope, idempotency_key)
        if cached:
            if cached["request_hash"] != request_hash:
                raise PortalError("同一幂等键不能用于不同请求", status=409,
                                  code="idempotency_conflict")
            if cached["status"] in (102, 103, 104):
                return {"__pending__": json.loads(cached["response_json"] or "{}"),
                        "__started__": cached["status"] in (103, 104),
                        "__status__": cached["status"]}
            return json.loads(cached["response_json"] or "{}")
        return None

    def _reserve_key_idempotency(self, user, scope, idempotency_key, request, recovery):
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        pending = {"response": {}, "recovery": recovery}
        acquired = self.store.reserve_idempotency_record(
            user["id"], scope, idempotency_key, self._key_request_hash(request), pending)
        if acquired:
            return None
        cached = self._key_idempotency(user, scope, idempotency_key, request)
        if cached is None:
            raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                              code="idempotency_pending")
        return cached

    def _pending_gateway_matches(self, scope, pending):
        """处理中重试必须所有启用网关均符合恢复快照，不能只看首个网关。"""
        recovery = pending["recovery"]
        targets, errors = self._gateway_targets()
        if errors or not targets:
            return False
        for _row, client in targets:
            entry = next((item for item in client.list_keys()
                          if str(item.get("id") or "") == recovery["gateway_key_id"]), None)
            if scope == "key_delete":
                if entry is not None:
                    return False
                continue
            if scope == "key_toggle" and entry is None:
                if recovery.get("state") != "disabled":
                    return False
                continue
            if entry is None or not self._pending_entry_matches(entry, recovery):
                return False
        return True

    @staticmethod
    def _pending_entry_matches(entry, recovery):
        for field, expected in (recovery.get("expected") or {}).items():
            if field == "masked":
                actual = entry.get("masked") or entry.get("key_masked")
                if not actual or actual != expected:
                    return False
                continue
            actual = entry.get(field)
            if actual is None:
                return False
            if field == "models":
                if sorted(str(item) for item in (actual or [])) != sorted(expected):
                    return False
            elif field == "accounts":
                if sorted(str(item) for item in (actual or [])) != sorted(expected or []):
                    return False
            elif field == "enabled":
                if bool(actual) != bool(expected):
                    return False
            elif field in ("daily_token_limit", "concurrency_limit", "credit_limit"):
                if int(actual or 0) != int(expected or 0):
                    return False
            elif str(actual) != str(expected):
                return False
        return True

    def _prepare_key_idempotency(self, user, scope, idempotency_key, request, recovery):
        """返回 (可恢复结果, 是否应直接恢复/重放)。

        102/103 都先核对网关；不匹配时用新参数更新抢占记录并继续副作用。
        104 表示网关已确认成功，可直接恢复本地事务。
        """
        cached = self._key_idempotency(user, scope, idempotency_key, request)
        if cached is not None and not cached.get("__pending__"):
            return cached, True
        if cached is not None:
            if cached["__status__"] == 104 or self._pending_gateway_matches(
                    scope, cached["__pending__"]):
                if not self.store.confirm_idempotency_record(user["id"], scope, idempotency_key):
                    raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                                      code="idempotency_pending")
                cached["__status__"] = 104
                return cached, True
            self.store.update_pending_idempotency_record(
                user["id"], scope, idempotency_key,
                {"response": {}, "recovery": recovery})
            return None, False
        cached = self._reserve_key_idempotency(user, scope, idempotency_key, request, recovery)
        if cached is None:
            return None, False
        if not cached.get("__pending__"):
            return cached, True
        if cached["__status__"] == 104 or self._pending_gateway_matches(
                scope, cached["__pending__"]):
            if not self.store.confirm_idempotency_record(user["id"], scope, idempotency_key):
                raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                                  code="idempotency_pending")
            cached["__status__"] = 104
            return cached, True
        self.store.update_pending_idempotency_record(
            user["id"], scope, idempotency_key,
            {"response": {}, "recovery": recovery})
        return None, False

    def _start_key_side_effect(self, user, scope, idempotency_key):
        if not self.store.start_idempotency_record(user["id"], scope, idempotency_key):
            raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                              code="idempotency_pending")

    def _confirm_key_side_effect(self, user, scope, idempotency_key):
        if not self.store.confirm_idempotency_record(user["id"], scope, idempotency_key):
            raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                              code="idempotency_pending")

    def _abort_key_idempotency(self, user, scope, idempotency_key):
        self.store.delete_idempotency_record(user["id"], scope, idempotency_key)

    def _save_key_idempotency(self, user, scope, idempotency_key, request, response):
        self.store.save_idempotency_record(user["id"], scope, idempotency_key,
                                           self._key_request_hash(request), response)

    def _owned_api_key(self, user, gateway_key_id):
        gateway_key_id = str(gateway_key_id or "").strip()
        row = self.store.api_key(user["id"], gateway_key_id)
        if not row:
            raise PortalError("Key 不存在", status=404, code="key_not_found")
        return row

    def _gateway_key_entries(self, gateway_key_id):
        entries = []
        targets, _errors = self._gateway_targets()
        for _row, client in targets:
            try:
                for entry in client.list_keys():
                    if str(entry.get("id") or "") == str(gateway_key_id):
                        entries.append(entry)
                        break
            except Exception:
                continue
        return entries

    def _gateway_key_entry(self, gateway_key_id):
        entries = self._gateway_key_entries(gateway_key_id)
        return entries[0] if entries else None

    def _recover_create_key(self, user, idempotency_key, request, pending):
        recovery = pending["recovery"]
        with self.store.transaction():
            row = self.store.api_key(user["id"], recovery["gateway_key_id"])
            if row is None:
                row = self.store.insert_api_key(
                    user["id"], recovery["name"], recovery["gateway_key_id"],
                    recovery["masked"], is_primary=recovery["is_primary"],
                    digest=recovery.get("digest") or "")
            self.store.audit(user["id"], user["email"], "key_create",
                             target=recovery["gateway_key_id"],
                             detail="恢复创建 API Key：%s" % recovery["name"])
            self._save_key_idempotency(user, "key_create", idempotency_key, request,
                                       {"key": row})
        return {"key": row}

    def _recover_toggle_key(self, user, idempotency_key, request, pending):
        recovery = pending["recovery"]
        with self.store.transaction():
            fields = {"state": recovery["state"]}
            if recovery.get("masked"):
                fields["key_masked"] = recovery["masked"]
            if recovery.get("digest"):
                fields["key_digest"] = recovery["digest"]
            row = self.store.update_api_key(user["id"], recovery["gateway_key_id"], **fields)
            if row["is_primary"]:
                fields = {"key_state": recovery["state"]}
                if recovery.get("masked"):
                    fields.update(key_masked=recovery["masked"], key_created_at=time.time())
                self.store.update_user(user["id"], **fields)
            self.store.audit(user["id"], user["email"], "key_toggle",
                             target=row["gateway_key_id"],
                             detail="恢复%s API Key" % ("启用" if recovery["enabled"] else "停用"))
            self._save_key_idempotency(user, "key_toggle", idempotency_key, request,
                                       {"key": row})
        return {"key": row}

    def _recover_rotate_key(self, user, idempotency_key, request, pending):
        recovery = pending["recovery"]
        with self.store.transaction():
            rotate_fields = {"key_masked": recovery["masked"], "state": recovery["state"]}
            if recovery.get("digest"):
                rotate_fields["key_digest"] = recovery["digest"]
            row = self.store.update_api_key(
                user["id"], recovery["gateway_key_id"], **rotate_fields)
            if row["is_primary"]:
                self.store.update_user(user["id"], key_masked=recovery["masked"],
                                       key_state=recovery["state"], key_created_at=time.time())
            self.store.audit(user["id"], user["email"], "key_rotate",
                             target=row["gateway_key_id"], detail="恢复轮换 API Key")
            self._save_key_idempotency(user, "key_rotate", idempotency_key, request,
                                       {"key": row})
        return {"key": row}

    def _recover_delete_key(self, user, idempotency_key, request, pending):
        recovery = pending["recovery"]
        gateway_key_id = str(recovery.get("gateway_key_id") or "")
        with self.store.transaction():
            foreign = self.store.one(
                "SELECT id FROM api_keys WHERE gateway_key_id=? AND user_id<>? LIMIT 1",
                (gateway_key_id, int(user["id"])))
            if foreign is not None:
                self.store.delete_idempotency_record(user["id"], "key_delete", idempotency_key)
                raise PortalError("Key 不存在", status=404, code="key_not_found")
            self.store.delete_api_key(user["id"], gateway_key_id)
            current = self.store.user_by_id(user["id"])
            self.store.audit(user["id"], user["email"], "key_delete",
                             target=gateway_key_id, detail="恢复删除 API Key")
            response = {"deleted": gateway_key_id,
                        "primary_key_id": current.get("key_id") or ""}
            self._save_key_idempotency(user, "key_delete", idempotency_key, request, response)
        return response

    def create_api_key(self, user, name, idempotency_key, ip=""):
        name = str(name or "").strip()
        if not name:
            name = "未命名 Key"
        if len(name) > 40:
            raise PortalError("Key 名称不能超过 40 个字符", code="bad_key_name")
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        request = {"name": name}
        with self._key_lock:
            user = self.store.user_by_id(user["id"])
            # 稳定 ID 保证即使进程在网关成功后崩溃，同键重试也不会创建第二把 Key。
            gateway_key_id = "p_" + security.token_digest(
                "%s:key_create:%s" % (user["id"], idempotency_key))[:24]
            secret = security.new_api_key()
            masked = security.mask_key(secret)
            enabled, daily, models, concurrency = self.desired_key_settings(user)
            pool, accounts, unrestricted = self._key_pool_fields(user, self.store)
            is_primary = not bool(user.get("key_id"))
            gateway_row = {
                "id": gateway_key_id,
                "name": "portal:%s:%s" % (user["email"], name),
                "key": secret,
                "realm": self.cfg["gateway"]["realm"],
                "models": models if models is not None else [],
                "accounts": list(accounts),
                "concurrency_limit": concurrency,
                "daily_token_limit": daily,
                "credit_limit": 0,
                "enabled": enabled,
            }
            recovery = {
                "name": name, "gateway_key_id": gateway_key_id, "masked": masked,
                "digest": security.token_digest(secret),
                "is_primary": is_primary,
                "expected": {key: value for key, value in gateway_row.items() if key != "key"},
            }
            recovery["expected"]["masked"] = masked
            cached, ready = self._prepare_key_idempotency(
                user, "key_create", idempotency_key, request, recovery)
            if ready:
                if cached.get("__pending__"):
                    return self._recover_create_key(user, idempotency_key, request,
                                                    cached["__pending__"])
                return cached
            self._start_key_side_effect(user, "key_create", idempotency_key)
            try:
                def save(client, connection):
                    client.save_keys([dict(gateway_row, realm=connection.get(
                        "realm", gateway_row["realm"]))])

                self._require_gateway_sync(self._fanout_key_write(
                    save, increment_global=True))
            except Exception:
                self._abort_key_idempotency(user, "key_create", idempotency_key)
                raise
            self._confirm_key_side_effect(user, "key_create", idempotency_key)
            try:
                with self.store.transaction():
                    row = self.store.insert_api_key(user["id"], name, gateway_key_id,
                                                    masked, is_primary=is_primary,
                                                    digest=recovery["digest"])
                    self.store.audit(user["id"], user["email"], "key_create",
                                     target=gateway_key_id, ip=ip,
                                     detail="创建 API Key：%s" % name)
                    self._save_key_idempotency(user, "key_create", idempotency_key, request,
                                               {"key": row})
            except Exception:
                # 保留 confirmed 记录；同键重试只恢复本地状态，不重复网关创建。
                raise
            return {"key": row, "api_key": secret}

    def toggle_api_key(self, user, gateway_key_id, enabled, idempotency_key, ip=""):
        if not isinstance(enabled, bool):
            raise PortalError("启用状态必须是布尔值", code="bad_key_state")
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        request = {"gateway_key_id": str(gateway_key_id or ""), "enabled": enabled}
        with self._key_lock:
            user = self.store.user_by_id(user["id"])
            row = self._owned_api_key(user, request["gateway_key_id"])
            entry = self._gateway_key_entry(row["gateway_key_id"])
            state = "active" if enabled else "disabled"
            secret = ""
            digest = ""
            masked = row["masked"]
            pool, accounts, unrestricted = self._key_pool_fields(user, self.store)
            if entry is None and enabled:
                secret = security.new_api_key()
                digest = security.token_digest(secret)
                masked = security.mask_key(secret)
                allowed, daily, models, concurrency = self.desired_key_settings(user)
                gateway_row = {
                    "id": row["gateway_key_id"], "key": secret,
                    "name": "portal:%s:%s" % (user["email"], row["name"]),
                    "enabled": bool(allowed), "realm": self.cfg["gateway"]["realm"],
                    "models": models if models is not None else [],
                    "accounts": list(accounts),
                    "daily_token_limit": int(daily), "concurrency_limit": int(concurrency),
                    "credit_limit": 0,
                }
            else:
                gateway_row = {"id": row["gateway_key_id"], "key": "", "enabled": enabled,
                               "realm": self.gateway.managed_realm((entry or {}).get("realm")),
                               "accounts": list(accounts)}
                if not unrestricted:
                    gateway_row["enabled"] = bool(enabled and accounts)
                if enabled:
                    allowed, daily, models, concurrency = self.desired_key_settings(user)
                    gateway_row["enabled"] = bool(gateway_row["enabled"] and allowed)
                    gateway_row.update(daily_token_limit=int(daily),
                                       concurrency_limit=int(concurrency))
                    if models is not None:
                        gateway_row["models"] = list(models)
            state = "active" if gateway_row.get("enabled") else "disabled"
            expected = {key: value for key, value in gateway_row.items()
                        if key not in ("key", "accounts")}
            expected["accounts"] = list(accounts)
            if secret:
                expected["masked"] = masked
            recovery = {
                "gateway_key_id": row["gateway_key_id"], "state": state, "enabled": enabled,
                "masked": masked if secret else "", "digest": digest, "expected": expected,
            }
            cached, ready = self._prepare_key_idempotency(
                user, "key_toggle", idempotency_key, request, recovery)
            if ready:
                if cached.get("__pending__"):
                    return self._recover_toggle_key(user, idempotency_key, request,
                                                    cached["__pending__"])
                return cached
            self._start_key_side_effect(user, "key_toggle", idempotency_key)
            try:
                def save(client, connection):
                    current = next((item for item in client.list_keys()
                                    if str(item.get("id") or "") == row["gateway_key_id"]), None)
                    desired = dict(gateway_row, realm=client.managed_realm(
                        (current or {}).get("realm") or connection.get("realm", "")))
                    if current is not None or enabled:
                        client.save_keys([desired])

                self._require_gateway_sync(self._fanout_key_write(
                    save, increment_global=bool(secret)))
            except Exception:
                self._abort_key_idempotency(user, "key_toggle", idempotency_key)
                raise
            self._confirm_key_side_effect(user, "key_toggle", idempotency_key)
            try:
                with self.store.transaction():
                    fields = {"state": state}
                    if secret:
                        fields["key_masked"] = masked
                        fields["key_digest"] = digest
                    row = self.store.update_api_key(user["id"], row["gateway_key_id"], **fields)
                    if row["is_primary"]:
                        user_fields = {"key_state": state}
                        if secret:
                            user_fields.update(key_masked=masked, key_created_at=time.time())
                        self.store.update_user(user["id"], **user_fields)
                    self.store.audit(user["id"], user["email"], "key_toggle",
                                     target=row["gateway_key_id"], ip=ip,
                                     detail="%s API Key%s" % ("启用" if enabled else "停用",
                                                              "（网关缺失，已重建）" if secret else ""))
                    response = {"key": row}
                    if secret:
                        response["api_key"] = secret
                    self._save_key_idempotency(user, "key_toggle", idempotency_key, request,
                                               {"key": row})
            except Exception:
                raise
            return response

    def rotate_api_key(self, user, gateway_key_id, idempotency_key, ip=""):
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        request = {"gateway_key_id": str(gateway_key_id or "")}
        with self._key_lock:
            user = self.store.user_by_id(user["id"])
            row = self._owned_api_key(user, request["gateway_key_id"])
            entry = self._gateway_key_entry(row["gateway_key_id"])
            secret = security.new_api_key()
            digest = security.token_digest(secret)
            masked = security.mask_key(secret)
            enabled, daily, models, concurrency = self.desired_key_settings(user)
            pool, accounts, unrestricted = self._key_pool_fields(user, self.store)
            state = "disabled" if row["state"] == "disabled" else "active"
            gateway_row = {
                "id": row["gateway_key_id"], "key": secret,
                "enabled": bool(enabled and state == "active"),
                "realm": self.gateway.managed_realm((entry or {}).get("realm")),
                "daily_token_limit": int(daily), "concurrency_limit": int(concurrency),
                "accounts": list(accounts),
            }
            state = "active" if gateway_row["enabled"] else "disabled"
            if models is not None:
                gateway_row["models"] = list(models)
            expected = {key: value for key, value in gateway_row.items() if key != "key"}
            expected["masked"] = masked
            recovery = {
                "gateway_key_id": row["gateway_key_id"], "masked": masked,
                "digest": digest, "state": state, "expected": expected,
            }
            cached, ready = self._prepare_key_idempotency(
                user, "key_rotate", idempotency_key, request, recovery)
            if ready:
                if cached.get("__pending__"):
                    return self._recover_rotate_key(user, idempotency_key, request,
                                                    cached["__pending__"])
                return cached
            self._start_key_side_effect(user, "key_rotate", idempotency_key)
            try:
                def save(client, connection):
                    current = next((item for item in client.list_keys()
                                    if str(item.get("id") or "") == row["gateway_key_id"]), None)
                    client.save_keys([dict(gateway_row, realm=client.managed_realm(
                        (current or {}).get("realm") or connection.get("realm", "")))])

                self._require_gateway_sync(self._fanout_key_write(
                    save, increment_global=True))
            except Exception:
                self._abort_key_idempotency(user, "key_rotate", idempotency_key)
                raise
            self._confirm_key_side_effect(user, "key_rotate", idempotency_key)
            try:
                with self.store.transaction():
                    row = self.store.update_api_key(user["id"], row["gateway_key_id"],
                                                    key_masked=masked, state=state,
                                                    key_digest=digest)
                    if row["is_primary"]:
                        self.store.update_user(user["id"], key_masked=masked,
                                               key_state=state, key_created_at=time.time())
                    self.store.audit(user["id"], user["email"], "key_rotate",
                                     target=row["gateway_key_id"], ip=ip, detail="轮换 API Key")
                    self._save_key_idempotency(user, "key_rotate", idempotency_key, request,
                                               {"key": row})
            except Exception:
                raise
            return {"key": row, "api_key": secret}

    def delete_api_key(self, user, gateway_key_id, idempotency_key, ip=""):
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        request = {"gateway_key_id": str(gateway_key_id or "")}
        with self._key_lock:
            user = self.store.user_by_id(user["id"])
            recovery = {"gateway_key_id": request["gateway_key_id"]}
            row = self.store.api_key(user["id"], request["gateway_key_id"])
            existing = self.store.idempotency_record(user["id"], "key_delete", idempotency_key)
            if row is None:
                # 目标 Key 不在当前用户名下：绝不创建占位；旧版本可能遗留的 102/103
                # 占位（校验前创建）在此清理后返回 404。
                if existing is None:
                    raise PortalError("Key 不存在", status=404, code="key_not_found")
                if int(existing.get("status") or 0) in (102, 103):
                    self.store.delete_idempotency_record(user["id"], "key_delete", idempotency_key)
                    raise PortalError("Key 不存在", status=404, code="key_not_found")
            cached, ready = self._prepare_key_idempotency(
                user, "key_delete", idempotency_key, request, recovery)
            if ready:
                if cached.get("__pending__"):
                    return self._recover_delete_key(user, idempotency_key, request,
                                                    cached["__pending__"])
                return cached
            row = self._owned_api_key(user, request["gateway_key_id"])
            self._start_key_side_effect(user, "key_delete", idempotency_key)
            try:
                self._require_gateway_sync(self._fanout_key_write(
                    lambda client, gateway_row: client.delete_key(row["gateway_key_id"])))
            except Exception:
                self._abort_key_idempotency(user, "key_delete", idempotency_key)
                raise
            self._confirm_key_side_effect(user, "key_delete", idempotency_key)
            try:
                with self.store.transaction():
                    self.store.delete_api_key(user["id"], row["gateway_key_id"])
                    current = self.store.user_by_id(user["id"])
                    self.store.audit(user["id"], user["email"], "key_delete",
                                     target=row["gateway_key_id"], ip=ip, detail="删除 API Key")
                    response = {"deleted": row["gateway_key_id"],
                                "primary_key_id": current.get("key_id") or ""}
                    self._save_key_idempotency(user, "key_delete", idempotency_key, request,
                                               response)
            except Exception:
                raise
            return response

    def _usage_ledger(self):
        status = self.store.usage_ledger_status()
        source = self.cfg["usage"]["source"]
        rows = self.gateway_registry.list_enabled()
        namespaced = []
        for row in rows:
            gateway_id = int(row["id"])
            records = self.store.setting_json(
                "usage_event_backfill_by_source:%d" % gateway_id, {}) or {}
            ingest = self.store.setting_json("usage_ingest:%d" % gateway_id, {}) or {}
            if not isinstance(records, dict):
                records = {}
            if not isinstance(ingest, dict):
                ingest = {}
            namespaced.append((records.get(source), ingest))
        # 单网关直接采用当前 namespace；历史全局键仅作迁移前兼容回退。
        if len(namespaced) == 1:
            backfill, ingest = namespaced[0]
        else:
            backfills = [item[0] for item in namespaced if isinstance(item[0], dict)]
            ingests = [item[1] for item in namespaced if item[1]]
            backfill = self._merge_usage_backfills(backfills)
            ingest = self._merge_usage_ingests(ingests)
        if not isinstance(backfill, dict):
            records = self.store.setting_json("usage_event_backfill_by_source", {}) or {}
            backfill = records.get(source) if isinstance(records, dict) else None
        latest = status.get("backfill")
        if not isinstance(backfill, dict):
            backfill = (latest if isinstance(latest, dict)
                        and latest.get("source", source) == source else None)
        if not isinstance(ingest, dict) or not ingest:
            ingest = status.get("ingest")
        ingest = ingest if isinstance(ingest, dict) else {}
        legacy_ingest = self.store.setting_json("usage_ingest", {}) or {}
        legacy_ingest = legacy_ingest if isinstance(legacy_ingest, dict) else {}
        last_ingest_at = ingest.get("at") or legacy_ingest.get("at")
        if last_ingest_at is None and isinstance(backfill, dict):
            last_ingest_at = backfill.get("completed_at")
        if isinstance(backfill, dict):
            stale_ingest_error = (ingest.get("error")
                                  if backfill.get("status") != "complete" else None)
            last_error = backfill.get("error") or stale_ingest_error or None
        else:
            last_error = ingest.get("error") or legacy_ingest.get("error") or None
        return {
            "source": source,
            "backfill_status": backfill.get("status") if isinstance(backfill, dict) else None,
            "first_event_at": status.get("first_event_at"),
            "last_event_at": status.get("last_event_at"),
            "event_count": int(status.get("event_count") or 0),
            "last_ingest_at": last_ingest_at,
            "last_error": last_error,
        }

    @staticmethod
    def _merge_usage_backfills(rows):
        if not rows:
            return None
        statuses = {row.get("status") for row in rows}
        status = ("failed" if "failed" in statuses else
                  "partial" if "partial" in statuses else
                  "complete" if statuses == {"complete"} else None)
        latest = max(rows, key=lambda row: row.get("completed_at") or row.get("started_at") or 0)
        result = dict(latest)
        result["status"] = status
        result["error"] = "；".join(str(row.get("error")) for row in rows if row.get("error"))
        return result

    @staticmethod
    def _merge_usage_ingests(rows):
        if not rows:
            return {}
        latest = max(rows, key=lambda row: row.get("at") or 0)
        result = dict(latest)
        result["error"] = "；".join(str(row.get("error")) for row in rows if row.get("error"))
        result["at"] = max((row.get("at") or 0) for row in rows) or None
        return result

    def _validate_usage_filters(self, user, key_id="", model=""):
        key_id = str(key_id or "").strip()
        model = str(model or "").strip()
        if key_id and not self.store.api_key(user["id"], key_id):
            raise PortalError("API Key 不存在或不属于当前用户", status=403,
                              code="forbidden_key_filter")
        if model and model not in self.allowed_model_ids(user):
            raise PortalError("模型不可用或对当前用户不可见", status=400,
                              code="invalid_model_filter")
        return key_id, model

    def key_usage_rows(self, user, page=1, page_size=20, key_id="", model=""):
        key_id, model = self._validate_usage_filters(user, key_id, model)
        payload = self.store.usage_events(user["id"], page, page_size, key_id, model)
        rows = []
        for event in payload["rows"]:
            at = event.get("at")
            raw_tokens = event.get("total_tokens")
            standard_units = (None if raw_tokens is None else
                              (event.get("standard_tokens")
                               if event.get("standard_tokens") is not None
                               else raw_tokens))
            standard_tokens = (None if standard_units is None else
                               plans.credits_from_units(standard_units))
            rows.append({
                "at": at,
                "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(at))
                       if at is not None else "",
                "model": event.get("served_model") or "",
                "kind": "chat",
                "requested_model": event.get("requested_model") or None,
                "requested_model_known": int(event.get("requested_model_known") or 0),
                "served_model": event.get("served_model"),
                "fallback_from": event.get("fallback_from"),
                "fallback_known": int(event.get("fallback_known") or 0),
                "caller_key_id": event.get("caller_key_id"),
                "raw_tokens": raw_tokens,
                "standard_tokens": standard_tokens,
                "total_tokens": standard_tokens,
                "credit": event.get("credit"),
                "cost_cny": event.get("cost_cny"),
                "elapsed_ms": event.get("elapsed_ms"),
                "status": event.get("status"),
                "outcome": event.get("outcome"),
            })
        return {"rows": rows, "total": payload["total"], "page": payload["page"],
                "total_pages": payload["total_pages"], "limit": payload["limit"],
                "total_exact": payload.get("total_exact", True),
                "ledger": self._usage_ledger()}

    # ------------------------------------------------------------ 同步
    @_maintenance_guarded
    def sync_channel_control(self):
        """周期同步渠道/健康/模型/池/Key；每步失败隔离并保留诊断快照。"""
        with self._channel_sync_lock:
            return self._sync_channel_control()

    def _sync_channel_control(self):
        started = time.time()
        failed_steps, drift, successes = [], [], []
        channel_result = None
        channel_gateway = None
        channel_gateway_error = ""
        models = {}
        try:
            channel_gateway = self._channel_gateway()
        except Exception as exc:
            channel_gateway_error = self._sync_error(exc)
            failed_steps.append({"step": "channels", "error": channel_gateway_error})
        if channel_gateway is not None:
            try:
                channel_result = channel_module.sync_channels(self.store, channel_gateway)
                if channel_result.get("ok") or any(
                        entry.get("ok") for entry in channel_result.get("channels", {}).values()):
                    successes.append("channels")
                for provider, entry in channel_result.get("channels", {}).items():
                    if not entry.get("ok"):
                        failed_steps.append({"step": "channels", "provider": provider,
                                             "error": self._redact_gateway_error(
                                                 entry.get("error") or "渠道同步失败")})
                for row in self.store.list_channels():
                    entry = channel_result.get("channels", {}).get(row["provider"], {})
                    if str(row.get("health") or "").lower() == "retired":
                        continue
                    if not int(row.get("enabled") or 0):
                        continue
                    if not entry.get("ok"):
                        # 管理面快照失败不是账号健康失败；保留计数，绝不做自动摘除。
                        continue
                    account_health = {}
                    for account_row in self.store.query(
                            "SELECT uid, metadata_json FROM channel_accounts WHERE channel_id=?",
                            (row["id"],)):
                        try:
                            meta = json.loads(account_row["metadata_json"] or "{}")
                        except (TypeError, ValueError):
                            meta = {}
                        if not isinstance(meta, dict):
                            meta = {}
                        account_health[account_row["uid"]] = meta.get("gateway_health", "unknown")
                    try:
                        result = pools.apply_health(self.store, channel_gateway, row["id"],
                                                    health=account_health)
                        drift.extend(result.get("drift") or [])
                        for action in result.get("actions") or []:
                            if action.get("result") != "success":
                                failed_steps.append({"step": "health", "provider": row["provider"],
                                    "uid": action.get("uid"), "error": action.get("error") or "自动操作失败"})
                    except Exception as exc:
                        failed_steps.append({"step": "health", "provider": row["provider"],
                                             "error": self._sync_error(exc)})
            except Exception as exc:
                failed_steps.append({"step": "channels", "error": self._sync_error(exc)})

        try:
            if channel_gateway is None:
                raise GatewayError(channel_gateway_error or "没有启用的网关")
            models = model_sources.sync_model_sources(self.store, channel_gateway)
            if models.get("ok"):
                successes.append("models")
            else:
                failed_steps.append({"step": "models", "error": self._redact_gateway_error(
                    models.get("mapping_error") or "部分渠道模型来源同步失败")})
        except Exception as exc:
            failed_steps.append({"step": "models", "error": self._sync_error(exc)})

        for pool in self.store.list_pools():
            try:
                if channel_gateway is None:
                    raise GatewayError(channel_gateway_error or "没有启用的网关")
                synced = pools.sync_pool(self.store, channel_gateway, pool["id"])
                drift.extend(synced.get("drift") or [])
                if synced.get("ok"):
                    successes.append("pools")
                else:
                    failed_steps.append({"step": "pools", "pool_id": pool["id"],
                                         "error": "池成员同步未确认"})
            except Exception as exc:
                failed_steps.append({"step": "pools", "pool_id": pool["id"],
                                     "error": self._sync_error(exc)})
        try:
            key_sync = self._sync_pool_keys_or_raise()
            if key_sync.get("gateway_synced"):
                successes.append("keys")
            else:
                failed_steps.append({"step": "keys", "error": self._sync_error(
                    PortalError(key_sync.get("error") or "Key 白名单同步失败"))})
        except Exception as exc:
            failed_steps.append({"step": "keys", "error": self._sync_error(exc)})

        if channel_result is not None:
            try:
                desired_models = model_sources.unified_models_payload(self.store)
                if channel_result.get("unified_models") != desired_models:
                    drift.append({"field": "unified_models", "gateway": channel_result.get("unified_models"),
                                  "portal": desired_models})
                desired_chain = pools.global_fallback_chain(self.store)
                gateway_chain = channel_result.get("realm_fallback_chain") or []
                if isinstance(gateway_chain, str):
                    gateway_chain = [item.strip() for item in gateway_chain.split(",") if item.strip()]
                if list(gateway_chain) != desired_chain:
                    drift.append({"field": "realm_fallback_chain", "gateway": gateway_chain,
                                  "portal": desired_chain})
            except Exception as exc:
                failed_steps.append({"step": "drift", "error": self._sync_error(exc)})

        status = "success" if not failed_steps else ("partial" if successes else "failed")
        summary = ("同步完成" if not failed_steps else
                   "同步%s；具体失败步骤：%s" % ("部分失败" if successes else "失败",
                       "；".join("%s%s：%s" % (item["step"],
                           ("/" + item["provider"]) if item.get("provider") else "",
                           item["error"]) for item in failed_steps)))
        if drift:
            summary += "；检测到 %d 项配置/账号漂移" % len(drift)
        result = {"ok": not failed_steps, "status": status, "summary": summary,
                  "failed_steps": failed_steps, "drift": drift,
                  "interval_seconds": self.CHANNEL_SYNC_SECONDS,
                  "channels": channel_result}
        previous = self.store.setting_json("channel_sync", {}) or {}
        last_success = previous.get("last_success_snapshot")
        if status == "success":
            last_success = {"at": time.time(),
                            "channels": (channel_result or {}).get("channels") or {},
                            "models": models, "key_sync": key_sync}
        result["last_success_snapshot"] = last_success
        record = self._record_sync("channel", started, not failed_steps,
                                   len((channel_result or {}).get("channels") or {}),
                                   "" if not failed_steps else summary,
                                   status=status, summary=summary, failed_steps=failed_steps,
                                   drift=drift, interval_seconds=self.CHANNEL_SYNC_SECONDS,
                                   last_success_snapshot=last_success)
        result["at"] = record["at"]
        return result

    def _redact_value(self, value):
        if isinstance(value, dict):
            return {key: self._redact_value(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._redact_value(item) for item in value]
        if isinstance(value, str):
            return self._redact_gateway_error(value)
        return value

    def _redact_gateway_error(self, error):
        """统一网关错误脱敏：移除口令、URL 与明显响应正文。"""
        message = getattr(error, "message", error)
        message = str(message or "未知错误")
        secrets_to_hide = [str((self.cfg.get("gateway") or {}).get("panel_password") or "")]
        try:
            for row in self.store.list_gateways():
                internal = self.store.gateway(row["id"])
                if internal:
                    secrets_to_hide.append(str(internal.get("panel_password") or ""))
        except Exception:
            pass
        message = gateway_admin.redact_gateway_error(message, secrets_to_hide)
        message = re.sub(r"https?://[^\s'\"<>]+", "[redacted-url]", message, flags=re.I)
        if message.lstrip().startswith(("{", "[", "<html", "<!DOCTYPE")):
            return "网关响应内容已脱敏"
        message = re.sub(r"(?i)\b(response|body|payload)\s*[:=]\s*.*$",
                         "网关响应内容已脱敏", message)
        return message[:500]

    def _sync_error(self, exc):
        return self._redact_gateway_error(exc)

    def _record_sync(self, name, started, ok, rows, error="", **fields):
        previous = self.store.setting_json(name + "_sync", {}) or {}
        if not isinstance(previous, dict):
            previous = {}
        now = time.time()
        record = dict(previous)
        record.update(fields)
        record.update({"at": now, "ok": bool(ok), "rows": int(rows or 0),
                       "status": fields.get("status", "success" if ok else "failed"),
                       "duration_ms": max(0, int((now - started) * 1000)),
                       "error": str(error or "")[:500]})
        if ok:
            record["last_success_at"] = now
        else:
            record["last_failure_at"] = now
        self.store.set_setting(name + "_sync", record)
        return record

    @staticmethod
    def _empty_ingest_stats():
        stats = ingest.IngestStats()
        stats.gateways = []
        stats.errors = []
        stats.totals = {}
        return stats

    def _ingest_gateway(self, cfg, gateway, gateway_row, gateway_id):
        """在 Portal 内适配尚无 gateway_id 参数的 ingest.ingest 外层。"""
        if cfg["usage"]["source"] == "http":
            return ingest.ingest_http(cfg, self.store, gateway, self.log,
                                      self.standard_weight_resolver(), gateway_id=gateway_id)
        if cfg["usage"]["source"] == "sqlite":
            return ingest.ingest_sqlite(cfg, self.store, self.log,
                                        self.standard_weight_resolver(), gateway_id=gateway_id)
        return ingest.ingest_file(cfg, self.store, self.log,
                                  self.standard_weight_resolver(), gateway_id=gateway_id)

    @_maintenance_guarded
    def ingest_usage(self):
        started = time.time()
        # 所有计量来源都重试待发邀请奖励；portal 自计量没有网关账本也不能跳过。
        try:
            invites.retry_pending_rewards(self.store, self.cfg, self.log)
        except Exception as exc:
            self.log("待发奖邀请重试失败：%s" % exc, level="WARN")
        if str(self.cfg.get("usage", {}).get("source") or "").strip().lower() == "portal":
            # 门户代理 /v1 自行计量：不再读取任何网关账本，用量在请求完成时直接写入本地事件表。
            try:
                self.backfill_key_digests()
            except Exception as exc:
                self.log("Key 摘要补齐失败：%s" % exc, level="WARN")
            stats = self._empty_ingest_stats()
            stats.ok = True
            stats.totals = {}
            stats.gateways = [{"gateway_id": row.get("id"), "name": row.get("name", ""),
                               "ok": True, "error": "", "stats": {"rows": 0, "events": 0}}
                              for row in self.store.list_gateways()]
            self.store.set_setting("usage_ingest", {
                "at": time.time(), "rows": 0, "events": 0, "skipped": 0,
                "rebuilt": False, "backfill": False, "users": 0, "error": "",
                "ok": True, "mode": "portal", "gateways": stats.gateways, "errors": []})
            self._record_sync("usage", started, True, 0, "", mode="portal",
                              gateways=stats.gateways, errors=[])
            return stats
        results = []
        targets, errors = self._gateway_targets()
        gateway_count = len(targets) + len(errors)
        with ingest._INGEST_LOCK:
            for row, client in targets:
                gateway_id = int(row["id"])
                try:
                    cfg = copy.deepcopy(self.cfg)
                    if cfg["usage"]["source"] != "http":
                        cfg["usage"]["usage_dir"] = self.gateway_registry.resolve_usage_dir(row)
                    stats = self._ingest_gateway(cfg, client, row, gateway_id)
                    safe_error = self._redact_gateway_error(stats.error) if stats.error else ""
                    result = {"gateway_id": gateway_id, "name": row.get("name", ""),
                              "error": safe_error, "stats": {
                                  "rows": stats.rows, "events": stats.events,
                                  "written": stats.written, "skipped": stats.skipped, "rebuilt": stats.rebuilt,
                                  "backfill": stats.backfill, "partial": stats.partial,
                                  "users": stats.users}}
                    self.store.update_gateway_health(gateway_id, ok=not bool(safe_error),
                                                     error=safe_error)
                except Exception as exc:
                    result = {"gateway_id": gateway_id, "name": row.get("name", ""),
                              "error": self._sync_error(exc), "stats": {}}
                    self.store.update_gateway_health(gateway_id, ok=False,
                                                     error=result["error"])
                results.append(result)
                result["at"] = time.time()
                self.store.set_setting("usage_ingest:%d" % gateway_id, result)
                if gateway_count == 1:
                    # 旧单网关消费者仍读取历史全局键；新游标保持 namespace。
                    latest = self.store.setting_json(
                        "usage_event_backfill:%d" % gateway_id, {}) or {}
                    records = self.store.setting_json(
                        "usage_event_backfill_by_source:%d" % gateway_id, {}) or {}
                    self.store.set_setting("usage_event_backfill", latest)
                    self.store.set_setting("usage_event_backfill_by_source", records)
        results.extend(errors)
        merged = gateway_results.merge_ingest_results(results)
        stats = self._empty_ingest_stats()
        stats.rows = int(merged["totals"]["rows"])
        stats.events = int(merged["totals"]["events"])
        stats.written = sum(int(item["stats"].get("written") or 0) for item in merged["gateways"])
        stats.skipped = int(merged["totals"]["skipped"])
        stats.rebuilt = any(item["stats"].get("rebuilt") for item in merged["gateways"])
        stats.backfill = bool(merged["backfill"])
        stats.partial = any(item["stats"].get("partial") for item in merged["gateways"])
        stats.users = sum(int(item["stats"].get("users") or 0) for item in merged["gateways"])
        stats.ok = bool(merged["ok"])
        stats.gateways = merged["gateways"]
        stats.errors = merged["errors"]
        stats.totals = merged["totals"]
        stats.error = "；".join("%s：%s" % (item["name"], item["error"])
                               for item in merged["errors"])
        self.store.set_setting("usage_ingest", {
            "at": time.time(), "rows": stats.rows, "events": stats.events,
            "skipped": stats.skipped, "rebuilt": stats.rebuilt, "backfill": stats.backfill,
            "users": stats.users, "error": stats.error, "ok": stats.ok,
            "gateways": stats.gateways, "errors": stats.errors})
        self._record_sync("usage", started, stats.ok, stats.rows, stats.error,
                          skipped=stats.skipped, rebuilt=stats.rebuilt, users=stats.users,
                          events=stats.events, backfill=stats.backfill,
                          gateways=stats.gateways, errors=stats.errors)
        if stats.error:
            self.log(stats.error, level="WARN")
        if len(results) == 1 and not stats.ok:
            # 兼容旧单网关调用：失败通过 stats.error 返回，由后台循环记录日志。
            return stats
        if not stats.ok and not any(item["ok"] for item in stats.gateways):
            raise PortalError("所有网关用量摄入失败：%s" % stats.error, status=502,
                              code="gateway_ingest_failed",
                              extra={"gateways": stats.gateways, "errors": stats.errors})
        return stats

    def backfill_key_digests(self):
        """为缺少摘要的存量 Key 从任一启用网关读取明文并写入 SHA-256 摘要（不落明文）。"""
        missing = self.store.api_keys_missing_digest()
        if not missing:
            return 0
        filled = 0
        targets, _errors = self._gateway_targets()
        for _row, client in targets:
            if not missing:
                break
            for record in list(missing):
                key_id = str(record["gateway_key_id"])
                try:
                    secret = client.reveal_key(key_id)
                except Exception:
                    continue
                if not secret:
                    continue
                self.store.update_api_key(record["user_id"], key_id,
                                          key_digest=security.token_digest(secret))
                filled += 1
                missing.remove(record)
        if missing:
            self.log("门户计量：%d 个 Key 尚未取得摘要（网关不可达或未提供 reveal），下个周期重试"
                     % len(missing), level="WARN")
        return filled

    def _bump_usage_metric(self, field, error_type=""):
        """更新门户代理计量诊断计数；任何写失败都不得影响请求主流程。"""
        try:
            with self.store.transaction():
                raw = self.store.setting_json("portal_usage_metrics", {}) or {}
                metrics = dict(raw) if isinstance(raw, dict) else {}
                metrics[field] = int(metrics.get(field) or 0) + 1
                now = time.time()
                if field == "write_failures":
                    metrics["last_failure_at"] = now
                    if error_type:
                        metrics["last_error"] = str(error_type)[:120]
                else:
                    metrics["last_missing_at"] = now
                self.store.set_setting("portal_usage_metrics", metrics)
        except Exception:
            pass

    def record_proxy_usage(self, key_row, gateway_id, model, endpoint, status, usage,
                           elapsed_ms, ttft_ms, outcome="completed", error_type="",
                           usage_missing=False):
        """写入一条门户自计量用量事件（source=portal），并更新日汇总与配额。"""
        if not key_row:
            return None
        if endpoint and not usage_ledger.is_inference_endpoint(endpoint):
            return None
        at = time.time()
        if not isinstance(usage, dict):
            usage = {}
        if not usage:
            usage_missing = True
        if usage_missing and not error_type:
            error_type = "usage_missing"
        row = {
            "at": at, "model": model or "unknown", "key": key_row["gateway_key_id"],
            "outcome": outcome, "status": status, "error_type": error_type,
            "endpoint": endpoint, "n": 1,
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "total_tokens": usage.get("total_tokens"),
            "cache_read_tokens": usage.get("cache_read_tokens"),
            "cache_write_tokens": usage.get("cache_write_tokens"),
            "reasoning_tokens": usage.get("reasoning_tokens"),
            "elapsed_ms": elapsed_ms, "ttft_ms": ttft_ms,
        }
        event_key = "px_" + secrets.token_hex(12)
        event = usage_ledger.normalize_event(
            row, "portal", event_key, int(key_row["user_id"]),
            self.standard_weight_resolver(), gateway_id=int(gateway_id or 0))
        if event is None:
            self._bump_usage_metric("write_failures", "normalize_failed")
            self.log("门户计量事件规范化失败：gateway_id=%s endpoint=%s" %
                     (gateway_id, endpoint), level="WARN")
            return None
        failed = int(status or 0) >= 400 or outcome in (
            "failed", "client_aborted", "upstream_aborted")
        legacy = (event["day"], event["user_id"], event["served_model"], 1,
                  1 if failed else 0, event["prompt_tokens"] or 0,
                  event["completion_tokens"] or 0, event["total_tokens"] or 0,
                  event["standard_tokens"], 0.0)
        try:
            self.store.commit_usage_batch(
                [event], legacy_rows={(int(gateway_id or 0), "portal", event_key): legacy})
            try:
                invites.reward_committed_events(self.store, [event], self.cfg, self.log)
            except Exception as exc:
                self.log("邀请奖励结算失败：%s" % exc, level="WARN")
        except Exception as exc:
            self._bump_usage_metric("write_failures", type(exc).__name__)
            self.log("门户计量写入失败：gateway_id=%s endpoint=%s error_type=%s"
                     % (gateway_id, endpoint, type(exc).__name__), level="WARN")
            return None
        if usage_missing:
            self._bump_usage_metric("usage_missing")
            self.log("门户计量缺失用量：gateway_id=%s endpoint=%s status=%s"
                     % (gateway_id, endpoint, status), level="WARN")
        return event

    @_maintenance_guarded
    def sync_models(self, force=False):
        started = time.time()
        previous_sync = self.store.setting_json("models_sync", {}) or {}
        if not isinstance(previous_sync, dict):
            previous_sync = {}
        try:
            count = self._sync_models(force=force)
        except Exception as exc:
            self._record_sync("models", started, False, 0, self._sync_error(exc))
            raise
        sync_state = self.store.setting_json("models_sync", {}) or {}
        if not isinstance(sync_state, dict):
            sync_state = {}
        errors = sync_state.get("errors") or []
        fields = {}
        if errors and previous_sync.get("last_success_at") is not None:
            # _sync_models 会先写部分失败快照；保留上一轮真正全量成功的时间。
            fields["last_success_at"] = previous_sync["last_success_at"]
        self._record_sync(
            "models", started, not errors, count, sync_state.get("error", ""),
            status="partial" if errors else "success", **fields)
        return count

    def _sync_models(self, force=False):
        targets, target_errors = self._gateway_targets()
        if not targets:
            message = ("；".join(item["error"] for item in target_errors)
                       if target_errors else "没有启用的网关，拒绝清空模型目录")
            raise GatewayError(message)
        data_by_id, selected_ids, errors = {}, set(), list(target_errors)
        configured_all, catalog_count, catalog_meta = True, 0, {}
        for row, client in targets:
            try:
                data = client.models()
                configured, selected = client.selected_models()
                configured_all = configured_all and bool(configured)
                selected_set = set(selected) if configured else set()
                selected_ids.update(selected_set)
                catalog_count += len(data)
                catalog_meta = client.last_catalog_meta or catalog_meta
                for item in data:
                    model_id = str(item.get("id") or "").strip()
                    if configured and model_id and model_id in selected_set:
                        # 先出现的网关决定重复模型的展示元数据，候选集取并集。
                        data_by_id.setdefault(model_id, item)
                self.store.update_gateway_health(row["id"], ok=True)
            except Exception as exc:
                errors.append({"gateway_id": row.get("id"), "name": row.get("name", ""),
                               "error": self._sync_error(exc)})
                self.store.update_gateway_health(row["id"], ok=False,
                                                 error=self._sync_error(exc))
        if not data_by_id and errors:
            message = (errors[0]["error"] if len(errors) == 1 else
                       "；".join("%s：%s" % (item["name"], item["error"])
                                 for item in errors))
            raise GatewayError(message)
        for error in errors:
            self.log("网关 %s 模型同步失败：%s" % (error["name"], error["error"]), level="WARN")
        # 门户的管理后台与广场都以各网关“已勾选模型”的并集为唯一候选集；
        # 某网关没保存过勾选不代表其他网关的勾选也应被忽略。
        entries = []
        for model_id, item in data_by_id.items():
            capabilities = item.get("capabilities") if isinstance(item.get("capabilities"), dict) else {}
            entries.append({
                "id": model_id,
                "name": str(item.get("name") or model_id)[:120],
                "owned_by": str(item.get("owned_by") or "")[:60],
                "description": str(item.get("description") or ""),
                "context_length": item.get("context_length") or 0,
                "max_output": item.get("max_output_tokens") or 0,
                "capabilities": {
                    "vision": bool(capabilities.get("vision")),
                    "tool_calls": bool(capabilities.get("tool_calls")),
                    "reasoning": bool(capabilities.get("reasoning")),
                },
                "tags": [str(tag)[:40] for tag in (item.get("tags") or [])[:6] if isinstance(tag, str)],
                "vendor": str(item.get("vendor") or "")[:60],
            })
        ids = [item["id"] for item in entries]
        if not errors and ids:
            self.store.upsert_models(
                entries, new_models_visible=bool(self.cfg["models"].get("new_models_visible")),
                new_models_tier=str(self.cfg["models"].get("new_models_tier") or "free"))
            # 仅完整成功且候选集非空时才提交并集；空选择/部分失败保留既有模型可用状态。
            self.store.mark_models_unavailable(ids)
        elif not errors and not ids:
            self.log("网关未勾选任何模型，已保留既有模型目录与可用状态", level="WARN")
        else:
            self.log("模型目录部分同步失败，已保留既有模型可用状态", level="WARN")
        self.store.set_setting("models_sync", {
            "at": time.time(), "ok": not errors, "count": len(entries),
            "error": "；".join(item["error"] for item in errors),
            "catalog_count": catalog_count, "selected_count": len(selected_ids),
            "selection_configured": configured_all,
            "catalog_fetched_at": catalog_meta.get("fetched_at"),
            "catalog_file_mtime": catalog_meta.get("file_mtime"),
            "catalog_source": catalog_meta.get("source") or "",
            "gateways": [row for row, _client in targets], "errors": errors})
        if self.store.value("SELECT COUNT(*) FROM channels"):
            try:
                sources = model_sources.sync_model_sources(
                    self.store, self._channel_gateway())
                if not sources["ok"]:
                    self.log("部分渠道模型来源同步失败，已保留上次成功来源", level="WARN")
            except Exception as exc:
                self.log("模型来源同步失败，已保留上次成功来源：%s" % exc, level="WARN")
        if self.cfg["models"]["enforce_visibility"]:
            self.log("模型目录已同步：网关目录 %d 个，已选 %d 个，门户收录 %d 个"
                     % (catalog_count, len(selected_ids), len(entries)), level="INFO")
        return len(entries)

    @_maintenance_guarded
    def sync_quotas(self, force=False):
        started = time.time()
        try:
            result = self._sync_quotas(force=force)
        except Exception as exc:
            self._record_sync("quota", started, False, 0, self._sync_error(exc),
                              changed=0)
            raise
        result.update({"ok": bool(result.get("gateway_synced")),
                       "status": result.get("status") or
                       ("success" if result.get("gateway_synced") else "failed")})
        fields = {key: value for key, value in result.items() if key not in ("ok", "error")}
        self._record_sync("quota", started, bool(result.get("gateway_synced")),
                          int(result.get("checked") or 0),
                          result.get("error", ""), **fields)
        return result

    def _audit_key_sync(self, order, action, detail):
        try:
            self.store.audit(order["user_id"], "", action, target=order["order_no"],
                             detail=json.dumps(detail, ensure_ascii=False,
                                               separators=(",", ":")))
        except Exception as exc:
            self.log("支付 Key 同步审计失败：%s" % exc, level="WARN")

    def _finish_key_sync(self, pending, synced_user_ids, failed_user_ids=None, error=""):
        synced = 0
        failed_user_ids = set(failed_user_ids or ())
        for order in pending:
            if error or order["user_id"] in failed_user_ids or order["user_id"] not in synced_user_ids:
                detail = {"reason": error or "gateway_key_missing"}
                detail_json = json.dumps(detail, ensure_ascii=False, separators=(",", ":"))
                try:
                    since = float(order["updated_at"] or 0)
                    already_audited = self.store.value(
                        """SELECT 1 FROM audit WHERE action='payment_key_sync_failed'
                           AND target=? AND detail=? AND at>=? LIMIT 1""",
                        (order["order_no"], detail_json, since)) is not None
                except Exception:
                    already_audited = False
                if not already_audited:
                    self._audit_key_sync(order, "payment_key_sync_failed", detail)
                continue
            cursor = self.store.execute(
                """UPDATE payment_orders SET key_sync_status='synced', updated_at=?
                   WHERE id=? AND key_sync_status='pending'""",
                (time.time(), order["id"]))
            if cursor.rowcount:
                synced += 1
                self._audit_key_sync(order, "payment_key_synced", {"status": "synced"})
        return synced

    def _sync_quotas(self, force=False):
        """逐网关同步全部用户 Key；所有网关成功才恢复本地状态。"""
        with self._key_lock, self._sync_lock:
            # 仅已付款/已交付/退款相关订单需要同步 Key；未支付、已关闭或失败订单跳过。
            pending_orders = self.store.query(
                """SELECT * FROM payment_orders
                   WHERE key_sync_status='pending'
                     AND status IN ('paid','delivered','refunding','refunded')
                   ORDER BY id""")
            records = self.store.query(
                """SELECT k.*, u.status AS user_status FROM api_keys k
                   JOIN users u ON u.id = k.user_id ORDER BY k.id""")
            targets, results = self._gateway_targets()
            state_updates, user_updates = [], []
            missing_user_ids, missing_key_ids = set(), set()
            synced_user_ids = set()
            for row, client in targets:
                try:
                    result = self._sync_quota_gateway(row, client, records, force)
                    results.append(result)
                    if result.get("ok") and not result.get("missing"):
                        state_updates.extend(result.pop("state_updates", []))
                        user_updates.extend(result.pop("user_updates", []))
                        synced_user_ids.update(result.get("synced_user_ids", set()))
                    else:
                        missing_user_ids.update(result.get("missing_user_ids", set()))
                        missing_key_ids.update(result.get("missing_key_ids", set()))
                    self.store.update_gateway_health(row["id"], ok=bool(result.get("ok")),
                                                     error=result.get("error", ""))
                except Exception as exc:
                    results.append({"gateway_id": row.get("id"), "name": row.get("name", ""),
                                    "ok": False, "checked": 0, "changed": 0, "missing": 0,
                                    "transport_error": True,
                                    "error": self._sync_error(exc)})
                    self.store.update_gateway_health(row["id"], ok=False,
                                                     error=self._sync_error(exc))
            for result in results:
                result.pop("state_updates", None)
                result.pop("user_updates", None)
                result.pop("synced_user_ids", None)
                result.pop("missing_user_ids", None)
                result.pop("missing_key_ids", None)
            merged = gateway_results.merge_sync_results(results)
            # 仅在所有网关都保存成功且无缺失时恢复 error / active 等本地状态。
            if merged["gateway_synced"]:
                for user_id, key_id in state_updates:
                    self.store.update_api_key(user_id, key_id, state="active")
                for user_id, state in user_updates:
                    self.store.update_user(user_id, key_state=state)
            else:
                for record in records:
                    key_id = str(record["gateway_key_id"])
                    if (record["user_id"], key_id) not in missing_key_ids:
                        continue
                    if record["state"] != "error":
                        self.store.update_api_key(record["user_id"], key_id, state="error")
                    if record["is_primary"]:
                        self.store.update_user(record["user_id"], key_state="error")
            if not merged["gateway_synced"]:
                synced_user_ids = set()
            key_synced = self._finish_key_sync(
                pending_orders, synced_user_ids, failed_user_ids=missing_user_ids,
                error="" if merged["gateway_synced"] else "gateway_sync_incomplete")
            checked = len(records)
            changed = int(merged["totals"]["changed"])
            missing = int(merged["totals"]["missing"])
            disabled = sum(int(item.get("disabled") or 0) for item in results)
            error = "；".join("%s：%s" % (item["name"], item["error"])
                               for item in merged["errors"])
            if missing and not error:
                error = "网关缺失 %d / %d 个 Key，配额未完整同步" % (missing, checked)
            merged.update({"checked": checked, "changed": changed, "missing": missing,
                           "disabled": disabled, "key_synced": key_synced,
                           "key_sync_pending": len(pending_orders) - key_synced,
                           "error": error})
            self.store.set_setting("quota_sync", {
                "at": time.time(), "ok": merged["gateway_synced"], "status": merged["status"],
                "changed": changed, "checked": checked, "disabled": disabled,
                "missing": missing, "key_synced": key_synced, "error": error,
                "gateways": merged["gateways"]})
            if len(results) == 1 and any(item.get("transport_error") for item in results):
                raise GatewayError(error or "网关暂时不可用，请稍后重试", status=502)
            return merged

    def _sync_quota_gateway(self, gateway_row, client, records, force):
        """单个网关的配额同步；不直接提交本地 Key 状态恢复。"""
        keys = {str(entry.get("id")): entry for entry in client.list_keys()}
        rows, state_updates, user_updates = [], [], []
        errors = disabled = 0
        synced_user_ids, missing_user_ids, missing_key_ids = set(), set(), set()
        for record in records:
            user = self.store.user_by_id(record["user_id"])
            context = self._quota_context(user)
            usage = self.store.usage_period_sum(user["id"], context["start_at"], context["end_at"])
            used_month = int(usage.get("standard_tokens") or 0)
            key_id = str(record["gateway_key_id"])
            entry = keys.get(key_id)
            if entry is None:
                missing_user_ids.add(user["id"])
                missing_key_ids.add((user["id"], key_id))
                errors += 1
                continue
            synced_user_ids.add(user["id"])
            record_state = record["state"]
            if record["is_primary"] and user["key_state"] == "error" and record_state != "disabled":
                record_state = "error"
            allowed, daily, models, concurrency = self.desired_key_settings(user, used_month)
            pool, accounts, unrestricted = self._key_pool_fields(user, self.store)
            enabled = bool(allowed and record_state != "disabled")
            if not unrestricted and not accounts:
                enabled = False
            if not enabled:
                disabled += 1
            current_models = sorted(str(m) for m in (entry.get("models") or []))
            desired_models = sorted(models) if models is not None else current_models
            current_realm = str(entry.get("realm") or "").strip().lower()
            desired_realm = client.managed_realm(current_realm)
            current_accounts = sorted(str(item) for item in (entry.get("accounts") or []))
            desired_accounts = list(accounts)
            desired_accounts_sorted = sorted(str(item) for item in desired_accounts)
            changed = (
                bool(entry.get("enabled", True)) != enabled
                or int(entry.get("daily_token_limit") or 0) != int(daily)
                or int(entry.get("concurrency_limit") or 0) != int(concurrency)
                or current_models != desired_models
                or current_accounts != desired_accounts_sorted
                or current_realm != desired_realm)
            if record_state == "error":
                state_updates.append((user["id"], key_id))
            if record["is_primary"]:
                primary_state = ("disabled" if user["status"] != "active"
                                 else "active" if record_state == "error" else record_state)
                if user["key_state"] != primary_state:
                    user_updates.append((user["id"], primary_state))
            if force or changed:
                row = {"id": key_id, "key": "", "enabled": enabled,
                       "daily_token_limit": int(daily), "concurrency_limit": int(concurrency),
                       "realm": desired_realm, "accounts": list(desired_accounts)}
                if models is not None:
                    row["models"] = list(desired_models)
                rows.append(row)
        changed = 0
        if rows:
            client.save_keys(rows)
            changed = len(rows)
        return {"gateway_id": gateway_row.get("id"), "name": gateway_row.get("name", ""),
                "ok": not errors, "checked": len(records), "changed": changed,
                "missing": errors, "disabled": disabled,
                "error": "" if not errors else "缺失 %d 个 Key" % errors,
                "state_updates": state_updates, "user_updates": user_updates,
                "synced_user_ids": synced_user_ids, "missing_user_ids": missing_user_ids,
                "missing_key_ids": missing_key_ids}

    # ------------------------------------------------------------ 查询
    def invite_center(self, user):
        """只返回当前用户自己的邀请关系与奖励汇总。"""
        entitlements.expire_bonus_lots(self.store)
        snapshot = self.store.invite_center_snapshot(user["id"])
        if snapshot is None:
            raise PortalError("用户不存在", status=404, code="not_found")
        records = [dict(row, email=security.mask_email(row.get("email") or ""),
                        reward_tokens=plans.credits_from_units(row.get("reward_tokens") or 0))
                   for row in snapshot["invites"]]
        settings = invites.invite_settings(self.cfg, self.store)
        return {
            "invite_code": snapshot["invite_code"] or "",
            "invite_count": len(records),
            "rewarded_count": sum(1 for row in records if row["status"] == "rewarded"),
            "reward_tokens": plans.credits_from_units(
                sum(int(row.get("reward_tokens") or 0) for row in snapshot["invites"])),
            "inviter_reward_tokens": plans.credits_from_units(settings["reward_tokens"]),
            "invitee_reward_tokens": plans.credits_from_units(settings["invitee_reward_tokens"]),
            "bonus_tokens": plans.credits_from_units(snapshot["bonus_tokens"]),
            "expire_days": settings.get("expire_days", 30),
            "invites": records,
        }

    def public_user(self, user):
        user = self.store.user_by_id(user["id"]) or user
        context = self._quota_context(user)
        quota = context["quota"]
        usage = self.store.usage_period_sum(
            user["id"], context["start_at"], context["end_at"])
        used = int(usage.get("standard_tokens") or 0)
        plan = self.plan_config(user.get("plan") or "free")
        plan_remaining = max(0, quota - used) if quota > 0 else 0
        effective_remaining = (entitlements.effective_remaining(
            self.store, user, context["key"], used) if quota > 0 else 0)
        user = self.store.user_by_id(user["id"]) or user
        bonus_tokens = int(user.get("bonus_tokens") or 0)
        addon = self.store.one(
            "SELECT balance_tokens FROM addon_balances WHERE user_id=?", (user["id"],))
        pending = self.store.one(
            """SELECT to_plan_id, billing_cycle, effective_at FROM user_plan_changes
               WHERE user_id=? AND status='scheduled' ORDER BY id DESC LIMIT 1""",
            (user["id"],))
        pending_change = ({"to_plan_id": pending["to_plan_id"],
                           "billing_cycle": pending["billing_cycle"],
                           "effective_at": pending["effective_at"]}
                          if pending is not None else None)
        return {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"],
            "status": user["status"],
            "plan": user.get("plan") or "free",
            "plan_name": plan.get("name") or user.get("plan") or "free",
            "plan_expires_at": (context["period"]["end_at"]
                                if context["period"] is not None else None),
            "addon_tokens": plans.credits_from_units(
                int(addon["balance_tokens"] or 0) if addon is not None else 0),
            "pending_plan_change": pending_change,
            "pool_id": user.get("pool_id"),
            "bonus_tokens": plans.credits_from_units(bonus_tokens),
            "daily_token_limit": plans.credits_from_units(plan.get("daily_tokens") or 0),
            "concurrency_limit": int(user.get("concurrency_limit") or 0),
            "created_at": user["created_at"],
            "last_login_at": user.get("last_login_at"),
            "last_login_ip": user.get("last_login_ip") or "",
            "email_verified_at": user.get("email_verified_at"),
            "must_change_password": bool(user.get("must_change_password")),
            "totp_enabled": bool(user.get("totp_enabled")),
            "key": {
                "id": user.get("key_id") or "",
                "masked": user.get("key_masked") or "",
                "state": user.get("key_state") or "none",
                "created_at": user.get("key_created_at"),
            },
            "quota": {
                "period": context["key"],
                "unit": "credit",
                "limit": plans.credits_from_units(quota),
                "used": plans.credits_from_units(used),
                "remaining": plans.credits_from_units(plan_remaining),
                "plan_remaining": plans.credits_from_units(plan_remaining),
                "bonus_tokens": plans.credits_from_units(bonus_tokens),
                "effective_remaining": plans.credits_from_units(effective_remaining),
                "unlimited": quota <= 0,
            },
        }

    @staticmethod
    def _standard_usage_view(value):
        if isinstance(value, list):
            return [Portal._standard_usage_view(item) for item in value]
        if not isinstance(value, dict):
            return value
        raw_fields = {"prompt_tokens", "completion_tokens", "total_tokens",
                      "cache_read_tokens", "cache_write_tokens", "reasoning_tokens"}
        result = {}
        standard_known = value.get("standard_known_requests",
                                   value.get("standard_known_count"))
        standard_unknown = (bool(value.get("requests")) and standard_known == 0)
        total_known = value.get("total_known_requests", value.get("total_known_count"))
        raw_unknown = (bool(value.get("requests")) and total_known == 0)
        if "raw_tokens" in value or "total_tokens" in value:
            raw = value.get("raw_tokens", value.get("total_tokens"))
            if raw_unknown:
                raw = None
            result["raw_tokens"] = None if raw is None else int(raw or 0)
        for key, item in value.items():
            if key == "raw_tokens":
                continue
            if key == "standard_tokens":
                result[key] = None if standard_unknown or item is None else plans.credits_from_units(item)
            elif key in raw_fields:
                if key == "total_tokens" and "standard_tokens" not in value:
                    result["standard_tokens"] = None if item is None else plans.credits_from_units(item)
                continue
            elif key == "tokens":
                standard = value.get("standard_tokens", value.get("total_tokens", item))
                if standard_unknown:
                    standard = None
                result[key] = None if standard is None else plans.credits_from_units(standard)
            else:
                result[key] = Portal._standard_usage_view(item)
        return result

    def usage_overview(self, user, days=30, key_id="", model=""):
        key_id, model = self._validate_usage_filters(user, key_id, model)
        filtered = bool(key_id or model)
        first, today = month_bounds()
        month = (self.store.usage_insights(user["id"], first, today, key_id, model)
                 if filtered else self.store.usage_sum(user["id"], first, today))
        if not filtered:
            known = self.store.usage_insights(user["id"], first, today)
            legacy_known = self.store.usage_legacy_known_counts(user["id"], first, today)
            if (month.get("requests") and known.get("standard_known_requests") == 0
                    and not legacy_known.get("standard_known")):
                month["standard_tokens"] = None
            if (month.get("requests") and known.get("total_known_requests") == 0
                    and not legacy_known.get("total_known")):
                month["total_tokens"] = None
        month["raw_tokens"] = month.get("total_tokens")
        start = timeutil.days_ago_day_key(days - 1)
        series = {} if filtered else self.store.usage_series(user["id"], start, today)
        event_series = self.store.usage_event_series(
            user["id"], start, today, key_id, model)
        points = []
        cost_points = []
        for index in range(days):
            day = timeutil.days_ago_day_key(days - 1 - index)
            row = series.get(day) or {}
            event_row = event_series.get(day) or {}
            standard = row.get("standard_tokens")
            tokens = (None if row.get("requests") and standard is None
                      else int(standard or 0))
            raw = row.get("total_tokens")
            raw_tokens = (None if row.get("requests") and raw is None
                          else int(raw or 0))
            points.append({"day": day, "requests": int(row.get("requests") or 0),
                           "raw_tokens": raw_tokens,
                           "tokens": tokens,
                           "standard_tokens": tokens,
                           "errors": int(row.get("errors") or 0)})
            if filtered:
                requests = int(event_row.get("requests") or 0)
                standard = event_row.get("standard_tokens")
                if requests and event_row.get("standard_known_count") == 0:
                    standard = None
                tokens = (None if requests and standard is None
                          else int(standard or 0))
                raw = event_row.get("total_tokens")
                if requests and event_row.get("total_known_count") == 0:
                    raw = None
                raw_tokens = (None if requests and raw is None
                              else int(raw or 0))
                points[-1] = {
                    "day": day,
                    "requests": requests,
                    "raw_tokens": raw_tokens,
                    "tokens": tokens,
                    "standard_tokens": tokens,
                    "errors": int(event_row.get("errors") or 0),
                }
            cost_points.append({
                "day": day,
                "requests": int(event_row.get("requests") or 0),
                "cost_cny": event_row.get("cost_cny"),
                "credit": event_row.get("credit"),
                "cost_known_requests": int(event_row.get("cost_known_count") or 0),
            })
        data = {
            "month": month_key(),
            "month_summary": month,
            "by_model": (self.store.usage_event_by_model(user["id"], first, today,
                                                         key_id, model)
                         if filtered else self.store.usage_by_model(user["id"], first, today)),
            "series": points,
            "insights": self.store.usage_insights(user["id"], start, today, key_id, model),
            "ledger": self._usage_ledger(),
            "cost_series": cost_points,
            "model_insights": self.store.usage_event_by_model(
                user["id"], start, today, key_id, model),
        }
        for section in ("month_summary", "by_model", "series", "insights", "model_insights"):
            data[section] = self._standard_usage_view(data[section])
        return data

    def admin_stats(self):
        first, today = month_bounds()
        totals = self.store.usage_totals(first, today)
        platform = self.store.usage_platform_insights(first, today)
        ledger = self._usage_ledger()
        users = self.store.value("SELECT COUNT(*) FROM users", (), 0)
        admins = self.store.value("SELECT COUNT(*) FROM users WHERE role='admin'", (), 0)
        suspended = self.store.value("SELECT COUNT(*) FROM users WHERE status<>'active'", (), 0)
        models = self.store.value("SELECT COUNT(*) FROM models WHERE available=1", (), 0)
        visible = self.store.value("SELECT COUNT(*) FROM models WHERE available=1 AND visible=1", (), 0)
        key_errors = self.store.value("SELECT COUNT(*) FROM users WHERE key_state='error'", (), 0)
        usage_sync = self.store.setting_json("usage_ingest", {}) or {}
        usage_sync = dict(usage_sync) if isinstance(usage_sync, dict) else {}
        usage_sync.update({"backfill_status": ledger["backfill_status"],
                           "event_count": ledger["event_count"]})
        return {
            "users": int(users), "admins": int(admins), "suspended": int(suspended),
            "models": int(models), "visible_models": int(visible),
            "key_errors": int(key_errors),
            "month": {"period": month_key(), "requests": int(totals.get("requests") or 0),
                      "tokens": int(totals.get("total_tokens") or 0),
                      "raw_tokens": int(totals.get("total_tokens") or 0),
                      "standard_tokens": plans.credits_from_units(
                          int(totals.get("standard_tokens") or 0)),
                      "active_users": int(totals.get("active_users") or 0),
                      "errors": int(totals.get("errors") or 0),
                      "cost_cny": platform.get("cost_cny"),
                      "credit": platform.get("credit"),
                      "cost_known_requests": int(platform.get("cost_known_requests") or 0),
                      "cost_coverage": platform.get("cost_coverage")},
            "sync": {
                "models": self.store.setting_json("models_sync", {}),
                "usage": usage_sync,
                "quota": self.store.setting_json("quota_sync", {}),
            },
        }

    def admin_users(self, search="", page=1, page_size=20):
        page = max(1, int(page))
        rows, total = self.store.list_users(search, page_size, (page - 1) * page_size)
        first, today = month_bounds()
        usage = self.store.usage_by_user(first, today)
        out = []
        for row in rows:
            stat = usage.get(int(row["id"])) or {}
            item = self.public_user(row)
            item["usage"] = {
                "requests": int(stat.get("requests") or 0),
                "tokens": int(stat.get("total_tokens") or 0),
                "credit": float(stat.get("credit") or 0),
                "last_day": stat.get("last_day") or "",
            }
            period = self.store.one(
                """SELECT p.id, p.plan_id, p.start_at, p.end_at, p.quota_tokens,
                          p.paid_amount_cents, p.source_order_id,
                          o.order_no, o.title AS order_title, o.amount_cents,
                          o.status AS order_status
                   FROM user_plan_periods p
                   LEFT JOIN payment_orders o ON o.id = p.source_order_id
                   WHERE p.user_id=? AND p.status='active'
                   ORDER BY p.id DESC LIMIT 1""",
                (row["id"],))
            if period is not None:
                item["active_paid_period"] = {
                    "id": int(period["id"]),
                    "plan_id": period["plan_id"],
                    "start_at": period["start_at"],
                    "end_at": period["end_at"],
                    "quota_tokens": plans.credits_from_units(
                        int(period["quota_tokens"] or 0)),
                    "paid_amount_cents": int(period["paid_amount_cents"] or 0),
                    "source_order_id": int(period["source_order_id"] or 0),
                    "order_no": period["order_no"] or "",
                    "order_title": period["order_title"] or "",
                    "amount_cents": int(period["amount_cents"] or 0),
                    "order_status": period["order_status"] or "",
                    "expired": bool(period["end_at"] is not None
                                    and float(period["end_at"]) <= time.time()),
                }
            else:
                item["active_paid_period"] = None
            item["last_login_at"] = row.get("last_login_at")
            item["reg_ip"] = row.get("reg_ip") or ""
            item["note"] = row.get("note") or ""
            out.append(item)
        return {"users": out, "total": total, "page": page,
                "pages": max(1, (total + page_size - 1) // page_size)}

    def _sync_pool_keys_or_raise(self):
        result = self._sync_after_change()
        if not result.get("gateway_synced"):
            raise PortalError("池配置已保存，但 Key 白名单同步失败：%s" % (result.get("error") or "未知错误"),
                              status=502, code="pool_key_sync_failed", extra={"sync": result})
        return result

    def _sync_after_change(self):
        try:
            result = self.sync_quotas(force=True)
            if result.get("gateway_synced"):
                return {"gateway_synced": True, "status": "success", "error": ""}
            return {"gateway_synced": False, "partial": bool(result.get("partial")),
                    "status": result.get("status") or "failed",
                    "error": result.get("error") or "部分 Key 未同步"}
        except Exception as exc:
            message = self._sync_error(exc)
            self.log("修改后同步配额失败（%s）：%s"
                     % (type(exc).__name__, message), level="WARN")
            return {"gateway_synced": False, "status": "failed", "error": message}

    @staticmethod
    def _audit_sync_detail(notes, sync_result):
        if sync_result is None:
            return notes
        status = ("partial" if sync_result.get("partial")
                  else "success" if sync_result.get("gateway_synced") else "failed")
        payload = {"status": status,
                   "gateway_synced": bool(sync_result.get("gateway_synced")),
                   "error": sync_result.get("error") or "",
                   "message": notes}
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    # ------------------------------------------------------------ 管理操作
    def admin_update_invite_settings(self, actor, payload, ip=""):
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise PortalError("邀请奖励设置必须是对象", code="invalid_setting")
        payload = {name: value for name, value in payload.items()
                   if name not in ("step_up_challenge_id", "step_up_code")}
        allowed = {"invite_reward_enabled", "invite_reward_tokens", "invitee_reward_tokens",
                   "invite_reward_expire_days"}
        unknown = set(payload) - allowed
        if unknown:
            raise PortalError("未知邀请奖励设置：%s" % ", ".join(sorted(unknown)),
                              code="invalid_setting")
        if not payload:
            raise PortalError("没有需要更新的邀请奖励设置", code="invalid_setting")
        try:
            clean = runtime_settings.normalize_updates(self.cfg, payload)
        except runtime_settings.RuntimeSettingsError as exc:
            raise PortalError(str(exc), code="invalid_setting")
        with self._settings_lock:
            with self.store.transaction():
                for name, value in clean.items():
                    self.store.set_setting(runtime_settings.PREFIX + name,
                                           json.dumps(value, ensure_ascii=False))
                runtime_settings.apply_values(self.cfg, clean)
                _sync_invite_runtime(self.cfg)
                # 旧奖励模块只读该键；关闭开关时写入 0，避免绕过开关发奖。
                self.store.set_setting(
                    "invite_reward_tokens",
                    str(self.cfg["invite_reward_tokens"] if self.cfg["invite_reward_enabled"] else 0))
                self.store.set_setting(
                    "invitee_reward_tokens",
                    str(self.cfg["invitee_reward_tokens"] if self.cfg["invite_reward_enabled"] else 0))
                self.store.audit(
                    actor["id"], actor["email"], "admin_invite_settings",
                    target="invite_reward", ip=ip,
                    detail=json.dumps(clean, ensure_ascii=False, sort_keys=True))
        return {name: self.cfg[name] for name in sorted(clean)}

    def admin_adjust_user_bonus(self, actor, target_id, payload, idempotency_key, ip=""):
        self._require_admin(actor)
        idempotency_key = self._normalize_idempotency_key(idempotency_key)
        target = self.store.user_by_id(target_id)
        if not target:
            raise PortalError("用户不存在", status=404, code="not_found")
        if not isinstance(payload, dict):
            raise PortalError("赠送余额调整必须是对象", code="bad_bonus")
        reason = str(payload.get("reason") or "").strip()
        if not reason:
            raise PortalError("调整赠送余额必须填写原因", code="bonus_reason_required")
        if len(reason) > 200:
            raise PortalError("调整原因不能超过 200 字", code="bad_bonus_reason")
        raw_amount = payload.get("amount")
        if isinstance(raw_amount, bool) or isinstance(raw_amount, float):
            raise PortalError("调整数量必须是整数", code="bad_bonus_amount")
        try:
            amount = int(raw_amount)
        except (TypeError, ValueError, OverflowError):
            raise PortalError("调整数量必须是整数", code="bad_bonus_amount")
        if amount == 0 or abs(amount) > 10 ** 15:
            raise PortalError("调整数量超出允许范围", code="bad_bonus_amount")
        request = {"target_id": int(target_id), "amount": amount, "reason": reason}
        scope = "admin_user_bonus"
        # 与后台配额同步保持一致的外层锁顺序，避免持 SQLite 写锁等待同步锁。
        with self._key_lock, self._sync_lock:
            with self.store.transaction():
                acquired = self.store.reserve_idempotency_record(
                    actor["id"], scope, idempotency_key, self._key_request_hash(request), {})
                if not acquired:
                    cached = self._key_idempotency(actor, scope, idempotency_key, request)
                    if cached is not None and "__pending__" not in cached:
                        return cached
                    raise PortalError("同一请求正在处理中，请稍后重试", status=409,
                                      code="idempotency_pending")
                target = self.store.user_by_id(target_id)
                balance = int(target.get("bonus_tokens") or 0)
                new_balance = balance + amount
                if new_balance < 0:
                    raise PortalError("赠送余额不能小于 0", code="bad_bonus_amount")
                now = time.time()
                expire_days = invites.invite_settings(self.cfg, self.store).get("expire_days", 30)
                expires_at = (now + expire_days * 86400) if amount > 0 else None
                self.store.execute("UPDATE users SET bonus_tokens = ?, updated_at = ? WHERE id = ?",
                                   (new_balance, now, target_id))
                self.store.execute(
                    """INSERT INTO bonus_ledger(user_id, amount, balance_after, source, reference,
                                                note, created_at, expires_at)
                       VALUES(?,?,?,'admin',?,?,?,?)""",
                    (target_id, amount, new_balance,
                     "admin:%d:%s" % (actor["id"], idempotency_key), reason, now, expires_at))
                self.store.audit(
                    actor["id"], actor["email"], "admin_user_bonus", target=str(target_id), ip=ip,
                    detail=json.dumps({"amount": amount, "reason": reason,
                                       "balance_after": new_balance}, ensure_ascii=False))
                result = self.public_user(self.store.user_by_id(target_id))
            # 余额事务提交后再同步；同步锁允许同线程重入，无论同步是否抛错都
            # 在 finally 中写入幂等终态，避免同一请求重试时反复调整余额。
            try:
                result["sync"] = self._sync_after_change()
            finally:
                with self.store.transaction():
                    self.store.save_idempotency_record(
                        actor["id"], scope, idempotency_key,
                        self._key_request_hash(request), result)
            return result

    def admin_patch_user(self, actor, target_id, changes, ip=""):
        self._require_admin(actor)
        if not isinstance(changes, dict):
            raise PortalError("用户更新参数必须是对象", code="bad_request")
        with self.store.transaction():
            target = self.store.user_by_id(target_id)
            if not target:
                raise PortalError("用户不存在", status=404, code="not_found")
            fields, notes = {}, []
            if "status" in changes:
                status = str(changes["status"])
                if status not in ("active", "suspended"):
                    raise PortalError("status 只能是 active / suspended", code="bad_status")
                if target_id == actor["id"] and status == "suspended":
                    raise PortalError("不能停用自己", code="self_suspend")
                fields["status"] = status
                notes.append("状态=%s" % status)
            if "quota_monthly_tokens" in changes:
                quota = self._strict_int(
                    changes["quota_monthly_tokens"],
                    "额度必须是整数（内部毫积分单位，0 表示不限）", "bad_quota", 0, 10 ** 15)
                if quota == 0 and changes.get("confirm_unlimited") is not True:
                    raise PortalError("0 表示不限量，请传 confirm_unlimited=true 二次确认",
                                      status=409, code="unlimited_requires_confirm")
                fields["quota_monthly_tokens"] = quota
                notes.append("月额度=%d" % quota)
            if "plan" in changes:
                plan_id = plans.normalize_plan_id(changes["plan"])
                if plan_id not in plans.PLAN_ORDER:
                    raise PortalError("plan 只能是 free / plus / pro / ultra", code="bad_plan")
                plan = self.plan_config(plan_id)
                plan_changed = str(target.get("plan") or "free") != plan_id
                fields["plan"] = plan_id
                if plan_changed and "quota_monthly_tokens" not in changes:
                    fields["quota_monthly_tokens"] = int(plan["monthly_tokens"])
                if plan_changed and "concurrency_limit" not in changes:
                    fields["concurrency_limit"] = int(plan["concurrency_limit"])
                notes.append("档位=%s" % plan_id)
            if "concurrency_limit" in changes:
                concurrency = self._strict_int(
                    changes["concurrency_limit"], "并发限制必须是整数（0 表示不限）",
                    "bad_concurrency", 0, 1000)
                if concurrency == 0 and changes.get("confirm_unlimited") is not True:
                    raise PortalError("0 表示不限并发，请传 confirm_unlimited=true 二次确认",
                                      status=409, code="unlimited_requires_confirm")
                fields["concurrency_limit"] = concurrency
                notes.append("并发=%d" % concurrency)
            if "role" in changes:
                role = str(changes["role"])
                if role not in ("admin", "user"):
                    raise PortalError("role 只能是 admin / user", code="bad_role")
                if target["role"] == "admin" and role == "user":
                    if self.store.count_admins() <= 1:
                        raise PortalError("至少要保留一个管理员", code="last_admin")
                if target_id == actor["id"] and role != "admin":
                    raise PortalError("不能撤销自己的管理员权限", code="self_demote")
                fields["role"] = role
                notes.append("角色=%s" % role)
            if "note" in changes:
                fields["note"] = str(changes["note"] or "")[:200]
                notes.append("备注已更新")
            # 与支付交付共用 BEGIN IMMEDIATE 写锁；已到期但未清理的 active 周期也拒绝冲突。
            period = self.store.one(
                """SELECT * FROM user_plan_periods
                   WHERE user_id=? AND status='active' ORDER BY id DESC LIMIT 1""",
                (target_id,))
            if period is not None:
                plan_conflict = "plan" in fields and fields["plan"] != period["plan_id"]
                quota_conflict = ("quota_monthly_tokens" in fields and
                                  fields["quota_monthly_tokens"] != int(period["quota_tokens"]))
                if plan_conflict or quota_conflict:
                    raise PortalError("活跃付费周期不能由人工直接改套餐或额度，请先处理支付周期",
                                      status=409, code="paid_period_conflict")
            if fields:
                self.store.update_user(target_id, **fields)
                if period is None and "quota_monthly_tokens" in fields:
                    entitlements.update_free_quota_period(
                        self.store, target_id, fields["quota_monthly_tokens"])
            if fields.get("status") and fields["status"] != "active":
                self.store.delete_user_sessions(target_id)
        sync_result = None
        if any(name in fields for name in
               ("status", "quota_monthly_tokens", "role", "plan", "concurrency_limit")):
            sync_result = self._sync_after_change()
        self.store.audit(actor["id"], actor["email"], "admin_patch_user",
                         target=str(target_id), ip=ip,
                         detail=self._audit_sync_detail("；".join(notes), sync_result))
        result = self.public_user(self.store.user_by_id(target_id))
        if sync_result is not None:
            result["sync"] = sync_result
        return result

    def admin_reset_password(self, actor, target_id, ip=""):
        self._require_admin(actor)
        target = self.store.user_by_id(target_id)
        if not target:
            raise PortalError("用户不存在", status=404, code="not_found")
        temp = security.new_token(9)
        self.store.update_user(target_id, password_hash=security.hash_password(temp),
                               must_change_password=1)
        self.store.delete_user_sessions(target_id)
        self.store.audit(actor["id"], actor["email"], "admin_reset_password",
                         target=str(target_id), ip=ip, detail="密码已重置为临时密码")
        self._notify_security(target, "password_changed")
        return {"temp_password": temp}

    def admin_rotate_key(self, actor, target_id, ip=""):
        self._require_admin(actor)
        target = self.store.user_by_id(target_id)
        if not target:
            raise PortalError("用户不存在", status=404, code="not_found")
        secret = self.provision_key(target)
        self.store.audit(actor["id"], actor["email"], "admin_rotate_key",
                         target=str(target_id), ip=ip, detail="管理员重置用户 Key")
        return {"api_key": secret}

    def admin_plans(self):
        return {"plans": self.store.plans(), "weight_policy": self.weight_policy()}

    def admin_update_plan(self, actor, plan_id, changes, ip="", idempotency_key=None):
        self._require_admin(actor)
        plan_id = str(plan_id or "").strip().lower()
        if plan_id == "ultimate":
            plan_id = "ultra"
        if plan_id not in plans.PLAN_ORDER or not self.store.plan(plan_id):
            raise PortalError("套餐不存在", status=404, code="not_found")
        if not isinstance(changes, dict):
            raise PortalError("套餐配置必须是对象", code="bad_plan")
        fields = {}
        for name in ("monthly_tokens", "daily_tokens", "concurrency_limit"):
            if name in changes:
                fields[name] = self._strict_int(
                    changes[name], "%s 必须是 0–10^15 的整数" % name,
                    "bad_plan", 0, 10 ** 15)
        if "enabled" in changes:
            if not isinstance(changes["enabled"], bool):
                raise PortalError("enabled 必须是布尔值", code="bad_plan")
            fields["enabled"] = 1 if changes["enabled"] else 0
        if "name" in changes:
            fields["name"] = str(changes["name"] or "")[:40]
        if "pool_id" in changes:
            pool_id = changes["pool_id"]
            if pool_id in (None, ""):
                fields["pool_id"] = None
            else:
                fields["pool_id"] = self._pool_int(pool_id, "池 ID", 1, 2 ** 31 - 1)
                if self.store.pool(fields["pool_id"]) is None:
                    raise PortalError("负载池不存在", status=404, code="pool_not_found")
        if not fields:
            raise PortalError("没有可更新的字段", code="no_changes")
        if "pool_id" in fields:
            request = {"plan_id": plan_id, "fields": fields}

            def operation():
                return {"response": dict(self.store.plan(plan_id))}

            def apply(result):
                self.store.set_plan(plan_id, **fields)
                result["response"].clear()
                result["response"].update(self.store.plan(plan_id))

            def after_commit(response):
                response["sync"] = self._sync_pool_keys_or_raise()

            return self._run_channel_write(actor, "plan_pool:%s" % plan_id, idempotency_key,
                                           request, ip, "plan_pool", operation, apply, after_commit)
        self.store.set_plan(plan_id, **fields)
        sync_result = self._sync_after_change()
        self.store.audit(actor["id"], actor["email"], "admin_update_plan",
                         target=plan_id, ip=ip,
                         detail=self._audit_sync_detail(str(fields), sync_result))
        result = self.store.plan(plan_id)
        result["sync"] = sync_result
        return result

    def admin_update_weight_policy(self, actor, changes, ip=""):
        self._require_admin(actor)
        if not isinstance(changes, dict):
            raise PortalError("权重策略必须是对象", code="bad_weight_policy")
        changes = {name: value for name, value in changes.items()
                   if name not in CHANNEL_REQUEST_CONTROL_FIELDS}
        allowed = {"peak_weekdays", "peak_hours", "pressure_multiplier",
                   "default_peak_multiplier"}
        unknown = set(changes) - allowed
        if unknown:
            raise PortalError("未知权重字段：%s" % ", ".join(sorted(unknown)),
                              code="bad_weight_policy")
        current = self.weight_policy()
        current.update(changes)
        try:
            clean = plans.normalize_policy(current)
        except (TypeError, ValueError):
            raise PortalError("权重策略格式不正确", code="bad_weight_policy")
        self.store.set_setting("weight_policy", clean)
        self.store.audit(actor["id"], actor["email"], "admin_update_weight_policy",
                         target="weight_policy", ip=ip, detail=str(clean))
        return clean

    def admin_models(self):
        items = self.store.models(only_visible=False)
        return items

    @staticmethod
    def _positive_weight(value, name, maximum):
        if isinstance(value, bool):
            raise PortalError("%s 必须是数字" % name, code="bad_weight")
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            raise PortalError("%s 必须是数字" % name, code="bad_weight")
        if not math.isfinite(number) or number <= 0 or number > maximum:
            raise PortalError("%s 必须是 0 到 %s 之间的有限正数" % (name, maximum),
                              code="bad_weight")
        return number

    def admin_patch_model(self, actor, model_id, changes, ip=""):
        self._require_admin(actor)
        if not isinstance(changes, dict):
            raise PortalError("模型更新参数必须是对象", code="bad_request")
        model = self.store.model(model_id)
        if not model:
            raise PortalError("模型不存在", status=404, code="not_found")
        fields = {}
        if "visible" in changes:
            if not isinstance(changes["visible"], bool):
                raise PortalError("visible 必须是布尔值", code="bad_visible")
            fields["visible"] = 1 if changes["visible"] else 0
        if "sort" in changes:
            fields["sort"] = self._strict_int(changes["sort"], "排序必须是整数", "bad_sort")
        if "tier" in changes:
            tier = plans.normalize_plan_id(changes["tier"])
            if tier not in plans.PLAN_ORDER:
                raise PortalError("tier 只能是 free / plus / pro / ultra", code="bad_tier")
            fields["tier"] = tier
        for name, maximum in (("weight", 1000.0), ("peak_multiplier", 10.0)):
            if name in changes:
                fields[name] = self._positive_weight(changes[name], name, maximum)
        if not fields:
            raise PortalError("没有可更新的字段", code="no_changes")
        self.store.set_model(model_id, **fields)
        sync_result = self._sync_after_change()
        self.store.audit(actor["id"], actor["email"], "admin_patch_model",
                         target=model_id, ip=ip,
                         detail=self._audit_sync_detail(str(fields), sync_result))
        result = self.store.model(model_id)
        result["sync"] = sync_result
        return result

    def admin_bulk_model_weights(self, actor, model_ids, changes, ip=""):
        self._require_admin(actor)
        if not isinstance(model_ids, list):
            raise PortalError("model_ids 必须是 JSON 数组", code="bad_models")
        ids = [str(item) for item in model_ids if str(item)]
        if not ids or len(ids) != len(set(ids)):
            raise PortalError("model_ids 必须是非空且不重复的 JSON 数组", code="bad_models")
        fields = {}
        for name, maximum in (("weight", 1000.0), ("peak_multiplier", 10.0)):
            if name in changes:
                fields[name] = self._positive_weight(changes[name], name, maximum)
        if not fields:
            raise PortalError("没有可更新的权重字段", code="no_changes")
        existing = {row["id"] for row in self.store.query(
            "SELECT id FROM models WHERE id IN (%s)" % ",".join("?" for _ in ids), tuple(ids))}
        if existing != set(ids):
            raise PortalError("部分模型不存在", status=404, code="not_found")
        with self.store.transaction():
            for model_id in ids:
                self.store.set_model(model_id, **fields)
        sync_result = self._sync_after_change()
        self.store.audit(actor["id"], actor["email"], "admin_models_bulk_weights",
                         target="models", ip=ip,
                         detail=self._audit_sync_detail(
                             json.dumps({"model_ids": ids, "fields": fields},
                                        ensure_ascii=False, sort_keys=True), sync_result))
        return {"updated": len(ids), "model_ids": ids, "fields": fields, "sync": sync_result}

    def admin_bulk_models(self, actor, payload, ip=""):
        """按所选或全部模型统一更新权重/倍率/档位/可见性。

        留空字段保持不变；全部字段先校验再单事务更新，最后统一触发一次
        Key/配额同步并写审计。``scope=selected`` 时要求明确且全量存在的
        ``model_ids``；``scope=all`` 作用于当前可用模型。
        """
        self._require_admin(actor)
        if not isinstance(payload, dict):
            raise PortalError("批量设置参数必须是对象", code="bad_request")
        allowed = {"model_ids", "scope", "weight", "peak_multiplier", "tier", "visible"}
        unknown = set(payload) - allowed
        if unknown:
            raise PortalError("不支持字段：%s" % ", ".join(sorted(unknown)), code="bad_request")
        fields = {}
        for name, maximum in (("weight", 1000.0), ("peak_multiplier", 10.0)):
            value = payload.get(name)
            if value not in (None, ""):
                fields[name] = self._positive_weight(value, name, maximum)
        tier_value = payload.get("tier")
        if tier_value not in (None, ""):
            tier = plans.normalize_plan_id(tier_value)
            if tier not in plans.PLAN_ORDER:
                raise PortalError("tier 只能是 free / plus / pro / ultra", code="bad_tier")
            fields["tier"] = tier
        visible_value = payload.get("visible")
        if visible_value not in (None, ""):
            if not isinstance(visible_value, bool):
                raise PortalError("visible 必须是布尔值", code="bad_visible")
            fields["visible"] = 1 if visible_value else 0
        if not fields:
            raise PortalError("没有可更新的字段", code="no_changes")
        scope = str(payload.get("scope") or
                    ("selected" if "model_ids" in payload else "all")).strip().lower()
        if scope not in ("selected", "all"):
            raise PortalError("scope 只能是 selected 或 all", code="bad_scope")
        if scope == "selected":
            model_ids = payload.get("model_ids")
            if not isinstance(model_ids, list):
                raise PortalError("model_ids 必须是 JSON 数组", code="bad_models")
            ids = [str(item) for item in model_ids if str(item)]
            if not ids or len(ids) != len(set(ids)):
                raise PortalError("model_ids 必须是非空且不重复的 JSON 数组", code="bad_models")
            existing = {row["id"] for row in self.store.query(
                "SELECT id FROM models WHERE id IN (%s)" % ",".join("?" for _ in ids), tuple(ids))}
            if existing != set(ids):
                raise PortalError("部分模型不存在", status=404, code="not_found")
            target_ids = ids
        else:
            target_ids = [row["id"] for row in self.store.query(
                "SELECT id FROM models WHERE available=1")]
        with self.store.transaction():
            for model_id in target_ids:
                self.store.set_model(model_id, **fields)
        sync_result = self._sync_after_change()
        detail = {
            "scope": scope,
            "model_ids": target_ids if scope == "selected" else "all",
            "fields": fields,
        }
        self.store.audit(actor["id"], actor["email"], "admin_models_bulk",
                         target="models", ip=ip,
                         detail=self._audit_sync_detail(
                             json.dumps(detail, ensure_ascii=False, sort_keys=True),
                             sync_result))
        return {"updated": len(target_ids),
                "model_ids": target_ids if scope == "selected" else [],
                "scope": scope, "fields": fields, "sync": sync_result}

    def admin_gateways(self):
        rows = gateway_management.list_gateways(self.store)
        for row in rows:
            if row.get("last_error"):
                row["last_error"] = self._redact_gateway_error(row["last_error"])
        return {"gateways": rows}

    def admin_unmanaged_keys(self):
        """只读对账：列出网关上存在但不属于门户托管范围的 API Key。"""
        managed = set()
        for row in self.store.query("SELECT key_id FROM users WHERE key_id IS NOT NULL AND key_id <> ''"):
            managed.add(str(row["key_id"]))
        for row in self.store.query("SELECT gateway_key_id FROM api_keys"):
            managed.add(str(row["gateway_key_id"]))
        for row in self.store.query(
                "SELECT v FROM settings WHERE k LIKE 'gateway_state:%:service_key_id' "
                "OR k = 'gateway_service_key_id'"):
            if row["v"]:
                managed.add(str(row["v"]))
        targets, errors = self._gateway_targets()
        result = {"gateways": [], "unmanaged": [], "errors": list(errors)}
        for row, client in targets:
            try:
                keys = client.list_keys()
            except Exception as exc:
                result["errors"].append({"gateway_id": row.get("id"),
                                         "name": row.get("name", ""),
                                         "error": self._sync_error(exc)})
                continue
            unmanaged = []
            for entry in keys:
                key_id = str(entry.get("id") or "")
                if not key_id or key_id in managed:
                    continue
                models = entry.get("models")
                unmanaged.append({
                    "gateway_id": row.get("id"), "gateway_name": row.get("name", ""),
                    "id": key_id, "name": str(entry.get("name") or "")[:80],
                    "enabled": bool(entry.get("enabled")),
                    "daily_token_limit": entry.get("daily_token_limit"),
                    "concurrency_limit": entry.get("concurrency_limit"),
                    "models": len(models) if isinstance(models, list) else None,
                })
            result["gateways"].append({"id": row.get("id"), "name": row.get("name", ""),
                                       "ok": True, "keys": len(keys),
                                       "unmanaged": len(unmanaged)})
            result["unmanaged"].extend(unmanaged)
        return result

    def _gateway_admin_write(self, actor, action, gateway_id, ip, operation):
        self._channel_actor(actor)
        try:
            result = operation()
        except ValueError as exc:
            raise PortalError(str(exc), code="invalid_gateway") from exc
        safe_result = dict(result)
        for key in ("error", "panel_error", "last_error"):
            if safe_result.get(key):
                safe_result[key] = self._redact_gateway_error(safe_result[key])
        self.store.audit(actor["id"], actor["email"], action,
                         target=str(gateway_id or ""), ip=ip,
                         detail=json.dumps(safe_result, ensure_ascii=False, sort_keys=True))
        return safe_result

    def admin_create_gateway(self, actor, payload, ip=""):
        with self._settings_lock:
            result = self._gateway_admin_write(
                actor, "admin_gateway_create", None, ip,
                lambda: gateway_management.create_gateway(self.store, payload, cfg=self.cfg))
            self._ensure_gateway_generation(result["id"])
            return result

    def _ensure_gateway_generation(self, gateway_id):
        key = "gateway_key_generation:%s" % gateway_id
        if self.store.setting(key) is None:
            self.store.set_setting(
                key, self.store.setting("portal_key_generation", "0") or "0")

    def admin_update_gateway(self, actor, gateway_id, payload, ip=""):
        with self._settings_lock:
            previous = self.store.gateway(gateway_id)
            if (previous and not previous.get("enabled") and payload.get("enabled") is True
                    and self.store.setting("gateway_key_generation:%s" % gateway_id) is None):
                raise PortalError("旧网关缺少凭据版本，请先完成 Key 同步后再启用", code="invalid_gateway")
            # 非默认网关没有常驻单例，但仍需用旧 realm 构造客户端再热重载，
            # 让 GatewayClient 把 previous_realm 写入该网关自己的命名空间。
            realm_client = (self.gateway_registry.client(previous)
                            if previous and "realm" in payload else None)
            result = self._gateway_admin_write(
                actor, "admin_gateway_update", gateway_id, ip,
                lambda: gateway_management.update_gateway(
                    self.store, gateway_id, payload, cfg=self.cfg))
            current = self.store.gateway(gateway_id)
            if (realm_client is not None and current is not None and
                    str(previous.get("realm") or "") != str(current.get("realm") or "")):
                refreshed_cfg = copy.deepcopy(self.cfg)
                refreshed_cfg["gateway"].update({
                    "base_url": current.get("base_url") or "",
                    "panel_password": current.get("panel_password") or "",
                    "realm": current.get("realm") or "",
                    "verify_tls": gateway_admin.gateway_verify_tls(current),
                })
                realm_client.reload_config(refreshed_cfg)
            if (previous and previous.get("base_url") == self.cfg["gateway"]["base_url"]
                    and any(field in payload for field in
                            ("base_url", "public_base_url", "panel_password", "realm", "verify_tls"))):
                self._sync_default_gateway_runtime(current)
            return result

    def _sync_default_gateway_runtime(self, row):
        """网关管理修改默认连接后同步内存、运行时设置与兼容单例。"""
        updates = {field: row.get(field) or "" for field in
                   ("base_url", "public_base_url", "panel_password", "realm")}
        updates["verify_tls"] = gateway_admin.gateway_verify_tls(row)
        with self.store.transaction():
            for field in ("base_url", "panel_password", "realm"):
                self.store.set_setting(runtime_settings.PREFIX + "gateway." + field,
                                       json.dumps(updates[field], ensure_ascii=False))
            self.store.set_setting("gateway_service_key", "")
        self.cfg["gateway"].update(updates)
        self.gateway.reload_config(self.cfg)

    def admin_delete_gateway(self, actor, gateway_id, ip=""):
        with self._settings_lock:
            return self._gateway_admin_write(
                actor, "admin_gateway_delete", gateway_id, ip,
                lambda: gateway_management.delete_gateway(
                    self.store, gateway_id, cfg=self.cfg, log=self.log))

    def admin_test_gateway(self, actor, gateway_id, ip=""):
        with self._settings_lock:
            return self._gateway_admin_write(
                actor, "admin_gateway_test", gateway_id, ip,
                lambda: gateway_management.test_gateway(
                    self.store, self.cfg, gateway_id, log=self.log))

    def admin_settings(self):
        cfg = self.cfg
        runtime = runtime_settings.public_values(self.cfg)
        runtime.update({name: cfg.get(name, config.DEFAULTS[name])
                        for name in SITE_SETTINGS})
        # 关闭邀请奖励时配置层会把奖励额度归零；后台表单仍需展示默认 300/200/30 天，
        # 已配置过的非零额度保留原值，避免管理员误以为奖励数值被清空。
        growth_defaults = config.DEFAULTS["growth"]
        if not cfg.get("invite_reward_enabled"):
            for key in ("invite_reward_tokens", "invitee_reward_tokens"):
                try:
                    current = int(runtime.get(key) or 0)
                except (TypeError, ValueError):
                    current = 0
                if current <= 0:
                    runtime[key] = growth_defaults[key]
        try:
            days = int(runtime.get("invite_reward_expire_days") or 0)
        except (TypeError, ValueError):
            days = 0
        if days <= 0:
            runtime["invite_reward_expire_days"] = growth_defaults["invite_reward_expire_days"]
        return {
            "registration_enabled": cfg["registration"]["enabled"],
            "default_monthly_tokens": cfg["registration"]["default_monthly_tokens"],
            "max_accounts_per_ip": cfg["registration"]["max_accounts_per_ip"],
            "max_accounts_per_fp": cfg["registration"]["max_accounts_per_fp"],
            "quota_enforce": cfg["quota"]["enforce"],
            "enforce_model_visibility": cfg["models"]["enforce_visibility"],
            "new_models_visible": bool(cfg["models"].get("new_models_visible")),
            "new_models_tier": str(cfg["models"].get("new_models_tier") or "free"),
            "plans": self.store.plans(),
            "weight_policy": self.weight_policy(),
            "usage_source": cfg["usage"]["source"],
            "gateway_base_url": cfg["gateway"]["base_url"],
            "gateways": gateway_management.list_gateways(self.store),
            "public_gateway_path": cfg["public_gateway_path"],
            "mail_backend": cfg["smtp"]["backend"],
            "gateway_password_set": bool(cfg["gateway"]["panel_password"]),
            "runtime": runtime,
        }

    def admin_update_settings(self, actor, updates, ip=""):
        self._require_admin(actor)
        # 设置提交、realm 状态记录、客户端重载和服务 Key 同步必须作为一个
        # 串行操作，否则并发保存后 cfg、DB 和网关 Key 可能分叉。
        with self._settings_lock:
            return self._admin_update_settings_locked(actor, updates, ip)

    def _admin_update_settings_locked(self, actor, updates, ip=""):
        old_base = str(self.cfg["gateway"]["base_url"])
        old_realm = str(self.cfg["gateway"].get("realm") or "")
        try:
            if not isinstance(updates, dict):
                raise runtime_settings.RuntimeSettingsError("设置必须是对象")
            updates = {name: value for name, value in updates.items()
                       if name not in CHANNEL_REQUEST_CONTROL_FIELDS}
            if "gateway.base_url" in updates:
                raise runtime_settings.RuntimeSettingsError("请通过网关管理修改默认网关地址")
            if any(name in updates for name in ("invite_reward_enabled", "invite_reward_tokens",
                                                "invitee_reward_tokens")):
                raise runtime_settings.RuntimeSettingsError("邀请奖励设置必须使用专用接口")
            site_updates = {name: value for name, value in updates.items()
                            if name in SITE_SETTINGS}
            runtime_updates = {name: value for name, value in updates.items()
                               if name not in SITE_SETTINGS}
            clean_site = {name: _validate_site_setting(name, value)
                          for name, value in site_updates.items()}
            clean = runtime_settings.normalize_updates(self.cfg, runtime_updates)
            candidate = copy.deepcopy(self.cfg)
            runtime_settings.apply_values(candidate, clean)
            if "gateway.base_url" in clean:
                candidate["gateway"]["base_url"] = clean["gateway.base_url"]
            gateway_updates = {}
            for field in ("base_url", "panel_password", "realm"):
                if "gateway." + field in clean:
                    gateway_updates[field] = clean["gateway." + field]
            default_row = None
            if gateway_updates:
                for row in self.store.list_gateways():
                    # 更新地址时只能按旧地址定位默认网关；新地址可能已被其他网关占用。
                    if row["base_url"] == old_base:
                        default_row = row
                        break
                if default_row is None:
                    raise runtime_settings.RuntimeSettingsError("默认网关不存在，请先创建网关")
                default_row = self.store.gateway(default_row["id"])
            if any(key in clean for key in ("gateway.base_url", "gateway.panel_password")):
                candidate = copy.deepcopy(self.cfg)
                runtime_settings.apply_values(candidate, clean)
                GatewayClient(candidate, self.store, log=self.log).list_keys()
            if not gateway_updates and not clean_site:
                # 非网关设置沿用运行时模块的锁与提交语义。
                changed = runtime_settings.update(self.cfg, self.store, updates, clean=clean)
            else:
                # 网关设置与默认网关行在同一事务提交；失败时内存与单例不变。
                try:
                    with runtime_settings._UPDATE_LOCK:
                        with self.store.transaction():
                            for name, value in clean_site.items():
                                self.store.set_setting(runtime_settings.PREFIX + name,
                                                       json.dumps(value, ensure_ascii=False))
                            for name, value in clean.items():
                                self.store.set_setting(runtime_settings.PREFIX + name,
                                                       json.dumps(value, ensure_ascii=False))
                            if clean.get("gateway.base_url") not in (None, old_base):
                                self.store.set_setting("gateway_service_key", "")
                            if "gateway.realm" in clean and clean["gateway.realm"] != old_realm:
                                self.store.set_setting("gateway_previous_realm", old_realm)
                            if gateway_updates:
                                self.store.execute(
                                    """UPDATE gateways SET base_url=?, panel_password=?, realm=?, updated_at=?
                                       WHERE id=?""",
                                    (gateway_updates.get("base_url", default_row["base_url"]),
                                     gateway_updates.get("panel_password", default_row.get("panel_password") or ""),
                                     gateway_updates.get("realm", default_row["realm"]),
                                     time.time(), default_row["id"]))
                except sqlite3.IntegrityError as exc:
                    raise runtime_settings.RuntimeSettingsError("网关地址已存在") from exc
                runtime_settings.apply_values(self.cfg, clean)
                self.cfg.update(clean_site)
                changed = dict(clean)
                changed.update(clean_site)
        except runtime_settings.RuntimeSettingsError as exc:
            raise PortalError(str(exc), code="invalid_setting")
        except GatewayError as exc:
            raise PortalError("网关连接验证失败，设置未保存：%s" % self._sync_error(exc),
                              code="gateway_validation_failed")
        self.gateway.reload_config(self.cfg)
        if changed.get("gateway.realm") not in (None, old_realm):
            try:
                self.gateway.service_key()
            except GatewayError as exc:
                self.log("realm 变更后服务 Key 同步失败：%s" % self._sync_error(exc), level="WARN")
        audit_detail = {"changed": sorted(changed)}
        if any(name in changed for name in
               ("smtp.backend", "smtp.host", "smtp.from_address", "smtp.tls",
                "smtp.username", "smtp.from_name")):
            smtp = self.cfg.get("smtp") or {}
            audit_detail["smtp"] = {
                "backend": str(smtp.get("backend") or ""),
                "host": str(smtp.get("host") or ""),
                "from_address": str(smtp.get("from_address") or ""),
                "tls": str(smtp.get("tls") or ""),
            }
        if "gateway.realm" in changed:
            audit_detail["gateway_realm"] = {
                "from": old_realm, "to": str(self.cfg["gateway"].get("realm") or "")}
        self.store.audit(actor["id"], actor["email"], "admin_update_settings",
                         target="runtime", ip=ip,
                         detail=json.dumps(audit_detail, ensure_ascii=False,
                                           sort_keys=True))
        return changed

    def admin_set_all_models(self, actor, visible=None, tier=None, ip=""):
        self._require_admin(actor)
        if visible is not None and not isinstance(visible, bool):
            raise PortalError("visible 必须是布尔值", code="bad_visible")
        if visible is None and tier is None:
            raise PortalError("没有可更新的字段", code="no_changes")
        sets, args, notes = [], [], []
        if visible is not None:
            sets.append("visible = ?")
            args.append(1 if visible else 0)
            notes.append("全部开放" if visible else "全部隐藏")
        if tier is not None:
            tier = plans.normalize_plan_id(tier)
            if tier not in plans.PLAN_ORDER:
                raise PortalError("tier 只能是 free / plus / pro / ultra", code="bad_tier")
            sets.append("tier = ?")
            args.append(tier)
            notes.append("全部设为%s" % tier)
        cur = self.store.execute(
            "UPDATE models SET %s WHERE available = 1" % ", ".join(sets), tuple(args))
        sync_result = self._sync_after_change()
        self.store.audit(actor["id"], actor["email"], "admin_models_bulk",
                         target="models", ip=ip,
                         detail=self._audit_sync_detail("；".join(notes), sync_result))
        return {"updated": max(0, cur.rowcount), "visible": visible,
                "tier": tier, "sync": sync_result}

    def ops(self):
        """聚合真实控制面状态；任一探测失败只降级对应模块。"""
        checked_at = time.time()
        database = {"ok": False, "status": "error", "error": ""}
        try:
            row = self.store.one("PRAGMA quick_check(1)")
            message = str(row["quick_check"] if row is not None else "").lower()
            database["ok"] = message == "ok"
            database["status"] = "ok" if database["ok"] else "error"
            if not database["ok"]:
                database["error"] = "SQLite 完整性检查未通过"
        except Exception as exc:
            database["error"] = self._sync_error(exc)

        gateway = {"ok": False, "error": "", "checked_at": checked_at}
        try:
            health = self.health()
            gateway.update(health.get("gateway") or {})
            gateway["gateways"] = health.get("gateways") or []
            gateway.update(health.get("gateway_summary") or {})
        except Exception as exc:
            gateway["error"] = self._sync_error(exc)

        smtp = self.cfg.get("smtp") or {}
        backend = str(smtp.get("backend") or "")
        host = str(smtp.get("host") or "").strip()
        sender = str(smtp.get("from_address") or "").strip()
        configured = bool(host or sender) if backend == "smtp" else backend in ("console", "file")
        smtp_status = {"ok": configured, "backend": backend,
                       "status": "configured" if configured else "disabled",
                       "error": "" if configured else "邮件后端未配置",
                       "note": "仅反映配置状态，未发送测试邮件"}

        sync = {}
        for name in ("models", "usage", "quota"):
            try:
                raw = self.store.setting_json(name + "_sync", {}) or {}
                if not isinstance(raw, dict):
                    raw = {}
                sync[name] = dict(raw)
                sync[name].setdefault("last_success_at", None)
                sync[name].setdefault("last_failure_at", None)
                sync[name].setdefault("duration_ms", None)
                sync[name].setdefault("rows", 0)
                sync[name].setdefault("error", "")
            except Exception as exc:
                sync[name] = {"ok": False, "error": self._sync_error(exc),
                              "last_success_at": None, "last_failure_at": None,
                              "duration_ms": None, "rows": 0}
        metrics = {"schema_version": None, "backups": {"count": 0, "latest_at": None},
                   "last_restore": None, "api_keys_missing_digest": None,
                   "usage_write_failures": 0, "usage_missing": 0,
                   "usage_last_error": "", "usage_last_failure_at": None}
        try:
            import wbportal.store as store_module
            metrics["schema_version"] = int(getattr(store_module, "SCHEMA_VERSION", 0))
        except Exception:
            pass
        try:
            backup_row = self.store.one(
                "SELECT COUNT(*) AS total, MAX(created_at) AS latest FROM backups "
                "WHERE status='completed'")
            if backup_row is not None:
                metrics["backups"] = {"count": int(backup_row["total"] or 0),
                                      "latest_at": backup_row["latest"]}
            restore_row = self.store.one(
                "SELECT action, at, detail FROM audit WHERE action IN "
                "('backup_restore','backup_restore_failed') ORDER BY id DESC LIMIT 1")
            if restore_row is not None:
                status_value = "failed" if restore_row["action"].endswith("failed") else "restored"
                detail = restore_row["detail"]
                try:
                    parsed = json.loads(detail) if detail else {}
                except (TypeError, ValueError):
                    parsed = {}
                if isinstance(parsed, dict) and parsed.get("status"):
                    status_value = str(parsed.get("status"))
                metrics["last_restore"] = {"at": restore_row["at"], "status": status_value,
                                           "action": restore_row["action"]}
        except Exception:
            pass
        try:
            metrics["api_keys_missing_digest"] = len(self.store.api_keys_missing_digest())
        except Exception:
            metrics["api_keys_missing_digest"] = None
        try:
            usage_metrics = self.store.setting_json("portal_usage_metrics", {}) or {}
            if isinstance(usage_metrics, dict):
                metrics["usage_write_failures"] = int(usage_metrics.get("write_failures") or 0)
                metrics["usage_missing"] = int(usage_metrics.get("usage_missing") or 0)
                metrics["usage_last_error"] = str(usage_metrics.get("last_error") or "")[:120]
                metrics["usage_last_failure_at"] = usage_metrics.get("last_failure_at")
        except Exception:
            pass
        return {"checked_at": checked_at, "database": database,
                "gateway": gateway, "smtp": smtp_status, "sync": sync,
                "metrics": metrics}

    @staticmethod
    def _audit_result_sql():
        detail = "coalesce(detail, '')"
        action_failed = ("(lower(action) LIKE '%failed%' OR lower(action) LIKE '%blocked%' "
                         "OR lower(action) LIKE '%error%' OR lower(action) LIKE '%denied%')")
        # 只解析合法 JSON 的 status 字段，兼容空格与字段顺序；自由文本
        # 不再用于派生结果，避免错误消息中的 status=partial 被误分类。
        structured_status = ("CASE WHEN json_valid(%s) "
                             "THEN json_extract(%s, '$.status') END" % (detail, detail))
        partial = "%s = 'partial'" % structured_status
        failed = "(%s OR %s = 'failed')" % (action_failed, structured_status)
        return "CASE WHEN %s THEN 'partial' WHEN %s THEN 'failed' ELSE 'success' END" % (
            partial, failed)

    def _redact_audit_detail(self, detail):
        try:
            value = json.loads(detail)
        except (TypeError, ValueError):
            return detail
        def clean(item):
            if isinstance(item, dict):
                return {key: (self._redact_gateway_error(value) if key in
                              ("error", "panel_error", "last_error") and isinstance(value, str)
                              else clean(value)) for key, value in item.items()}
            if isinstance(item, list):
                return [clean(value) for value in item]
            return item
        return json.dumps(clean(value), ensure_ascii=False)

    def admin_audit(self, page=1, page_size=100, action="", user="", ip="",
                    result="", time_from=None, time_to=None):
        where, args = [], []
        if action:
            where.append("action = ?")
            args.append(action)
        if user:
            where.append("(lower(actor_email) LIKE ? OR CAST(actor_id AS TEXT) = ?)")
            args.extend(["%" + user.lower() + "%", user])
        if ip:
            where.append("ip = ?")
            args.append(ip)
        if time_from is not None:
            where.append("at >= ?")
            args.append(float(time_from))
        if time_to is not None:
            where.append("at <= ?")
            args.append(float(time_to))
        result_sql = self._audit_result_sql()
        if result == "failure":
            result = "failed"
        if result in ("failed", "partial", "success"):
            where.append(result_sql + " = ?")
            args.append(result)
        clause = " WHERE " + " AND ".join(where) if where else ""
        total = int(self.store.value("SELECT COUNT(*) FROM audit" + clause, tuple(args), 0))
        rows = self.store.query(
            "SELECT *, " + result_sql + " AS result "
            "FROM audit" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
            tuple(args + [int(page_size), (int(page) - 1) * int(page_size)]))
        public_rows = []
        for row in rows:
            item = dict(row)
            if item.get("detail"):
                item["detail"] = self._redact_audit_detail(item["detail"])
            public_rows.append(item)
        return {"rows": public_rows, "total": total, "page": int(page),
                "pages": max(1, (total + int(page_size) - 1) // int(page_size)),
                "page_size": int(page_size)}

    def health(self):
        usage_sync = self.store.setting_json("usage_ingest", {}) or {}
        usage_sync = dict(usage_sync) if isinstance(usage_sync, dict) else {}
        usage_sync.update(self._usage_ledger())
        out = {"gateway": {"ok": False, "error": "", "version": ""},
               "sync": {
                   "models": self.store.setting_json("models_sync", {}),
                   "usage": usage_sync,
                   "quota": self.store.setting_json("quota_sync", {}),
               },
               "usage_source": self.cfg["usage"]["source"],
               "usage_dir": self.cfg["usage"]["usage_dir"]}
        rows, targets = [], []
        public_rows = {row["id"]: row for row in gateway_management.list_gateways(self.store)
                       if row.get("enabled")}
        for gateway_row in public_rows.values():
            health = {"id": gateway_row["id"], "name": gateway_row["name"],
                      "ok": False, "error": "", "version": "", "panel_ok": False}
            try:
                client = self.gateway_registry.client(gateway_row)
                payload = client.health()
                health.update({"ok": True, "version": str(payload.get("version") or ""),
                               "accounts": payload.get("accounts")})
                for name in ("realm", "accounts_ready", "accounts_ready_current_realm",
                             "crypto_ok", "crypto_error", "outbound_tls"):
                    if name in payload:
                        health[name] = payload.get(name)
                health["panel_ok"] = True
                try:
                    health["panel_ok"] = bool(client.list_keys() is not None)
                except Exception as exc:
                    health["panel_ok"] = False
                    health["panel_error"] = self._sync_error(exc)
                health["ok"] = bool(health["panel_ok"])
                if not health["ok"]:
                    health["error"] = health.get("panel_error") or "网关面板不可用"
                self.store.update_gateway_health(gateway_row["id"], ok=health["ok"],
                                                 error=health["error"])
            except Exception as exc:
                health["error"] = self._sync_error(exc)
                self.store.update_gateway_health(gateway_row["id"], ok=False,
                                                 error=health["error"])
            rows.append(health)
        summary = gateway_results.summarize_gateway_health(rows)
        out["gateways"] = summary["gateways"]
        out["gateway_summary"] = {key: value for key, value in summary.items()
                                  if key != "gateways"}
        if rows:
            # 旧页面继续读取首个网关详细字段；新增 gateways 为完整聚合视图。
            out["gateway"] = dict(rows[0], ok=summary["ok"])
            out["gateway"]["panel_ok"] = all(item["panel_ok"] for item in rows)
        else:
            out["gateway"]["error"] = "没有可用网关"
        return out


def hmac_ok(expected, supplied):
    expected = str(expected or "")
    supplied = str(supplied or "")
    if not expected:
        return True
    return hmac.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))
