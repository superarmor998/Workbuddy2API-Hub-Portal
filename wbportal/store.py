"""SQLite 存储层：用户、会话、验证码、模型、按日用量聚合、审计。

为什么用 SQLite
---------------
门户的数据量是「几百个用户 × 每天几十行聚合」，SQLite 单文件足够，而且
标准库自带、零运维。写用例全部走短事务 + ``busy_timeout``，多线程下不会
出现「database is locked」把请求打挂。

用量数据由请求级事件与按日聚合组成：事件表保存可回放的原始指标，
按日汇总用于配额与统计，缺失的可选指标保持 ``NULL``。
"""

import calendar
import contextlib
import hashlib
import json
import math
import os
import pathlib
import sqlite3
import tempfile
import threading
import time
import uuid

import wbportal.plans as plans
import wbportal.timeutil as timeutil
import wbportal.usage_ledger as usage_ledger

SCHEMA_VERSION = 14

# settings 中不属于 runtime schema 的凭据；常规备份与迁移快照共用同一脱敏清单。
NON_RUNTIME_SECRET_SETTINGS = ("gateway_service_key",)
# gateway_state:<base_url 的 SHA-256>:<field>；Key ID / realm 等非秘密状态保留。
GATEWAY_STATE_SECRET_FIELDS = ("service_key",)
# 备份/迁移快照脱敏时清空的临时认证记录；保留 users.password_hash 与加密后的
# TOTP 密文以维持恢复后的登录能力，配置主密钥时历史明文 TOTP 会转为密文。
TRANSIENT_BACKUP_TABLES = ("sessions", "email_otp_challenges", "email_codes",
                           "pending_signups")


def scrub_secrets(conn, totp_key_file=None):
    """清空快照数据库中的明文秘密与临时认证记录（幂等，兼容缺表的旧版本库）。

    ``conn`` 必须处于 autocommit 模式（不要在事务内调用，VACUUM 由调用方执行）。
    常规备份、迁移前快照与恢复流程共用此清单，避免两套脱敏逻辑漂移。
    历史明文 TOTP 密钥在快照中一律转为应用层密文；缺少主密钥时在数据库目录
    创建 0600 密钥文件，无法创建则拒绝生成快照，绝不静默保留明文。
    """
    import wbportal.runtime_settings as runtime_settings
    import wbportal.security as security

    try:
        conn.execute("PRAGMA secure_delete = ON")
    except sqlite3.Error:
        pass
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "users" in tables:
        if totp_key_file is None:
            try:
                database_file = conn.execute("PRAGMA database_list").fetchone()[2]
            except (sqlite3.Error, IndexError, TypeError):
                database_file = ""
            if database_file:
                source_dir = os.path.dirname(os.path.abspath(database_file))
                if os.path.basename(source_dir) == "backups":
                    source_dir = os.path.dirname(source_dir)
                totp_key_file = os.path.join(source_dir, "totp.key")
        user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        plaintext = []
        for field in ("totp_secret", "totp_pending_secret"):
            if field not in user_columns:
                continue
            rows = conn.execute(
                "SELECT id, %s FROM users WHERE %s IS NOT NULL AND %s <> ''" %
                (field, field, field)).fetchall()
            for row in rows:
                value = row[1]
                if isinstance(value, str) and not security.is_encrypted_totp_secret(value):
                    plaintext.append((field, row[0], value))
        if plaintext:
            # 绝不允许明文 TOTP 进入备份/迁移快照：缺少主密钥时在数据库目录
            # 创建 0600 独立密钥文件；无法定位或创建密钥则直接拒绝生成快照。
            key = security.totp_master_key(key_file=totp_key_file, create=False)
            if key is None:
                if not totp_key_file:
                    raise sqlite3.OperationalError(
                        "缺少 TOTP 主密钥路径，拒绝生成包含明文 TOTP 的备份")
                key = security.totp_master_key(key_file=totp_key_file, create=True)
                if key is None:
                    raise sqlite3.OperationalError(
                        "无法创建 TOTP 主密钥，拒绝生成包含明文 TOTP 的备份")
            for field, row_id, value in plaintext:
                conn.execute(
                    "UPDATE users SET %s = ? WHERE id = ?" % field,
                    (security.encrypt_totp_secret(value, key=key), row_id))
    if "settings" in tables:
        secret_keys = ["runtime:" + name for name, spec in runtime_settings.SCHEMA.items()
                       if spec["type"] == "secret"]
        secret_keys.extend(NON_RUNTIME_SECRET_SETTINGS)
        for row in conn.execute("SELECT k FROM settings WHERE k LIKE 'gateway_state:%'"):
            key = str(row[0] or "")
            if key.rsplit(":", 1)[-1] in GATEWAY_STATE_SECRET_FIELDS:
                secret_keys.append(key)
        conn.executemany("DELETE FROM settings WHERE k = ?",
                         [(key,) for key in sorted(set(secret_keys))])
    if "gateways" in tables:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(gateways)")}
        if "panel_password" in columns:
            conn.execute("UPDATE gateways SET panel_password = ''")
    if "payment_channels" in tables:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(payment_channels)")}
        if "secrets_json" in columns:
            # 仅保留通道配置（app_id/seller_id 等），清空支付宝私钥/智维 api_key 等秘密。
            conn.execute("UPDATE payment_channels SET secrets_json = '{}'")
    for table in TRANSIENT_BACKUP_TABLES:
        if table in tables:
            conn.execute("DELETE FROM %s" % table)



SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    email                 TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash         TEXT NOT NULL,
    role                  TEXT NOT NULL DEFAULT 'user',
    status                TEXT NOT NULL DEFAULT 'active',
    plan                  TEXT NOT NULL DEFAULT 'free',
    concurrency_limit     INTEGER NOT NULL DEFAULT 2,
    key_id                TEXT UNIQUE,
    key_masked            TEXT NOT NULL DEFAULT '',
    key_state             TEXT NOT NULL DEFAULT 'none',
    key_created_at        REAL,
    quota_monthly_tokens  INTEGER NOT NULL DEFAULT 0,
    email_verified_at     REAL,
    totp_secret           TEXT NOT NULL DEFAULT '',
    totp_pending_secret   TEXT NOT NULL DEFAULT '',
    totp_enabled          INTEGER NOT NULL DEFAULT 0,
    must_change_password  INTEGER NOT NULL DEFAULT 0,
    note                  TEXT NOT NULL DEFAULT '',
    reg_ip                TEXT NOT NULL DEFAULT '',
    reg_fp                TEXT NOT NULL DEFAULT '',
    reg_ua                TEXT NOT NULL DEFAULT '',
    last_login_at         REAL,
    last_login_ip         TEXT NOT NULL DEFAULT '',
    invite_code           TEXT UNIQUE,
    invited_by_user_id    INTEGER,
    bonus_tokens          INTEGER NOT NULL DEFAULT 0,
    created_at            REAL NOT NULL,
    updated_at            REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_key ON users(key_id) WHERE key_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL,
    csrf        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    expires_at  REAL NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    ua          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS email_codes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT NOT NULL COLLATE NOCASE,
    purpose     TEXT NOT NULL,
    code_hash   TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    used_at     REAL,
    ip          TEXT NOT NULL DEFAULT '',
    fp          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_codes_email ON email_codes(email, purpose, created_at);

CREATE TABLE IF NOT EXISTS email_otp_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT '',
    session_hash TEXT NOT NULL DEFAULT '',
    code_hash TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    consumed_at REAL,
    ip TEXT NOT NULL DEFAULT '',
    ua TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_otp_email_purpose
    ON email_otp_challenges(email, purpose, created_at);
CREATE INDEX IF NOT EXISTS idx_otp_session_action
    ON email_otp_challenges(session_hash, action, consumed_at);

CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inviter_id INTEGER NOT NULL,
    invitee_id INTEGER NOT NULL UNIQUE,
    invite_code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    first_call_at REAL,
    rewarded_at REAL,
    reward_tokens INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_invites_inviter ON invites(inviter_id, id DESC);

CREATE TABLE IF NOT EXISTS bonus_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    amount INTEGER NOT NULL,
    balance_after INTEGER NOT NULL,
    source TEXT NOT NULL,
    reference TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL,
    UNIQUE(user_id, source, reference)
);
CREATE INDEX IF NOT EXISTS idx_bonus_user ON bonus_ledger(user_id, id DESC);

CREATE TABLE IF NOT EXISTS bonus_replay_state (
    user_id             INTEGER PRIMARY KEY REFERENCES users(id),
    opening_tokens      INTEGER NOT NULL DEFAULT 0 CHECK(opening_tokens >= 0),
    started_at          REAL NOT NULL,
    opening_expires_at  REAL
);

CREATE TABLE IF NOT EXISTS entitlement_quota_periods (
    user_id     INTEGER NOT NULL REFERENCES users(id),
    period_key  TEXT NOT NULL,
    quota_tokens INTEGER NOT NULL CHECK(quota_tokens >= 0),
    start_at    REAL NOT NULL,
    end_at      REAL NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    PRIMARY KEY(user_id, period_key)
);
CREATE INDEX IF NOT EXISTS idx_entitlement_quota_periods_user
    ON entitlement_quota_periods(user_id, period_key);

CREATE TABLE IF NOT EXISTS bonus_usage_monthly (
    user_id INTEGER NOT NULL,
    month TEXT NOT NULL,
    tokens INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(user_id, month)
);

CREATE TABLE IF NOT EXISTS pending_signups (
    email          TEXT PRIMARY KEY COLLATE NOCASE,
    password_hash  TEXT NOT NULL,
    ip             TEXT NOT NULL DEFAULT '',
    fp             TEXT NOT NULL DEFAULT '',
    ua             TEXT NOT NULL DEFAULT '',
    referral_invite_code TEXT NOT NULL DEFAULT '',
    created_at     REAL NOT NULL,
    updated_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS registrations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    email       TEXT NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    fp          TEXT NOT NULL DEFAULT '',
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reg_ip ON registrations(ip, created_at);
CREATE INDEX IF NOT EXISTS idx_reg_fp ON registrations(fp, created_at);

CREATE TABLE IF NOT EXISTS models (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL DEFAULT '',
    owned_by        TEXT NOT NULL DEFAULT '',
    description     TEXT NOT NULL DEFAULT '',
    context_length  INTEGER NOT NULL DEFAULT 0,
    max_output      INTEGER NOT NULL DEFAULT 0,
    capabilities    TEXT NOT NULL DEFAULT '{}',
    tags            TEXT NOT NULL DEFAULT '[]',
    vendor          TEXT NOT NULL DEFAULT '',
    available       INTEGER NOT NULL DEFAULT 1,
    visible         INTEGER NOT NULL DEFAULT 1,
    tier            TEXT NOT NULL DEFAULT 'free',
    weight          REAL NOT NULL DEFAULT 1.0,
    peak_multiplier REAL NOT NULL DEFAULT 1.0,
    sort            INTEGER NOT NULL DEFAULT 0,
    first_seen      REAL NOT NULL,
    updated_at      REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL DEFAULT '',
    monthly_tokens    INTEGER NOT NULL DEFAULT 0,
    daily_tokens      INTEGER NOT NULL DEFAULT 0,
    concurrency_limit INTEGER NOT NULL DEFAULT 0,
    enabled           INTEGER NOT NULL DEFAULT 1,
    sort              INTEGER NOT NULL DEFAULT 0,
    price_month_cents INTEGER NOT NULL DEFAULT 0,
    price_year_cents  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS usage_daily (
    day                TEXT NOT NULL,
    user_id            INTEGER NOT NULL,
    model              TEXT NOT NULL,
    requests           INTEGER NOT NULL DEFAULT 0,
    errors             INTEGER NOT NULL DEFAULT 0,
    prompt_tokens      INTEGER NOT NULL DEFAULT 0,
    completion_tokens  INTEGER NOT NULL DEFAULT 0,
    total_tokens       INTEGER NOT NULL DEFAULT 0,
    standard_tokens    INTEGER NOT NULL DEFAULT 0,
    credit             REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user_id, model)
);
CREATE INDEX IF NOT EXISTS idx_usage_user_day ON usage_daily(user_id, day);

CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          REAL NOT NULL,
    actor_id    INTEGER,
    actor_email TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    ip          TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);

CREATE TABLE IF NOT EXISTS settings (
    k  TEXT PRIMARY KEY,
    v  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL DEFAULT '',
    gateway_key_id  TEXT NOT NULL UNIQUE,
    key_masked      TEXT NOT NULL DEFAULT '',
    key_digest      TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL DEFAULT 'active',
    is_primary      INTEGER NOT NULL DEFAULT 0,
    created_at      REAL NOT NULL,
    updated_at      REAL NOT NULL,
    last_used_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id, id DESC);

CREATE TABLE IF NOT EXISTS redeem_codes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind        TEXT NOT NULL DEFAULT 'quota',
    amount      INTEGER NOT NULL DEFAULT 0,
    plan_id     TEXT NOT NULL DEFAULT '',
    max_uses    INTEGER NOT NULL DEFAULT 1,
    used_count  INTEGER NOT NULL DEFAULT 0,
    starts_at   REAL,
    expires_at  REAL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    note        TEXT NOT NULL DEFAULT '',
    created_by  INTEGER,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_redeem_codes_enabled ON redeem_codes(enabled, expires_at);

CREATE TABLE IF NOT EXISTS redeem_events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    redeem_code_id    INTEGER NOT NULL REFERENCES redeem_codes(id),
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL,
    amount            INTEGER NOT NULL DEFAULT 0,
    plan_before       TEXT NOT NULL DEFAULT '',
    plan_after        TEXT NOT NULL DEFAULT '',
    quota_before      INTEGER NOT NULL DEFAULT 0,
    quota_after       INTEGER NOT NULL DEFAULT 0,
    idempotency_key   TEXT NOT NULL DEFAULT '',
    created_at        REAL NOT NULL,
    UNIQUE (redeem_code_id, user_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_redeem_events_user ON redeem_events(user_id, created_at);

CREATE TABLE IF NOT EXISTS announcements (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    content     TEXT NOT NULL DEFAULT '',
    pinned      INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    starts_at   REAL,
    ends_at     REAL,
    created_by  INTEGER,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(enabled, starts_at, ends_at);

CREATE TABLE IF NOT EXISTS idempotency_records (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope           TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash    TEXT NOT NULL DEFAULT '',
    response_json   TEXT NOT NULL DEFAULT '',
    status          INTEGER NOT NULL DEFAULT 200,
    created_at      REAL NOT NULL,
    expires_at      REAL NOT NULL,
    UNIQUE (user_id, scope, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_user_scope ON idempotency_records(user_id, scope, created_at);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_records(expires_at);

CREATE TABLE IF NOT EXISTS backups (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    filename      TEXT NOT NULL UNIQUE,
    path          TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL DEFAULT 0,
    sha256        TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL DEFAULT 'manual',
    status        TEXT NOT NULL DEFAULT 'completed',
    created_by    INTEGER,
    created_at    REAL NOT NULL,
    completed_at  REAL,
    error         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at DESC);

CREATE TABLE IF NOT EXISTS gateways (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL UNIQUE,
    public_base_url TEXT NOT NULL DEFAULT '',
    panel_password TEXT NOT NULL DEFAULT '',
    realm TEXT NOT NULL DEFAULT '',
    weight INTEGER NOT NULL DEFAULT 1,
    usage_dir TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    verify_tls INTEGER NOT NULL DEFAULT 1,
    sort INTEGER NOT NULL DEFAULT 0,
    last_health_at REAL,
    last_health_ok INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    deleted_at REAL
);
CREATE INDEX IF NOT EXISTS idx_gateways_enabled_sort ON gateways(enabled, sort, id);

CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    gateway_id INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL,
    source_event_key TEXT NOT NULL,
    event_hash TEXT NOT NULL DEFAULT '',
    user_id INTEGER NOT NULL,
    caller_key_id TEXT NOT NULL DEFAULT '',
    requested_model TEXT NOT NULL DEFAULT '',
    requested_model_known INTEGER NOT NULL DEFAULT 0,
    served_model TEXT NOT NULL DEFAULT '',
    fallback_from TEXT,
    fallback_known INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL DEFAULT '',
    status INTEGER,
    error_type TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    at REAL NOT NULL,
    day TEXT NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 1,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    total_tokens INTEGER,
    standard_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER,
    cache_write_tokens INTEGER,
    reasoning_tokens INTEGER,
    credit REAL,
    cost_cny REAL,
    elapsed_ms REAL,
    ttft_ms REAL,
    retry_count INTEGER,
    created_at REAL NOT NULL,
    UNIQUE(gateway_id, source, source_event_key)
);
CREATE INDEX IF NOT EXISTS idx_usage_events_user_at
    ON usage_events(user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_user_day_model
    ON usage_events(user_id, day, served_model);
CREATE INDEX IF NOT EXISTS idx_usage_events_key_at
    ON usage_events(caller_key_id, at DESC);

CREATE TABLE IF NOT EXISTS usage_legacy_only (
    gateway_id INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL,
    source_event_key TEXT NOT NULL,
    day TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    model TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    total_tokens INTEGER,
    standard_tokens INTEGER,
    credit REAL,
    created_at REAL NOT NULL,
    PRIMARY KEY(gateway_id, source, source_event_key)
);

CREATE TABLE IF NOT EXISTS usage_event_daily (
    day TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    model TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER,
    prompt_known_count INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER,
    completion_known_count INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER,
    total_known_count INTEGER NOT NULL DEFAULT 0,
    standard_tokens INTEGER,
    standard_known_count INTEGER NOT NULL DEFAULT 0,
    credit REAL,
    credit_known_count INTEGER NOT NULL DEFAULT 0,
    cost_cny REAL,
    cost_known_count INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER,
    cache_read_known_count INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER,
    cache_write_known_count INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER,
    reasoning_known_count INTEGER NOT NULL DEFAULT 0,
    elapsed_sum_ms REAL,
    elapsed_known_count INTEGER NOT NULL DEFAULT 0,
    ttft_sum_ms REAL,
    ttft_known_count INTEGER NOT NULL DEFAULT 0,
    retry_sum INTEGER,
    retry_known_count INTEGER NOT NULL DEFAULT 0,
    fallback_count INTEGER NOT NULL DEFAULT 0,
    fallback_known_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(day, user_id, model)
);

CREATE TABLE IF NOT EXISTS channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    name TEXT NOT NULL,
    realm TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    secrets_set TEXT NOT NULL DEFAULT '{}',
    health TEXT NOT NULL DEFAULT 'unknown',
    last_sync_at REAL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(provider, realm)
);
CREATE INDEX IF NOT EXISTS idx_channels_enabled ON channels(enabled, provider, realm);

CREATE TABLE IF NOT EXISTS channel_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER NOT NULL,
    uid TEXT NOT NULL,
    nickname TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    weight INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    scope TEXT NOT NULL DEFAULT 'text',
    health TEXT NOT NULL DEFAULT 'unknown',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    consecutive_successes INTEGER NOT NULL DEFAULT 0,
    auto_managed INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    last_seen_at REAL,
    UNIQUE(channel_id, uid)
);
CREATE INDEX IF NOT EXISTS idx_channel_accounts_channel ON channel_accounts(channel_id, enabled);

CREATE TABLE IF NOT EXISTS pools (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    scope TEXT NOT NULL DEFAULT 'text',
    auto_health_enabled INTEGER NOT NULL DEFAULT 1,
    failure_threshold INTEGER NOT NULL DEFAULT 5,
    recovery_threshold INTEGER NOT NULL DEFAULT 3,
    description TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS pool_channels (
    pool_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    priority INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(pool_id, channel_id),
    UNIQUE(pool_id, priority)
);
CREATE INDEX IF NOT EXISTS idx_pool_channels_channel ON pool_channels(channel_id);

CREATE TABLE IF NOT EXISTS pool_members (
    pool_id INTEGER NOT NULL,
    account_id INTEGER NOT NULL,
    weight INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(pool_id, account_id),
    UNIQUE(account_id)
);
CREATE INDEX IF NOT EXISTS idx_pool_members_pool ON pool_members(pool_id, position);

CREATE TABLE IF NOT EXISTS model_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_model TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    channel_id INTEGER NOT NULL,
    source_model TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    UNIQUE(canonical_model, channel_id, source_model)
);
CREATE INDEX IF NOT EXISTS idx_model_aliases_model ON model_aliases(canonical_model, enabled);

CREATE TABLE IF NOT EXISTS model_sources (
    model_id TEXT NOT NULL,
    channel_id INTEGER NOT NULL,
    available INTEGER NOT NULL DEFAULT 0,
    account_count INTEGER NOT NULL DEFAULT 0,
    last_seen_at REAL,
    PRIMARY KEY(model_id, channel_id)
);
CREATE INDEX IF NOT EXISTS idx_model_sources_channel ON model_sources(channel_id, available);

CREATE TABLE IF NOT EXISTS payment_channels (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    provider      TEXT NOT NULL,
    name          TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    sort          INTEGER NOT NULL DEFAULT 0,
    config_json   TEXT NOT NULL DEFAULT '{}',
    secrets_json  TEXT NOT NULL DEFAULT '{}',
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_channels_enabled_sort
    ON payment_channels(enabled, sort, id);

CREATE TABLE IF NOT EXISTS payment_addons (
    id            TEXT PRIMARY KEY,
    title         TEXT NOT NULL,
    tokens        INTEGER NOT NULL CHECK(tokens > 0),
    amount_cents  INTEGER NOT NULL CHECK(amount_cents > 0),
    enabled       INTEGER NOT NULL DEFAULT 1,
    sort          INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_orders (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    order_no              TEXT NOT NULL UNIQUE,
    user_id               INTEGER NOT NULL REFERENCES users(id),
    product_type          TEXT NOT NULL CHECK(product_type IN ('plan', 'addon')),
    plan_id               TEXT NOT NULL DEFAULT '',
    billing_cycle         TEXT NOT NULL DEFAULT '',
    title                 TEXT NOT NULL,
    amount_cents          INTEGER NOT NULL CHECK(amount_cents >= 0),
    original_amount_cents INTEGER NOT NULL CHECK(original_amount_cents >= 0),
    credit_cents          INTEGER NOT NULL DEFAULT 0 CHECK(credit_cents >= 0),
    status                TEXT NOT NULL DEFAULT 'pending'
                          CHECK(status IN ('pending', 'paid', 'delivered', 'closed',
                                           'refunding', 'refunded', 'failed')),
    provider              TEXT NOT NULL DEFAULT 'alipay',
    provider_order_no     TEXT,
    channel_id            INTEGER REFERENCES payment_channels(id),
    provider_trade_no     TEXT NOT NULL DEFAULT '',
    snapshot_json         TEXT NOT NULL DEFAULT '{}',
    idempotency_key       TEXT NOT NULL DEFAULT '',
    request_hash          TEXT NOT NULL DEFAULT '',
    key_sync_status       TEXT NOT NULL DEFAULT 'pending'
                          CHECK(key_sync_status IN ('pending', 'synced', 'failed')),
    paid_at               REAL,
    delivered_at          REAL,
    checkout_expires_at   REAL,
    created_at            REAL NOT NULL,
    updated_at            REAL NOT NULL,
    UNIQUE(user_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_payment_orders_user_created
    ON payment_orders(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payment_orders_status_expires
    ON payment_orders(status, checkout_expires_at);
CREATE INDEX IF NOT EXISTS idx_payment_orders_provider_order
    ON payment_orders(provider, provider_order_no)
    WHERE provider_order_no IS NOT NULL;

CREATE TABLE IF NOT EXISTS payment_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    provider            TEXT NOT NULL,
    provider_event_key  TEXT NOT NULL,
    order_no            TEXT NOT NULL,
    event_type          TEXT NOT NULL DEFAULT '',
    verify_status       TEXT NOT NULL DEFAULT 'pending',
    summary_json        TEXT NOT NULL DEFAULT '{}',
    process_status      TEXT NOT NULL DEFAULT 'received',
    error               TEXT NOT NULL DEFAULT '',
    received_at         REAL NOT NULL,
    processed_at        REAL,
    created_at          REAL NOT NULL,
    UNIQUE(provider, provider_event_key)
);
CREATE INDEX IF NOT EXISTS idx_payment_events_order ON payment_events(order_no, id);

CREATE TABLE IF NOT EXISTS payment_refunds (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    refund_no           TEXT NOT NULL UNIQUE,
    order_id            INTEGER NOT NULL REFERENCES payment_orders(id),
    amount_cents        INTEGER NOT NULL CHECK(amount_cents > 0),
    reason              TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK(status IN ('pending', 'processing', 'succeeded', 'failed', 'rejected')),
    provider_refund_no  TEXT,
    operator_user_id    INTEGER REFERENCES users(id),
    created_at          REAL NOT NULL,
    updated_at          REAL NOT NULL,
    succeeded_at        REAL
);
CREATE INDEX IF NOT EXISTS idx_payment_refunds_order ON payment_refunds(order_id, id);
CREATE INDEX IF NOT EXISTS idx_payment_refunds_status ON payment_refunds(status, created_at);

CREATE TABLE IF NOT EXISTS payment_refund_adjustments (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    refund_id    INTEGER REFERENCES payment_refunds(id),
    action       TEXT NOT NULL CHECK(action IN ('none', 'revoke_period', 'partial_keep', 'manual')),
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_refund_adjustments_refund
    ON payment_refund_adjustments(refund_id, id);

CREATE TABLE IF NOT EXISTS user_plan_periods (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id               INTEGER NOT NULL REFERENCES users(id),
    plan_id               TEXT NOT NULL,
    start_at              REAL NOT NULL,
    end_at                REAL NOT NULL,
    quota_tokens          INTEGER NOT NULL CHECK(quota_tokens >= 0),
    paid_amount_cents     INTEGER NOT NULL DEFAULT 0 CHECK(paid_amount_cents >= 0),
    credited_amount_cents INTEGER NOT NULL DEFAULT 0 CHECK(credited_amount_cents >= 0),
    source_order_id       INTEGER REFERENCES payment_orders(id),
    status                TEXT NOT NULL DEFAULT 'active'
                          CHECK(status IN ('active', 'expired', 'cancelled')),
    created_at            REAL NOT NULL,
    updated_at            REAL NOT NULL,
    CHECK(end_at > start_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_plan_periods_one_active
    ON user_plan_periods(user_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_user_plan_periods_user_end
    ON user_plan_periods(user_id, end_at);
CREATE INDEX IF NOT EXISTS idx_user_plan_periods_source_order
    ON user_plan_periods(source_order_id)
    WHERE source_order_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS user_plan_changes (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id               INTEGER NOT NULL REFERENCES users(id),
    from_plan_id          TEXT NOT NULL,
    to_plan_id            TEXT NOT NULL,
    billing_cycle         TEXT NOT NULL CHECK(billing_cycle IN ('month', 'year')),
    effective_at          REAL NOT NULL,
    duration_seconds      INTEGER NOT NULL CHECK(duration_seconds > 0),
    remaining_value_cents INTEGER NOT NULL CHECK(remaining_value_cents >= 0),
    status                TEXT NOT NULL DEFAULT 'scheduled'
                          CHECK(status IN ('scheduled', 'applied', 'cancelled')),
    created_at            REAL NOT NULL,
    updated_at            REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_plan_changes_one_scheduled
    ON user_plan_changes(user_id) WHERE status = 'scheduled';
CREATE INDEX IF NOT EXISTS idx_user_plan_changes_effective
    ON user_plan_changes(status, effective_at);

CREATE TABLE IF NOT EXISTS addon_balances (
    user_id                INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    balance_tokens         INTEGER NOT NULL DEFAULT 0 CHECK(balance_tokens >= 0),
    purchase_month         TEXT NOT NULL DEFAULT '',
    month_purchased_tokens INTEGER NOT NULL DEFAULT 0 CHECK(month_purchased_tokens >= 0),
    version                INTEGER NOT NULL DEFAULT 0,
    created_at             REAL NOT NULL,
    updated_at             REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS addon_purchases (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    purchase_no      TEXT NOT NULL UNIQUE,
    order_id         INTEGER NOT NULL UNIQUE REFERENCES payment_orders(id),
    user_id          INTEGER NOT NULL REFERENCES users(id),
    tokens           INTEGER NOT NULL CHECK(tokens > 0),
    amount_cents     INTEGER NOT NULL CHECK(amount_cents >= 0),
    remaining_tokens INTEGER NOT NULL CHECK(remaining_tokens >= 0),
    refunded_tokens  INTEGER NOT NULL DEFAULT 0 CHECK(refunded_tokens >= 0),
    status           TEXT NOT NULL DEFAULT 'active'
                     CHECK(status IN ('active', 'refunded', 'cancelled')),
    created_at       REAL NOT NULL,
    updated_at       REAL NOT NULL,
    CHECK(remaining_tokens + refunded_tokens <= tokens)
);
CREATE INDEX IF NOT EXISTS idx_addon_purchases_user_created
    ON addon_purchases(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS addon_ledger (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key     TEXT NOT NULL UNIQUE,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    purchase_id   INTEGER REFERENCES addon_purchases(id),
    order_id      INTEGER REFERENCES payment_orders(id),
    refund_id     INTEGER REFERENCES payment_refunds(id),
    event_type    TEXT NOT NULL
                  CHECK(event_type IN ('purchase', 'consume', 'refund', 'refund_reversal')),
    tokens        INTEGER NOT NULL,
    balance_after INTEGER NOT NULL CHECK(balance_after >= 0),
    created_at    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_addon_ledger_user_created
    ON addon_ledger(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_addon_ledger_purchase
    ON addon_ledger(purchase_id, id)
    WHERE purchase_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS entitlement_usage (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL REFERENCES users(id),
    period_id        INTEGER REFERENCES user_plan_periods(id),
    usage_month      TEXT NOT NULL DEFAULT '',
    bucket           TEXT NOT NULL CHECK(bucket IN ('plan', 'bonus', 'addon')),
    tokens           INTEGER NOT NULL CHECK(tokens >= 0),
    source           TEXT NOT NULL,
    source_event_key TEXT NOT NULL,
    created_at       REAL NOT NULL,
    UNIQUE(user_id, bucket, source, source_event_key)
);
CREATE INDEX IF NOT EXISTS idx_entitlement_usage_user_created
    ON entitlement_usage(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_entitlement_usage_period
    ON entitlement_usage(period_id, id)
    WHERE period_id IS NOT NULL;
"""


def _row_to_dict(row):
    return dict(row) if row is not None else None


def _usage_identity(key, source, gateway_id):
    """兼容旧二元/字符串身份，并统一为网关维度的三元身份。"""
    gateway_id = int(gateway_id or 0)
    if isinstance(key, tuple):
        if len(key) == 3:
            return int(key[0] or 0), key[1], key[2]
        if len(key) == 2:
            return gateway_id, key[0], key[1]
    return gateway_id, source or "file", str(key)


class AnnouncementError(Exception):
    def __init__(self, message, code="bad_announcement", status=400):
        Exception.__init__(self, message)
        self.message = message
        self.code = code
        self.status = status


class RedeemError(Exception):
    def __init__(self, message, code="bad_request", status=400):
        Exception.__init__(self, message)
        self.message = message
        self.code = code
        self.status = status


def encrypt_legacy_totp_secrets(store, key_file=None):
    """把在线库中的历史明文 TOTP 密钥迁移为应用层密文（幂等、失败即抛错）。

    缺少主密钥且确有待迁移明文时，在数据库同目录创建 0600 的 ``totp.key``；
    无法创建密钥必须抛错，不能静默保留明文。
    """
    import wbportal.security as security
    path = getattr(store, "path", "") or ""
    if key_file is None and path:
        key_file = os.path.join(os.path.dirname(os.path.abspath(path)), "totp.key")
    rows = store.query(
        "SELECT id, totp_secret, totp_pending_secret FROM users "
        "WHERE totp_secret <> '' OR totp_pending_secret <> ''")
    pending = []
    for row in rows:
        for field in ("totp_secret", "totp_pending_secret"):
            value = row[field] or ""
            if value and not security.is_encrypted_totp_secret(value):
                pending.append((row["id"], field, value))
    if not pending:
        return 0
    key = security.totp_master_key(key_file=key_file, create=False)
    if key is None:
        if not key_file:
            raise sqlite3.OperationalError(
                "缺少 TOTP 主密钥路径，无法迁移历史明文 TOTP 密钥")
        key = security.totp_master_key(key_file=key_file, create=True)
        if key is None:
            raise sqlite3.OperationalError(
                "无法创建 TOTP 主密钥，无法迁移历史明文 TOTP 密钥")
    changed = set()
    for row_id, field, value in pending:
        store.execute("UPDATE users SET %s = ? WHERE id = ?" % field,
                      (security.encrypt_totp_secret(value, key=key), row_id))
        changed.add(row_id)
    return len(changed)


def _create_pre_schema_snapshot(conn, previous_version, version):
    """在 schema 迁移前创建一致、脱敏的快照；失败时阻止迁移继续。

    返回的快照已清除所有明文秘密（与常规备份共用 ``scrub_secrets``）并完成
    integrity_check；失败时清理临时文件，已发布文件在异常路径同样删除。
    """
    database_file = conn.execute("PRAGMA database_list").fetchone()[2]
    if not database_file:
        raise sqlite3.OperationalError("无法定位当前数据库文件，无法创建迁移前快照")
    directory = os.path.join(os.path.dirname(os.path.abspath(database_file)), "backups")
    os.makedirs(directory, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    now = time.time()
    filename = "portal-pre-v%d-%d-%d-%s.db" % (
        version, int(now * 1000000), os.getpid(), os.urandom(4).hex())
    final_path = os.path.join(directory, filename)
    fd, temporary = tempfile.mkstemp(prefix=".pre-v%d-" % version, suffix=".tmp", dir=directory)
    os.close(fd)
    destination = None
    published = False
    try:
        destination = sqlite3.connect(temporary, timeout=20, isolation_level=None)
        conn.backup(destination)
        scrub_secrets(destination)
        destination.execute("VACUUM")
        rows = destination.execute("PRAGMA integrity_check").fetchall()
        if len(rows) != 1 or str(rows[0][0]).lower() != "ok":
            raise sqlite3.OperationalError("迁移前快照完整性校验失败")
        destination.close()
        destination = None
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        with open(temporary, "rb+") as handle:
            os.fsync(handle.fileno())
        digest = hashlib.sha256()
        with open(temporary, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        os.replace(temporary, final_path)
        published = True
        if os.name != "nt":
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return {
            "filename": filename, "path": final_path,
            "size_bytes": os.path.getsize(final_path), "sha256": digest.hexdigest(),
            "created_at": now, "previous_version": previous_version,
        }
    except Exception:
        if published:
            try:
                os.unlink(final_path)
            except OSError:
                pass
        raise
    finally:
        if destination is not None:
            destination.close()
        if os.path.exists(temporary):
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _create_pre_v5_snapshot(conn, previous_version):
    return _create_pre_schema_snapshot(conn, previous_version, 5)


def _create_pre_v6_snapshot(conn, previous_version):
    return _create_pre_schema_snapshot(conn, previous_version, 6)


def _create_pre_v7_snapshot(conn, previous_version):
    return _create_pre_schema_snapshot(conn, previous_version, 7)


def _create_pre_v8_snapshot(conn, previous_version):
    return _create_pre_schema_snapshot(conn, previous_version, 8)


def _create_pre_v13_snapshot(conn, previous_version):
    return _create_pre_schema_snapshot(conn, previous_version, SCHEMA_VERSION)


def _execute_schema(conn):
    """逐条执行 schema，避免 executescript 隐式提交迁移事务。"""
    pending = []
    for line in SCHEMA.splitlines(True):
        pending.append(line)
        statement = "".join(pending)
        if sqlite3.complete_statement(statement):
            conn.execute(statement)
            pending = []
    if "".join(pending).strip():
        raise sqlite3.OperationalError("schema 中存在未完成的 SQL 语句")


def _migrate_ultimate_to_ultra(conn):
    """迁移旧套餐标识，并保留已有套餐的自定义额度。"""
    legacy_rows = conn.execute(
        "SELECT * FROM plans WHERE lower(trim(id)) = 'ultimate'").fetchall()
    ultra_row = conn.execute("SELECT * FROM plans WHERE id = 'ultra'").fetchone()

    def configuration(row):
        name = "Ultra" if row["name"] == "Ultimate" else row["name"]
        return (name, row["monthly_tokens"], row["daily_tokens"],
                row["concurrency_limit"], row["enabled"], row["sort"])

    if legacy_rows and ultra_row is not None:
        if len(legacy_rows) != 1 or configuration(legacy_rows[0]) != configuration(ultra_row):
            raise sqlite3.OperationalError(
                "plans 中同时存在 ultimate 与 ultra，且配置不同；请先手工合并后再迁移")
        conn.execute("DELETE FROM plans WHERE id=?", (legacy_rows[0]["id"],))
    elif len(legacy_rows) > 1:
        raise sqlite3.OperationalError("plans 中存在多个 ultimate 旧套餐配置，无法自动迁移")
    elif legacy_rows:
        conn.execute("UPDATE plans SET id='ultra', name=? WHERE id=?",
                     ("Ultra" if legacy_rows[0]["name"] == "Ultimate" else legacy_rows[0]["name"],
                      legacy_rows[0]["id"]))
    if ultra_row is not None and ultra_row["name"] == "Ultimate":
        conn.execute("UPDATE plans SET name='Ultra' WHERE id='ultra'")
    conn.execute("UPDATE users SET plan='ultra' WHERE lower(trim(plan)) = 'ultimate'")
    conn.execute("UPDATE models SET tier='ultra' WHERE lower(trim(tier)) = 'ultimate'")
    conn.execute("UPDATE redeem_codes SET plan_id='ultra' "
                 "WHERE lower(trim(plan_id)) = 'ultimate'")
    row = conn.execute(
        "SELECT v FROM settings WHERE k='runtime:models.new_models_tier'").fetchone()
    if row is not None:
        try:
            value = json.loads(row[0])
        except (TypeError, ValueError):
            value = None
        if isinstance(value, str):
            normalized = plans.normalize_plan_id(value)
            if normalized != value:
                conn.execute(
                    "UPDATE settings SET v=? WHERE k='runtime:models.new_models_tier'",
                    (json.dumps(normalized, ensure_ascii=False),))


def _migrate_v8(conn):
    """上线支付系统时回收旧付费身份及用户级权益，保留其余用户数据。"""
    free = plans.PLAN_DEFAULTS["free"]
    conn.execute(
        """UPDATE users
           SET plan='free', quota_monthly_tokens=?, concurrency_limit=?
           WHERE plan <> 'free'""",
        (free["monthly_tokens"], free["concurrency_limit"]))


def _migrate_v9(conn):
    """把用量事件身份扩展到网关维度，旧事件归入 gateway_id=0。"""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(usage_events)")}
    if "gateway_id" in columns:
        return
    conn.execute("ALTER TABLE usage_events RENAME TO usage_events_v8")
    conn.execute(
        """CREATE TABLE usage_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            gateway_id INTEGER NOT NULL DEFAULT 0,
            source TEXT NOT NULL,
            source_event_key TEXT NOT NULL,
            event_hash TEXT NOT NULL DEFAULT '',
            user_id INTEGER NOT NULL,
            caller_key_id TEXT NOT NULL DEFAULT '',
            requested_model TEXT NOT NULL DEFAULT '',
            requested_model_known INTEGER NOT NULL DEFAULT 0,
            served_model TEXT NOT NULL DEFAULT '',
            fallback_from TEXT,
            fallback_known INTEGER NOT NULL DEFAULT 0,
            outcome TEXT NOT NULL DEFAULT '',
            status INTEGER,
            error_type TEXT NOT NULL DEFAULT '',
            endpoint TEXT NOT NULL DEFAULT '',
            session_id TEXT NOT NULL DEFAULT '',
            at REAL NOT NULL,
            day TEXT NOT NULL,
            request_count INTEGER NOT NULL DEFAULT 1,
            prompt_tokens INTEGER,
            completion_tokens INTEGER,
            total_tokens INTEGER,
            standard_tokens INTEGER NOT NULL DEFAULT 0,
            cache_read_tokens INTEGER,
            cache_write_tokens INTEGER,
            reasoning_tokens INTEGER,
            credit REAL,
            cost_cny REAL,
            elapsed_ms REAL,
            ttft_ms REAL,
            retry_count INTEGER,
            created_at REAL NOT NULL,
            UNIQUE(gateway_id, source, source_event_key)
        )""")
    copied = [name for name in (
        "id", "source", "source_event_key", "event_hash", "user_id", "caller_key_id",
        "requested_model", "requested_model_known", "served_model", "fallback_from",
        "fallback_known", "outcome", "status", "error_type", "endpoint", "session_id",
        "at", "day", "request_count", "prompt_tokens", "completion_tokens", "total_tokens",
        "standard_tokens", "cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
        "credit", "cost_cny", "elapsed_ms", "ttft_ms", "retry_count", "created_at",
    ) if name in columns]
    conn.execute(
        "INSERT INTO usage_events(gateway_id, %s) SELECT 0, %s FROM usage_events_v8" %
        (", ".join(copied), ", ".join(copied)))
    conn.execute("DROP TABLE usage_events_v8")
    conn.execute("CREATE INDEX idx_usage_events_user_at ON usage_events(user_id, at DESC)")
    conn.execute("CREATE INDEX idx_usage_events_user_day_model "
                 "ON usage_events(user_id, day, served_model)")
    conn.execute("CREATE INDEX idx_usage_events_key_at ON usage_events(caller_key_id, at DESC)")


def _migrate_v10(conn):
    """把 legacy-only 身份扩展到网关维度，旧行归入 gateway_id=0。"""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(usage_legacy_only)")}
    if "gateway_id" in columns:
        return
    conn.execute("ALTER TABLE usage_legacy_only RENAME TO usage_legacy_only_v9")
    conn.execute(
        """CREATE TABLE usage_legacy_only (
            gateway_id INTEGER NOT NULL DEFAULT 0,
            source TEXT NOT NULL,
            source_event_key TEXT NOT NULL,
            day TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            model TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            errors INTEGER NOT NULL DEFAULT 0,
            prompt_tokens INTEGER,
            completion_tokens INTEGER,
            total_tokens INTEGER,
            standard_tokens INTEGER,
            credit REAL,
            created_at REAL NOT NULL,
            PRIMARY KEY(gateway_id, source, source_event_key)
        )""")
    copied = [name for name in (
        "source", "source_event_key", "day", "user_id", "model", "requests", "errors",
        "prompt_tokens", "completion_tokens", "total_tokens", "standard_tokens",
        "credit", "created_at",
    ) if name in columns]
    conn.execute(
        "INSERT INTO usage_legacy_only(gateway_id, %s) SELECT 0, %s FROM usage_legacy_only_v9" %
        (", ".join(copied), ", ".join(copied)))
    conn.execute("DROP TABLE usage_legacy_only_v9")


def _migrate_bonus_replay_state(conn):
    """把迁移前净赠送余额冻结为不可变 opening，后续只重放新增赠送事件。"""
    now = time.time()
    conn.execute(
        """INSERT OR IGNORE INTO bonus_replay_state(user_id, opening_tokens, started_at)
           SELECT id, bonus_tokens, ? FROM users""",
        (now,))


def _migrate_v14_credit_units(conn, now):
    """v13→v14：旧 Token 口径的存量额度/加量包/赠送余额/模型权重统一换算为积分毫单位。"""
    old_plan_defaults = {"free": 50000000, "plus": 200000000, "pro": 500000000, "ultra": 1000000000}
    new_plan_defaults = {pid: int(plan["monthly_tokens"]) for pid, plan in plans.PLAN_DEFAULTS.items()}
    old_addon_map = {10000000: 500000, 50000000: 2000000, 100000000: 10000000}
    old_addon_fallback = 500000 / 10000000.0

    def _normalize_plan(plan_id):
        text = str(plan_id or "free").lower()
        return "ultra" if text == "ultimate" else (text if text in old_plan_defaults else "free")

    def _map_quota(plan_id, value):
        try:
            value = int(value or 0)
        except (TypeError, ValueError, OverflowError):
            return 0
        if value <= 0:
            return 0
        pid = _normalize_plan(plan_id)
        return max(1, int(round(value * new_plan_defaults[pid] / float(old_plan_defaults[pid]))))

    def _map_addon(value):
        try:
            value = int(value or 0)
        except (TypeError, ValueError, OverflowError):
            return 0
        if value <= 0:
            return 0
        if value in old_addon_map:
            return old_addon_map[value]
        return max(1, int(round(value * old_addon_fallback)))

    for user_id, plan_id, quota in conn.execute(
            "SELECT id, plan, quota_monthly_tokens FROM users").fetchall():
        conn.execute("UPDATE users SET quota_monthly_tokens=? WHERE id=?",
                     (_map_quota(plan_id, quota), user_id))
    for period_id, plan_id, quota in conn.execute(
            "SELECT id, plan_id, quota_tokens FROM user_plan_periods").fetchall():
        conn.execute("UPDATE user_plan_periods SET quota_tokens=? WHERE id=?",
                     (_map_quota(plan_id, quota), period_id))
    rows = conn.execute("SELECT rowid, period_key, quota_tokens FROM entitlement_quota_periods").fetchall()
    for row_id, period_key, quota in rows:
        if str(period_key).startswith("free:"):
            mapped = _map_quota("free", quota)
        elif str(period_key).startswith("paid:"):
            try:
                pid = int(str(period_key).split(":")[1])
            except (ValueError, IndexError):
                pid = None
            plan_row = conn.execute("SELECT plan_id FROM user_plan_periods WHERE id=?", (pid,)).fetchone()
            mapped = _map_quota(plan_row[0] if plan_row else "free", quota)
        else:
            mapped = int(quota or 0)
        conn.execute("UPDATE entitlement_quota_periods SET quota_tokens=? WHERE rowid=?",
                     (mapped, row_id))
    # 赠送余额与流水 ×1000 毫积分；存量赠送（opening 与历史正流水）统一 30 天有效期。
    expiry = float(now) + 30 * 86400
    conn.execute("UPDATE users SET bonus_tokens = bonus_tokens * 1000 WHERE bonus_tokens > 0")
    conn.execute("UPDATE bonus_ledger SET amount = amount * 1000, balance_after = balance_after * 1000 "
                 "WHERE amount != 0")
    conn.execute("UPDATE bonus_ledger SET expires_at=? WHERE amount>0 AND expires_at IS NULL",
                 (expiry,))
    conn.execute("UPDATE bonus_replay_state SET opening_tokens = opening_tokens * 1000 "
                 "WHERE opening_tokens > 0")
    conn.execute(
        """UPDATE bonus_replay_state SET opening_expires_at=? WHERE opening_tokens > 0
           AND opening_expires_at IS NULL""", (expiry,))
    # 加量包换算：原始档位映射新积分档，未用完部分同比换算。
    for purchase_id, tokens, remaining in conn.execute(
            "SELECT id, tokens, remaining_tokens FROM addon_purchases").fetchall():
        old_tokens = max(0, int(tokens or 0))
        if old_tokens <= 0:
            continue
        new_tokens = _map_addon(old_tokens)
        ratio = new_tokens / float(old_tokens)
        new_remaining = max(0, int(round(max(0, int(remaining or 0)) * ratio)))
        conn.execute("UPDATE addon_purchases SET tokens=?, remaining_tokens=? WHERE id=?",
                     (new_tokens, new_remaining, purchase_id))
    balances = conn.execute(
        "SELECT user_id, purchase_month, balance_tokens, month_purchased_tokens FROM addon_balances").fetchall()
    for user_id, month, balance, month_purchased in balances:
        new_balance = int(conn.execute(
            "SELECT COALESCE(SUM(remaining_tokens), 0) FROM addon_purchases WHERE user_id=?",
            (user_id,)).fetchone()[0] or 0)
        converted_month = 0
        rows = conn.execute(
            """SELECT p.tokens, o.delivered_at, o.created_at
               FROM addon_purchases p JOIN payment_orders o ON o.id=p.order_id
               WHERE p.user_id=?""", (user_id,)).fetchall()
        for tokens, delivered_at, created_at in rows:
            ts = delivered_at or created_at
            if ts is None:
                continue
            key = time.strftime("%Y-%m", time.gmtime(float(ts) + 8 * 3600))
            if key == str(month):
                converted_month += int(tokens or 0)
        if converted_month <= 0:
            converted_month = _map_addon(month_purchased)
        conn.execute(
            "UPDATE addon_balances SET balance_tokens=?, month_purchased_tokens=? WHERE user_id=?",
            (new_balance, converted_month, user_id))
    # 已知模型回退权重/高峰倍率切到积分制官方默认；未知模型旧 Token 权重按参考系数缩放。
    new_weight = {}
    for model_id, model in plans.MODEL_DEFAULTS.items():
        new_weight[model_id] = (float(model.get("weight") or 0.0),
                                float(model.get("peak_multiplier") or 1.0))
    for model_id, weight, peak in conn.execute(
            "SELECT id, weight, peak_multiplier FROM models").fetchall():
        if model_id in new_weight:
            target_weight = new_weight[model_id][0]
            target_peak = 2.0 if model_id in ("deepseek-v4.1-flash", "deepseek-v4-pro") else 1.0
            conn.execute("UPDATE models SET weight=?, peak_multiplier=? WHERE id=?",
                         (target_weight, target_peak, model_id))
        else:
            try:
                w = float(weight or 0.0)
            except (TypeError, ValueError):
                w = 0.0
            if w > 0.05:
                w = w * 0.003186
            conn.execute("UPDATE models SET weight=?, peak_multiplier=1.0 WHERE id=?",
                         (max(0.0, w), model_id))


def _migration_snapshot_spec(previous_version):
    """返回 (settings 键, backups.kind, 快照构造函数)；每次迁移只生成一份快照。"""
    if previous_version < 5:
        return ("usage_schema_pre_v5_snapshot", "pre_schema_v5", _create_pre_v5_snapshot)
    if previous_version == 5:
        return ("usage_schema_pre_v6_snapshot", "pre_schema_v6", _create_pre_v6_snapshot)
    if previous_version == 6:
        return ("usage_schema_pre_v7_snapshot", "pre_schema_v7", _create_pre_v7_snapshot)
    if previous_version == 7:
        return ("payment_schema_pre_v8_snapshot", "pre_schema_v8", _create_pre_v8_snapshot)
    return ("schema_pre_v13_snapshot", "pre_schema_v13", _create_pre_v13_snapshot)


class Store(object):
    def __init__(self, path, readonly=False):
        if not path or str(path) == ":memory:":
            raise ValueError("Store 仅支持文件数据库路径（不支持 :memory:）")
        self.path = os.path.abspath(path)
        self._local = threading.local()
        self._schema_unavailable = None
        self._readonly = bool(readonly)
        if self._readonly:
            # --check 只能打开已经存在的库；绝不创建父目录、建表、迁移或 chmod。
            if not os.path.isfile(self.path):
                raise FileNotFoundError(self.path)
        else:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            self._init_db()
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    # ------------------------------------------------------------ 连接
    def _connect(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        if getattr(self, "_readonly", False):
            uri = pathlib.Path(self.path).as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, timeout=20, isolation_level=None, uri=True)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
        else:
            conn = sqlite3.connect(self.path, timeout=20, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=20000")
        self._local.conn = conn
        return conn

    def _init_db(self):
        if sqlite3.sqlite_version_info < (3, 35, 0):
            raise sqlite3.OperationalError(
                "SQLite 版本过低（当前 %s），需要 3.35 或更高版本以支持迁移与 OTP 语句；"
                "请升级 Python/SQLite 后重试" % sqlite3.sqlite_version)
        conn = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        conn.row_factory = sqlite3.Row
        created_snapshot_paths = []
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # 写锁内重读版本：并发初始化者必须看到首个进程已提交的结果。
                # 全新空库 => 0；已有业务表但版本缺失/非法 => 拒绝启动，绝不回退 0
                # 触发 _migrate_v8 把付费用户重置为 Free。
                tables = {row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'")}
                existing_tables = tables - {"sqlite_sequence"}
                if not existing_tables:
                    previous_version = 0
                else:
                    if "settings" not in tables:
                        raise sqlite3.OperationalError(
                            "数据库结构损坏：缺少 settings 表且 schema_version 缺失；"
                            "已拒绝启动，请先备份原数据库并使用匹配版本修复")
                    row = conn.execute(
                        "SELECT v FROM settings WHERE k='schema_version'").fetchone()
                    if row is None:
                        raise sqlite3.OperationalError(
                            "数据库结构损坏：schema_version 缺失；已拒绝启动，"
                            "请先备份原数据库并使用匹配版本修复")
                    try:
                        previous_version = int(str(row[0]).strip())
                    except (TypeError, ValueError):
                        raise sqlite3.OperationalError(
                            "数据库结构损坏：schema_version 不是有效整数；已拒绝启动")
                    if previous_version < 1:
                        raise sqlite3.OperationalError(
                            "数据库结构损坏：schema_version 非法（%s）；已拒绝启动"
                            % str(row[0])[:32])
                    if previous_version > SCHEMA_VERSION:
                        raise sqlite3.OperationalError(
                            "数据库 schema 版本（%d）高于当前程序支持的版本（%d）；"
                            "请回滚程序到匹配版本或使用更新的程序" % (
                                previous_version, SCHEMA_VERSION))

                snapshots = []
                if 0 < previous_version < SCHEMA_VERSION:
                    snapshot_setting, snapshot_kind, creator = _migration_snapshot_spec(
                        previous_version)
                    # backup API 不能与同一连接的写事务并发；使用独立只读连接。
                    snapshot_source = sqlite3.connect(self.path, timeout=20, isolation_level=None)
                    try:
                        snapshot = creator(snapshot_source, previous_version)
                    finally:
                        snapshot_source.close()
                    created_snapshot_paths.append(snapshot["path"])
                    snapshots.append((snapshot, snapshot_setting, snapshot_kind))

                _execute_schema(conn)
                for snapshot, snapshot_setting, snapshot_kind in snapshots:
                    conn.execute("INSERT INTO settings(k, v) VALUES(?, ?) "
                                 "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                                 (snapshot_setting, snapshot["path"]))
                    conn.execute(
                        """INSERT INTO backups(filename, path, size_bytes, sha256, kind, status,
                                               created_by, created_at, completed_at, error)
                           VALUES(?,?,?,?,?,'completed',NULL,?,?,?)""",
                        (snapshot["filename"], snapshot["path"], snapshot["size_bytes"],
                         snapshot["sha256"], snapshot_kind, snapshot["created_at"],
                         snapshot["created_at"], ""))
                # 老数据库平滑升级；schema v2 首次迁移按最终设计回填已知模型权益，
                # 后续模型同步不会覆盖管理员已经修改过的档位和权重。
                for table, column, ddl in (
                    ("users", "plan", "TEXT NOT NULL DEFAULT 'free'"),
                    ("users", "concurrency_limit", "INTEGER NOT NULL DEFAULT 2"),
                    ("users", "totp_pending_secret", "TEXT NOT NULL DEFAULT ''"),
                    ("users", "must_change_password", "INTEGER NOT NULL DEFAULT 0"),
                    ("users", "invite_code", "TEXT"),
                    ("users", "invited_by_user_id", "INTEGER"),
                    ("users", "bonus_tokens", "INTEGER NOT NULL DEFAULT 0"),
                    ("users", "pool_id", "INTEGER"),
                    ("plans", "pool_id", "INTEGER"),
                    ("pending_signups", "referral_invite_code", "TEXT NOT NULL DEFAULT ''"),
                    ("models", "tier", "TEXT NOT NULL DEFAULT 'free'"),
                    ("models", "weight", "REAL NOT NULL DEFAULT 1.0"),
                    ("models", "peak_multiplier", "REAL NOT NULL DEFAULT 1.0"),
                    ("usage_daily", "standard_tokens", "INTEGER NOT NULL DEFAULT 0"),
                    ("email_otp_challenges", "max_attempts", "INTEGER NOT NULL DEFAULT 5"),
                    ("gateways", "deleted_at", "REAL"),
                    ("gateways", "verify_tls", "INTEGER NOT NULL DEFAULT 1"),
                    ("api_keys", "key_digest", "TEXT NOT NULL DEFAULT ''"),
                    ("plans", "price_month_cents", "INTEGER NOT NULL DEFAULT 0"),
                    ("plans", "price_year_cents", "INTEGER NOT NULL DEFAULT 0"),
                    ("payment_orders", "channel_id", "INTEGER"),
                    ("payment_orders", "provider_trade_no", "TEXT NOT NULL DEFAULT ''"),
                    ("bonus_ledger", "expires_at", "REAL"),
                    ("bonus_replay_state", "opening_expires_at", "REAL"),
                ):
                    cols = {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table)}
                    if column not in cols:
                        conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, ddl))
                # 依赖新增列的索引必须放在补列之后：老库执行 schema 时还没有这些列。
                conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_digest ON api_keys(key_digest)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_payment_orders_channel "
                             "ON payment_orders(channel_id, created_at DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_bonus_ledger_expires "
                             "ON bonus_ledger(expires_at) WHERE expires_at IS NOT NULL")
                # Task 2 修复轮：兼容已经处于 v6、但尚无 max_attempts 列的数据库。
                conn.execute(
                    """UPDATE email_otp_challenges
                       SET max_attempts = COALESCE((
                           SELECT CAST(v AS INTEGER) FROM settings
                           WHERE k = 'otp_attempt_limit:' || email_otp_challenges.id), max_attempts)""")
                conn.execute("DELETE FROM settings WHERE k LIKE 'otp_attempt_limit:%'")
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_invite_code "
                             "ON users(invite_code) WHERE invite_code IS NOT NULL AND invite_code <> ''")
                if previous_version < 6:
                    _migrate_ultimate_to_ultra(conn)
                for plan_id, plan in plans.PLAN_DEFAULTS.items():
                    conn.execute(
                        """INSERT OR IGNORE INTO plans(id, name, monthly_tokens, daily_tokens,
                                                       concurrency_limit, enabled, sort)
                           VALUES(?,?,?,?,?,?,?)""",
                        (plan_id, plan["name"], plan["monthly_tokens"], plan["daily_tokens"],
                         plan["concurrency_limit"], plan["enabled"], plan["sort"]))
                if previous_version < 13:
                    import wbportal.payment_catalog as payment_catalog
                    for plan_id, prices in payment_catalog.PLAN_PRICES_CENTS.items():
                        conn.execute(
                            """UPDATE plans SET price_month_cents=?, price_year_cents=?
                               WHERE id=? AND price_month_cents=0 AND price_year_cents=0""",
                            (int(prices.get("month") or 0), int(prices.get("year") or 0), plan_id))
                    now_addon = time.time()
                    for index, (addon_id, product) in enumerate(
                            payment_catalog.ADDON_PRODUCTS.items()):
                        conn.execute(
                            """INSERT OR IGNORE INTO payment_addons(
                                   id, title, tokens, amount_cents, enabled, sort,
                                   created_at, updated_at)
                               VALUES(?,?,?,?,1,?,?,?)""",
                            (addon_id, product["title"], int(product["tokens"]),
                             int(product["amount_cents"]), index, now_addon, now_addon))
                if previous_version < 14:
                    import wbportal.payment_catalog as payment_catalog
                    # v14 积分制：既有库升级到积分套餐额度、价格与三档积分加量包。
                    for plan_id, plan in plans.PLAN_DEFAULTS.items():
                        prices = payment_catalog.PLAN_PRICES_CENTS.get(plan_id, {"month": 0, "year": 0})
                        if plan_id == "free":
                            conn.execute(
                                "UPDATE plans SET monthly_tokens=?, daily_tokens=0, concurrency_limit=1 WHERE id='free'",
                                (plan["monthly_tokens"],))
                        else:
                            conn.execute(
                                """UPDATE plans SET monthly_tokens=?, daily_tokens=0,
                                          price_month_cents=?, price_year_cents=? WHERE id=?""",
                                (plan["monthly_tokens"], int(prices["month"]),
                                 int(prices["year"]), plan_id))
                    now_v14 = time.time()
                    for index, (addon_id, product) in enumerate(
                            payment_catalog.ADDON_PRODUCTS.items()):
                        conn.execute(
                            """INSERT INTO payment_addons(
                                   id, title, tokens, amount_cents, enabled, sort, created_at, updated_at)
                               VALUES(?,?,?,?,1,?,?,?)
                               ON CONFLICT(id) DO UPDATE SET title=excluded.title, tokens=excluded.tokens,
                                   amount_cents=excluded.amount_cents, updated_at=excluded.updated_at""",
                            (addon_id, product["title"], int(product["tokens"]),
                             int(product["amount_cents"]), index, now_v14, now_v14))
                    _migrate_v14_credit_units(conn, now_v14)
                if previous_version < 8:
                    _migrate_v8(conn)
                if previous_version < 9:
                    _migrate_v9(conn)
                if previous_version < 10:
                    _migrate_v10(conn)
                _migrate_bonus_replay_state(conn)
                if previous_version < 14:
                    # 旧库在 v14 换算后才补 opening 的用户，其 opening 与历史正流水同样 30 天后到期。
                    legacy_expiry = time.time() + 30 * 86400
                    conn.execute(
                        """UPDATE bonus_replay_state SET opening_expires_at=?
                           WHERE opening_tokens>0 AND opening_expires_at IS NULL""",
                        (legacy_expiry,))
                    conn.execute(
                        "UPDATE bonus_ledger SET expires_at=? WHERE amount>0 AND expires_at IS NULL",
                        (legacy_expiry,))
                if previous_version < 2:
                    for model_id, model in plans.MODEL_DEFAULTS.items():
                        conn.execute(
                            """UPDATE models SET tier=?, weight=?, peak_multiplier=?
                               WHERE id=?""",
                            (model["tier"], model["weight"], model["peak_multiplier"], model_id))
                    conn.execute(
                        """UPDATE usage_daily
                           SET standard_tokens = CAST(ROUND(total_tokens *
                               COALESCE((SELECT weight FROM models WHERE models.id=usage_daily.model), 1.0))
                               AS INTEGER)
                           WHERE standard_tokens = 0""")
                if previous_version < 3:
                    model_cols = {row[1] for row in conn.execute("PRAGMA table_info(models)")}
                    for legacy_column in ("public_alias", "upstream_model"):
                        if legacy_column in model_cols:
                            conn.execute("ALTER TABLE models DROP COLUMN %s" % legacy_column)
                # 旧版只有 users.key_id；迁移时补成 api_keys 的主 Key，保持旧接口兼容。
                conn.execute(
                    """INSERT OR IGNORE INTO api_keys(
                           user_id, name, gateway_key_id, key_masked, state, is_primary,
                           created_at, updated_at, last_used_at)
                       SELECT id, '主 Key', key_id, key_masked,
                              CASE WHEN key_state = 'disabled' THEN 'disabled'
                                   WHEN key_state = 'error' THEN 'error' ELSE 'active' END,
                              1, COALESCE(key_created_at, created_at),
                              COALESCE(key_created_at, updated_at, created_at), NULL
                       FROM users WHERE key_id IS NOT NULL AND key_id <> ''""")
                # 仅在全部迁移成功后写入版本号。
                conn.execute("INSERT INTO settings(k, v) VALUES('schema_version', ?) "
                             "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                             (str(SCHEMA_VERSION),))
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                for snapshot_path in created_snapshot_paths:
                    try:
                        os.unlink(snapshot_path)
                    except OSError:
                        pass
                raise
        finally:
            conn.close()

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # ------------------------------------------------------------ 基础
    def schema_version(self):
        try:
            return int(self.setting("schema_version", "0"))
        except (TypeError, ValueError):
            return 0

    def order_by_no(self, order_no):
        return _row_to_dict(self.one(
            "SELECT * FROM payment_orders WHERE order_no = ?", (str(order_no or ""),)))

    def query(self, sql, args=()):
        return self._connect().execute(sql, args).fetchall()

    def one(self, sql, args=()):
        return self._connect().execute(sql, args).fetchone()

    def value(self, sql, args=(), default=None):
        row = self.one(sql, args)
        if row is None:
            return default
        value = row[0]
        return default if value is None else value

    def execute(self, sql, args=()):
        return self._connect().execute(sql, args)

    def executemany(self, sql, rows):
        conn = self._connect()
        if conn.in_transaction:
            # 已在调用方事务内：直接复用事务，避免 canonical "cannot start a
            # transaction within a transaction" 错误。
            conn.executemany(sql, rows)
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.executemany(sql, rows)
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def transaction(self):
        return _Transaction(self._connect())

    # ------------------------------------------------------------ users
    def create_user(self, email, password_hash, role="user", quota=0, ip="", fp="",
                    ua="", verified=True, note="", plan="free", concurrency_limit=2):
        now = time.time()
        import wbportal.invites as invites
        with self.transaction():
            last_error = None
            for _ in range(8):
                invite_code = invites.generate_invite_code()
                try:
                    cur = self.execute(
                        """INSERT INTO users(email, password_hash, role, status, plan, concurrency_limit,
                                             quota_monthly_tokens, email_verified_at, reg_ip, reg_fp, reg_ua,
                                             invite_code, created_at, updated_at, note)
                           VALUES(?,?,?,'active',?,?,?,?,?,?,?,?,?,?,?)""",
                        (email, password_hash, role, plan, int(concurrency_limit), int(quota),
                         now if verified else None, ip, fp, ua[:300], invite_code, now, now, note),
                    )
                except sqlite3.IntegrityError as exc:
                    text = str(exc).lower()
                    if "invite_code" in text:
                        last_error = exc
                        continue
                    raise
                user_id = int(cur.lastrowid)
                self.execute(
                    "INSERT INTO bonus_replay_state(user_id, opening_tokens, started_at) VALUES(?, 0, ?)",
                    (user_id, now))
                return user_id
            raise sqlite3.IntegrityError("邀请码生成冲突，请重试") from last_error

    def _totp_key_file(self):
        return os.path.join(os.path.dirname(os.path.abspath(self.path)), "totp.key")

    def _user_row(self, row):
        data = _row_to_dict(row)
        if not data:
            return data
        import wbportal.security as security
        key_file = self._totp_key_file()
        for field in ("totp_secret", "totp_pending_secret"):
            value = data.get(field) or ""
            if security.is_encrypted_totp_secret(value):
                data[field] = security.decrypt_totp_secret(value, key_file=key_file)
        return data

    def user_by_email(self, email):
        return self._user_row(self.one("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)))

    def user_by_id(self, user_id):
        return self._user_row(self.one("SELECT * FROM users WHERE id = ?", (user_id,)))

    def invite_center_snapshot(self, inviter_id):
        """单条 SQL 返回邀请记录与余额，确保来自同一一致性快照。"""
        rows = self.query(
            """SELECT u.invite_code, u.bonus_tokens,
                      i.id AS invite_id, i.status, i.created_at, i.first_call_at,
                      i.rewarded_at, i.reward_tokens, invitee.email
               FROM users u
               LEFT JOIN invites i ON i.inviter_id = u.id
               LEFT JOIN users invitee ON invitee.id = i.invitee_id
               WHERE u.id = ? ORDER BY i.id DESC""", (inviter_id,))
        if not rows:
            return None
        records = []
        for row in rows:
            if row["invite_id"] is None:
                continue
            records.append({
                "id": row["invite_id"],
                "status": row["status"],
                "created_at": row["created_at"],
                "first_call_at": row["first_call_at"],
                "rewarded_at": row["rewarded_at"],
                "reward_tokens": row["reward_tokens"],
                "email": row["email"],
            })
        return {"invite_code": rows[0]["invite_code"],
                "bonus_tokens": int(rows[0]["bonus_tokens"] or 0),
                "invites": records}

    def user_by_key_id(self, key_id):
        return self._user_row(self.one("SELECT * FROM users WHERE key_id = ?", (key_id,)))

    def update_user(self, user_id, **fields):
        allowed = {
            "password_hash", "role", "status", "plan", "concurrency_limit",
            "key_id", "key_masked", "key_state",
            "key_created_at", "quota_monthly_tokens", "bonus_tokens", "email_verified_at",
            "totp_secret",
            "totp_pending_secret", "totp_enabled", "must_change_password", "note",
            "last_login_at", "last_login_ip", "pool_id",
        }
        sets, args = [], []
        for name, value in fields.items():
            if name not in allowed:
                raise ValueError("字段不可写：%s" % name)
            sets.append("%s = ?" % name)
            args.append(value)
        if not sets:
            return
        sets.append("updated_at = ?")
        args.append(time.time())
        args.append(user_id)
        self.execute("UPDATE users SET %s WHERE id = ?" % ", ".join(sets), tuple(args))

    @staticmethod
    def _like_pattern(text):
        escaped = (str(text).strip().replace("\\", "\\\\")
                   .replace("%", "\\%").replace("_", "\\_"))
        return "%" + escaped + "%"

    def list_users(self, search="", limit=50, offset=0):
        where, args = "", []
        if search:
            where = ("WHERE email LIKE ? ESCAPE '\\' COLLATE NOCASE "
                     "OR note LIKE ? ESCAPE '\\' COLLATE NOCASE")
            like = self._like_pattern(search)
            args = [like, like]
        rows = self.query(
            "SELECT * FROM users %s ORDER BY id DESC LIMIT ? OFFSET ?" % where,
            tuple(args + [max(1, min(500, int(limit))), max(0, int(offset))]),
        )
        total = self.value("SELECT COUNT(*) FROM users %s" % where, tuple(args), 0)
        return [self._user_row(r) for r in rows], int(total)

    def count_admins(self):
        return int(self.value("SELECT COUNT(*) FROM users WHERE role = 'admin'", (), 0))

    # ------------------------------------------------------------ 渠道与动态负载池
    @staticmethod
    def _json_field(value):
        if isinstance(value, str):
            json.loads(value)
            return value
        return json.dumps(value if value is not None else {}, ensure_ascii=False)

    def list_channels(self):
        return [_row_to_dict(row) for row in self.query(
            "SELECT * FROM channels ORDER BY provider, realm, id")]

    def channel(self, provider, realm):
        return _row_to_dict(self.one(
            "SELECT * FROM channels WHERE provider=? AND realm=?", (provider, realm)))

    def mark_channel_error(self, provider, realm, error):
        """只标记已有渠道失败，不修改其上次成功配置、秘密标记、启用状态和同步时间。"""
        with self.transaction():
            self.execute("UPDATE channels SET health='error', last_error=?, updated_at=? "
                         "WHERE provider=? AND realm=? AND health <> 'retired'",
                         (str(error), time.time(), provider, realm))
        return self.channel(provider, realm)

    def upsert_channel(self, provider, realm, name, **fields):
        provider, realm, name = str(provider).strip(), str(realm).strip(), str(name).strip()
        if not provider or not realm or not name:
            raise ValueError("渠道 provider、realm 和 name 不能为空")
        allowed = {"enabled", "config_json", "secrets_set", "health", "last_sync_at", "last_error"}
        unknown = set(fields) - allowed - {"config", "secrets"}
        if unknown:
            raise ValueError("字段不可写：%s" % ", ".join(sorted(unknown)))
        if "config" in fields:
            fields["config_json"] = fields.pop("config")
        if "secrets" in fields:
            fields["secrets_set"] = fields.pop("secrets")
        values = {
            "name": name, "enabled": 1, "config_json": "{}", "secrets_set": "{}",
            "health": "unknown", "last_sync_at": None, "last_error": "",
        }
        values.update(fields)
        values["enabled"] = int(bool(values["enabled"]))
        for key in ("config_json", "secrets_set"):
            values[key] = self._json_field(values[key])
        now = time.time()
        with self.transaction():
            self.execute(
                """INSERT INTO channels(provider, realm, name, enabled, config_json, secrets_set,
                                        health, last_sync_at, last_error, created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(provider, realm) DO UPDATE SET
                     name=excluded.name, enabled=excluded.enabled, config_json=excluded.config_json,
                     secrets_set=excluded.secrets_set, health=excluded.health,
                     last_sync_at=excluded.last_sync_at, last_error=excluded.last_error,
                     updated_at=excluded.updated_at""",
                (provider, realm, values["name"], values["enabled"], values["config_json"],
                 values["secrets_set"], values["health"], values["last_sync_at"],
                 values["last_error"], now, now))
        return self.channel(provider, realm)

    def channel_account(self, account_id):
        return _row_to_dict(self.one("SELECT * FROM channel_accounts WHERE id=?", (account_id,)))

    def update_channel_account(self, account_id, **fields):
        allowed = {"nickname", "group_name", "weight", "enabled", "scope", "health",
                   "consecutive_failures", "consecutive_successes", "auto_managed",
                   "metadata_json", "last_seen_at"}
        if set(fields) - allowed:
            raise ValueError("字段不可写")
        if not fields:
            return self.channel_account(account_id)
        sets, args = [], []
        for name, value in fields.items():
            if name == "metadata_json":
                value = self._json_field(value)
            sets.append("%s = ?" % name)
            args.append(int(value) if name in {"weight", "enabled", "consecutive_failures",
                                               "consecutive_successes", "auto_managed"} else value)
        args.append(account_id)
        self.execute("UPDATE channel_accounts SET %s WHERE id = ?" % ", ".join(sets), tuple(args))
        return self.channel_account(account_id)

    def update_channel_account_if(self, account_id, channel_id, uid, expected_metadata_json, **fields):
        """按账号 ID、渠道、UID 和元数据版本条件更新；冲突时拒绝静默成功。"""
        allowed = {"enabled", "health", "consecutive_failures", "consecutive_successes",
                   "metadata_json", "last_seen_at"}
        if set(fields) - allowed:
            raise ValueError("字段不可写")
        if not fields:
            raise ValueError("缺少更新字段")
        sets, args = [], []
        for name, value in fields.items():
            if name == "metadata_json":
                value = self._json_field(value)
            sets.append("%s = ?" % name)
            args.append(int(value) if name in {"enabled", "consecutive_failures",
                                               "consecutive_successes"} else value)
        args.extend([account_id, channel_id, uid, expected_metadata_json])
        cursor = self.execute(
            "UPDATE channel_accounts SET %s WHERE id=? AND channel_id=? AND uid=? AND metadata_json=?" %
            ", ".join(sets), tuple(args))
        if cursor.rowcount != 1:
            raise ValueError("账号状态已变化，健康更新冲突")
        return self.channel_account(account_id)

    def _clear_desired_group(self, account_id):
        row = self.channel_account(account_id)
        if row is None:
            return
        metadata = json.loads(row.get("metadata_json") or "{}")
        if isinstance(metadata, dict) and "desired_group" in metadata:
            metadata.pop("desired_group", None)
            self.update_channel_account(account_id, metadata_json=json.dumps(
                metadata, ensure_ascii=False))

    def replace_channel_accounts(self, channel_id, accounts):
        """用渠道账号快照整体替换本地缓存；绝不调用或删除网关账号。"""
        with self.transaction():
            if self.value("SELECT 1 FROM channels WHERE id=?", (channel_id,)) is None:
                raise ValueError("渠道不存在")
            rows, seen = [], set()
            for item in accounts:
                uid = str(item.get("uid") or "").strip()
                if not uid:
                    raise ValueError("账号 uid 不能为空")
                if uid in seen:
                    raise ValueError("账号 uid 重复：%s" % uid)
                seen.add(uid)
                rows.append((
                    uid, str(item.get("nickname") or ""), str(item.get("group_name") or ""),
                    int(item.get("weight", 1)), int(item.get("enabled", True)),
                    str(item.get("scope") or "text"), str(item.get("health") or "unknown"),
                    int(item.get("consecutive_failures", 0)), int(item.get("consecutive_successes", 0)),
                    int(item.get("auto_managed", True)), self._json_field(item.get("metadata_json",
                        item.get("metadata", {}))), item.get("last_seen_at"),
                ))
            old_accounts = list(self.query(
                "SELECT id, uid, group_name, enabled, consecutive_failures, consecutive_successes, "
                "auto_managed, metadata_json FROM channel_accounts WHERE channel_id=?", (channel_id,)))
            previous = {row["uid"]: row for row in old_accounts}
            pool_account_ids = {row[0] for row in self.query(
                "SELECT pm.account_id FROM pool_members pm JOIN channel_accounts a ON a.id=pm.account_id "
                "WHERE a.channel_id=?", (channel_id,))}
            normalized_rows = []
            for row in rows:
                item = list(row)
                old = previous.get(row[0])
                try:
                    metadata = json.loads(row[10] or "{}")
                except (TypeError, ValueError):
                    metadata = {}
                if not isinstance(metadata, dict):
                    metadata = {}
                metadata["gateway_enabled"] = bool(row[4])
                metadata["gateway_health"] = row[6]
                metadata["gateway_group"] = row[2]
                # 期望只能来自门户本地元数据，不能信任网关快照携带的字段。
                metadata.pop("desired_group", None)
                if old is not None:
                    try:
                        old_metadata = json.loads(old["metadata_json"] or "{}")
                    except (TypeError, ValueError):
                        old_metadata = {}
                    if not isinstance(old_metadata, dict):
                        old_metadata = {}
                    # 仅当前仍为池成员的账号保留期望 group；非池账号的旧期望必须失效。
                    if old["id"] in pool_account_ids:
                        metadata["desired_group"] = old_metadata.get("desired_group", old["group_name"])
                    pending = str(old_metadata.get("pending_action") or "")
                    source = str(old_metadata.get("disabled_source") or
                                 ("manual" if not int(old["enabled"]) else ""))
                    if pending in ("enable", "disable"):
                        metadata["pending_action"] = pending
                        metadata["pending_at"] = old_metadata.get("pending_at")
                        if bool(row[4]) == (pending == "enable"):
                            metadata.pop("pending_action", None)
                            metadata.pop("pending_at", None)
                            if pending == "disable":
                                metadata["disabled_source"] = "manual"
                                item[4] = 0
                            else:
                                metadata.pop("disabled_source", None)
                                item[4] = 1
                        else:
                            # 网关尚未体现手动意图：保留 pending，不能用旧状态覆盖观察值。
                            item[4] = int(old["enabled"])
                            metadata.pop("disabled_source", None)
                            if source:
                                metadata["disabled_source"] = source
                    elif source:
                        metadata["disabled_source"] = source
                        item[4] = 0
                    else:
                        metadata.pop("disabled_source", None)
                        item[4] = int(old["enabled"])
                    item[7] = int(old["consecutive_failures"])
                    item[8] = int(old["consecutive_successes"])
                    item[9] = int(old["auto_managed"])
                elif not item[4]:
                    metadata["disabled_source"] = "manual"
                item[10] = json.dumps(metadata, ensure_ascii=False)
                normalized_rows.append(tuple(item))
            rows = normalized_rows
            self.execute("DELETE FROM channel_accounts WHERE channel_id=?", (channel_id,))
            new_ids = {}
            new_scopes = {}
            for row in rows:
                cur = self.execute(
                    """INSERT INTO channel_accounts(channel_id, uid, nickname, group_name, weight,
                           enabled, scope, health, consecutive_failures, consecutive_successes,
                           auto_managed, metadata_json, last_seen_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (channel_id,) + row)
                new_ids[row[0]] = cur.lastrowid
                new_scopes[row[0]] = row[5]
            for old_id, old_uid in [(row["id"], row["uid"]) for row in old_accounts]:
                new_id = new_ids.get(old_uid)
                pool_scope = self.value(
                    "SELECT p.scope FROM pool_members pm JOIN pools p ON p.id=pm.pool_id "
                    "WHERE pm.account_id=?", (old_id,))
                if new_id is None or pool_scope != new_scopes[old_uid]:
                    self.execute("DELETE FROM pool_members WHERE account_id=?", (old_id,))
                    if new_id is not None:
                        self._clear_desired_group(new_id)
                else:
                    self.execute("UPDATE pool_members SET account_id=? WHERE account_id=?",
                                 (new_id, old_id))
            channel_scopes = {row[0] for row in self.query(
                "SELECT DISTINCT scope FROM channel_accounts WHERE channel_id=?", (channel_id,))}
            pool_links = list(self.query(
                "SELECT pc.pool_id, p.scope FROM pool_channels pc JOIN pools p ON p.id=pc.pool_id "
                "WHERE pc.channel_id=?", (channel_id,)))
            for pool_id, pool_scope in pool_links:
                if channel_scopes - {pool_scope}:
                    self.execute("DELETE FROM pool_channels WHERE pool_id=? AND channel_id=?",
                                 (pool_id, channel_id))
            result = [_row_to_dict(row) for row in self.query(
                "SELECT * FROM channel_accounts WHERE channel_id=? ORDER BY id", (channel_id,))]
        return result

    def retire_other_channel_realms(self, provider, current_realm):
        """退役同一供应商的旧 realm；保留历史行，但移除可用账号与池引用。"""
        with self.transaction():
            old_ids = [row[0] for row in self.query(
                "SELECT id FROM channels WHERE provider=? AND realm<>?",
                (provider, current_realm))]
            for channel_id in old_ids:
                self.execute("DELETE FROM pool_members WHERE account_id IN "
                             "(SELECT id FROM channel_accounts WHERE channel_id=?)", (channel_id,))
                self.execute("DELETE FROM channel_accounts WHERE channel_id=?", (channel_id,))
                self.execute("DELETE FROM pool_channels WHERE channel_id=?", (channel_id,))
                self.execute("UPDATE model_aliases SET enabled=0 WHERE channel_id=?", (channel_id,))
                self.execute("DELETE FROM model_sources WHERE channel_id=?", (channel_id,))
                self.execute("UPDATE channels SET enabled=0, health='retired', last_error=?, "
                             "updated_at=? WHERE id=?",
                             ("已由 %s realm 同步取代" % current_realm, time.time(), channel_id))
        return len(old_ids)

    def list_pools(self):
        return [_row_to_dict(row) for row in self.query("SELECT * FROM pools ORDER BY id")]

    def pool(self, pool_id):
        return _row_to_dict(self.one("SELECT * FROM pools WHERE id=?", (pool_id,)))

    def create_pool(self, name, scope="text", **fields):
        name, scope = str(name).strip(), str(scope).strip()
        if not name or not scope:
            raise ValueError("池名称和范围不能为空")
        allowed = {"enabled", "auto_health_enabled", "failure_threshold", "recovery_threshold",
                   "description"}
        if set(fields) - allowed:
            raise ValueError("字段不可写：%s" % ", ".join(sorted(set(fields) - allowed)))
        values = {"enabled": 1, "auto_health_enabled": 1, "failure_threshold": 5,
                  "recovery_threshold": 3, "description": ""}
        values.update(fields)
        now = time.time()
        with self.transaction():
            cur = self.execute(
                """INSERT INTO pools(name, scope, enabled, auto_health_enabled, failure_threshold,
                                     recovery_threshold, description, created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (name, scope, int(bool(values["enabled"])), int(bool(values["auto_health_enabled"])),
                 int(values["failure_threshold"]), int(values["recovery_threshold"]),
                 str(values["description"]), now, now))
        return self.pool(cur.lastrowid)

    def update_pool(self, pool_id, **fields):
        allowed = {"name", "scope", "enabled", "auto_health_enabled", "failure_threshold",
                   "recovery_threshold", "description"}
        if set(fields) - allowed:
            raise ValueError("字段不可写")
        if not fields:
            return self.pool(pool_id)
        sets, args = [], []
        for name, value in fields.items():
            sets.append("%s = ?" % name)
            if name in {"enabled", "auto_health_enabled", "failure_threshold", "recovery_threshold"}:
                value = int(value)
            else:
                value = str(value)
            args.append(value)
        args.extend((time.time(), pool_id))
        self.execute("UPDATE pools SET %s, updated_at=? WHERE id=?" % ", ".join(sets), tuple(args))
        return self.pool(pool_id)

    def set_pool_channels(self, pool_id, channels):
        with self.transaction():
            pool = self.pool(pool_id)
            if pool is None:
                raise ValueError("池不存在")
            rows, priorities, channel_ids = [], set(), set()
            for item in channels:
                channel_id, priority = int(item["channel_id"]), int(item["priority"])
                if channel_id in channel_ids or priority in priorities:
                    raise ValueError("渠道或优先级重复")
                channel_ids.add(channel_id)
                priorities.add(priority)
                channel = _row_to_dict(self.one("SELECT * FROM channels WHERE id=?", (channel_id,)))
                if channel is None:
                    raise ValueError("渠道不存在")
                scopes = {row[0] for row in self.query(
                    "SELECT DISTINCT scope FROM channel_accounts WHERE channel_id=?", (channel_id,))}
                if scopes - {pool["scope"]}:
                    raise ValueError("渠道范围与池不一致")
                rows.append((pool_id, channel_id, priority, int(bool(item.get("enabled", True)))))
            self.execute("DELETE FROM pool_channels WHERE pool_id=?", (pool_id,))
            self.executemany("INSERT INTO pool_channels(pool_id, channel_id, priority, enabled) "
                             "VALUES(?,?,?,?)", rows)
            result = [_row_to_dict(row) for row in self.query(
                "SELECT * FROM pool_channels WHERE pool_id=? ORDER BY priority", (pool_id,))]
        return result

    def set_pool_members(self, pool_id, members):
        with self.transaction():
            pool = self.pool(pool_id)
            if pool is None:
                raise ValueError("池不存在")
            rows, seen = [], set()
            for position, item in enumerate(members):
                account_id = int(item["account_id"])
                if account_id in seen:
                    raise ValueError("账号重复")
                seen.add(account_id)
                account = _row_to_dict(self.one(
                    """SELECT a.*, c.id AS channel_id FROM channel_accounts a
                       JOIN channels c ON c.id=a.channel_id WHERE a.id=?""", (account_id,)))
                if account is None:
                    raise ValueError("账号不存在")
                if account["scope"] != pool["scope"]:
                    raise ValueError("账号范围与池不一致")
                owner = self.value("SELECT pool_id FROM pool_members WHERE account_id=?", (account_id,))
                if owner is not None and int(owner) != int(pool_id):
                    raise ValueError("同一账号只能属于一个池")
                rows.append((pool_id, account_id, int(item.get("weight", 1)),
                             int(bool(item.get("enabled", True))), int(item.get("position", position))))
                metadata = json.loads(account.get("metadata_json") or "{}")
                if not isinstance(metadata, dict):
                    metadata = {}
                if "desired_group" in item:
                    desired_group = str(item["desired_group"] or "")
                elif owner == int(pool_id) and "desired_group" in metadata:
                    desired_group = str(metadata["desired_group"] or "")
                else:
                    # 新加入/重新加入池时，以当前观察 group 初始化，不复活非池期旧期望。
                    desired_group = str(account["group_name"] or "")
                if len(desired_group) > 64:
                    raise ValueError("账号分组过长")
                metadata["desired_group"] = desired_group
                self.update_channel_account(account_id, metadata_json=json.dumps(
                    metadata, ensure_ascii=False))
            previous_member_ids = {row[0] for row in self.query(
                "SELECT account_id FROM pool_members WHERE pool_id=?", (pool_id,))}
            self.execute("DELETE FROM pool_members WHERE pool_id=?", (pool_id,))
            self.executemany("INSERT INTO pool_members(pool_id, account_id, weight, enabled, position) "
                             "VALUES(?,?,?,?,?)", rows)
            for account_id in previous_member_ids - seen:
                self._clear_desired_group(account_id)
            result = [_row_to_dict(row) for row in self.query(
                "SELECT * FROM pool_members WHERE pool_id=? ORDER BY position, account_id", (pool_id,))]
        return result

    def resolve_user_pool(self, user):
        pool_id = user.get("pool_id") if user else None
        if pool_id is None and user:
            plan = self.plan(user.get("plan"))
            pool_id = plan.get("pool_id") if plan else None
        if pool_id is not None:
            pool = self.pool(pool_id)
            if pool is not None:
                return pool
            return None
        rows = self.query("SELECT * FROM pools WHERE enabled=1 ORDER BY id")
        return _row_to_dict(rows[0]) if len(rows) == 1 else None

    def list_model_aliases(self):
        return [_row_to_dict(row) for row in self.query(
            "SELECT * FROM model_aliases ORDER BY canonical_model, channel_id, source_model")]

    def upsert_model_alias(self, canonical_model, channel_id, source_model, **fields):
        canonical_model = str(canonical_model).strip()
        source_model = str(source_model).strip()
        if not canonical_model or not source_model:
            raise ValueError("模型名称不能为空")
        if self.value("SELECT 1 FROM channels WHERE id=?", (channel_id,)) is None:
            raise ValueError("渠道不存在")
        allowed = {"display_name", "enabled", "note"}
        if set(fields) - allowed:
            raise ValueError("字段不可写：%s" % ", ".join(sorted(set(fields) - allowed)))
        values = {"display_name": "", "enabled": 1, "note": ""}
        values.update(fields)
        with self.transaction():
            self.execute(
                """INSERT INTO model_aliases(canonical_model, display_name, channel_id,
                                              source_model, enabled, note)
                   VALUES(?,?,?,?,?,?)
                   ON CONFLICT(canonical_model, channel_id, source_model) DO UPDATE SET
                     display_name=excluded.display_name, enabled=excluded.enabled, note=excluded.note""",
                (canonical_model, str(values["display_name"]), channel_id, source_model,
                 int(bool(values["enabled"])), str(values["note"])))
        return _row_to_dict(self.one(
            "SELECT * FROM model_aliases WHERE canonical_model=? AND channel_id=? AND source_model=?",
            (canonical_model, channel_id, source_model)))

    def upsert_model_source(self, model_id, channel_id, available=False, account_count=0,
                            last_seen_at=None):
        """只更新单个渠道来源，不替换同名模型在其他渠道的来源。"""
        if self.value("SELECT 1 FROM channels WHERE id=?", (channel_id,)) is None:
            raise ValueError("渠道不存在")
        with self.transaction():
            self.execute(
                """INSERT INTO model_sources(model_id, channel_id, available, account_count, last_seen_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(model_id, channel_id) DO UPDATE SET
                     available=excluded.available, account_count=excluded.account_count,
                     last_seen_at=excluded.last_seen_at""",
                (str(model_id), channel_id, int(bool(available)), int(account_count), last_seen_at))
        return _row_to_dict(self.one(
            "SELECT * FROM model_sources WHERE model_id=? AND channel_id=?",
            (str(model_id), channel_id)))

    def prune_channel_model_sources(self, channel_id, model_ids):
        """成功目录中已消失的模型只移除当前渠道来源；失败同步不得调用。"""
        model_ids = {str(item) for item in model_ids}
        with self.transaction():
            for row in self.query("SELECT model_id FROM model_sources WHERE channel_id=?",
                                  (channel_id,)):
                if str(row["model_id"]) not in model_ids:
                    self.execute("DELETE FROM model_sources WHERE model_id=? AND channel_id=?",
                                 (row["model_id"], channel_id))

    def replace_model_sources(self, model_id, sources):
        model_id = str(model_id).strip()
        if not model_id:
            raise ValueError("模型 ID 不能为空")
        with self.transaction():
            rows, seen = [], set()
            for item in sources:
                channel_id = int(item["channel_id"])
                if channel_id in seen:
                    raise ValueError("渠道重复")
                seen.add(channel_id)
                if self.value("SELECT 1 FROM channels WHERE id=?", (channel_id,)) is None:
                    raise ValueError("渠道不存在")
                rows.append((model_id, channel_id, int(bool(item.get("available", False))),
                             int(item.get("account_count", 0)), item.get("last_seen_at")))
            self.execute("DELETE FROM model_sources WHERE model_id=?", (model_id,))
            self.executemany("INSERT INTO model_sources(model_id, channel_id, available, "
                             "account_count, last_seen_at) VALUES(?,?,?,?,?)", rows)
            result = [_row_to_dict(row) for row in self.query(
                "SELECT * FROM model_sources WHERE model_id=? ORDER BY channel_id", (model_id,))]
        return result

    # ------------------------------------------------------------ API Key
    def list_api_keys(self, user_id):
        rows = self.query(
            """SELECT id, user_id, name, gateway_key_id, key_masked AS masked, state,
                      is_primary, created_at, updated_at, last_used_at
               FROM api_keys WHERE user_id = ? ORDER BY id DESC""",
            (int(user_id),))
        return [_row_to_dict(row) for row in rows]

    def api_key(self, user_id, gateway_key_id):
        row = self.one(
            """SELECT id, user_id, name, gateway_key_id, key_masked AS masked, key_digest,
                      state, is_primary, created_at, updated_at, last_used_at
               FROM api_keys WHERE user_id = ? AND gateway_key_id = ?""",
            (int(user_id), str(gateway_key_id or "")))
        return _row_to_dict(row)

    def api_key_by_digest(self, digest):
        """按 Key 明文摘要反查门户托管的 API Key 归属（用于 /v1 代理计量）。"""
        digest = str(digest or "").strip()
        if not digest:
            return None
        row = self.one(
            """SELECT id, user_id, name, gateway_key_id, key_masked AS masked, key_digest,
                      state, is_primary
               FROM api_keys WHERE key_digest = ? AND key_digest <> '' LIMIT 1""",
            (digest,))
        return _row_to_dict(row)

    def api_keys_missing_digest(self):
        return [_row_to_dict(row) for row in self.query(
            """SELECT id, user_id, name, gateway_key_id, state
               FROM api_keys WHERE key_digest IS NULL OR key_digest = '' ORDER BY id""")]

    def insert_api_key(self, user_id, name, gateway_key_id, masked, is_primary=False,
                       digest=""):
        now = time.time()
        with self.transaction():
            self.execute(
                """INSERT INTO api_keys(
                       user_id, name, gateway_key_id, key_masked, key_digest, state, is_primary,
                       created_at, updated_at)
                   VALUES(?,?,?,?,?,'active',?,?,?)""",
                (int(user_id), name, gateway_key_id, masked, digest or "", int(bool(is_primary)),
                 now, now))
            if is_primary:
                self.execute(
                    """UPDATE users SET key_id = ?, key_masked = ?, key_state = 'active',
                                       key_created_at = ?, updated_at = ? WHERE id = ?""",
                    (gateway_key_id, masked, now, now, int(user_id)))
        return self.api_key(user_id, gateway_key_id)

    def update_api_key(self, user_id, gateway_key_id, **fields):
        allowed = {"name", "key_masked", "state", "key_digest"}
        sets, args = [], []
        for name, value in fields.items():
            if name not in allowed:
                raise ValueError("字段不可写：%s" % name)
            sets.append("%s = ?" % name)
            args.append(value)
        if not sets:
            return self.api_key(user_id, gateway_key_id)
        sets.append("updated_at = ?")
        args.extend((time.time(), int(user_id), str(gateway_key_id)))
        with self.transaction():
            self.execute("UPDATE api_keys SET %s WHERE user_id = ? AND gateway_key_id = ?"
                         % ", ".join(sets), tuple(args))
        return self.api_key(user_id, gateway_key_id)

    def delete_api_key(self, user_id, gateway_key_id):
        with self.transaction():
            self.execute("DELETE FROM api_keys WHERE user_id = ? AND gateway_key_id = ?",
                         (int(user_id), str(gateway_key_id)))
            # 调用方已在删除前确认主 Key；删除后提升最早的备用 Key。
            row = self.one(
                """SELECT gateway_key_id, key_masked, state, created_at FROM api_keys
                   WHERE user_id = ? ORDER BY id ASC LIMIT 1""", (int(user_id),))
            if row:
                self.execute("UPDATE api_keys SET is_primary = 0 WHERE user_id = ?", (int(user_id),))
                self.execute("UPDATE api_keys SET is_primary = 1 WHERE user_id = ? AND gateway_key_id = ?",
                             (int(user_id), row["gateway_key_id"]))
                self.execute(
                    """UPDATE users SET key_id = ?, key_masked = ?, key_state = ?,
                                       key_created_at = ?, updated_at = ? WHERE id = ?""",
                    (row["gateway_key_id"], row["key_masked"], row["state"],
                     row["created_at"], time.time(), int(user_id)))
            else:
                self.execute(
                    """UPDATE users SET key_id = NULL, key_masked = '', key_state = 'none',
                                       key_created_at = NULL, updated_at = ? WHERE id = ?""",
                    (time.time(), int(user_id)))

    # ------------------------------------------------------------ 公告
    def _announcement_cached(self, user_id, scope, idempotency_key, request_hash):
        cached = self.idempotency_record(user_id, scope, idempotency_key)
        if not cached:
            return None
        if cached["request_hash"] != request_hash:
            raise AnnouncementError("同一幂等键不能用于不同请求", "idempotency_conflict", 409)
        if cached["status"] != 200:
            raise AnnouncementError("同一请求正在处理中，请稍后重试", "idempotency_pending", 409)
        return json.loads(cached["response_json"] or "{}")

    def create_announcement(self, actor, values, idempotency_key, request_hash, ip=""):
        now = time.time()
        with self.transaction():
            cached = self._announcement_cached(actor["id"], "announcement_admin_create",
                                               idempotency_key, request_hash)
            if cached is not None:
                return cached
            cur = self.execute(
                """INSERT INTO announcements(
                       title, content, pinned, enabled, starts_at, ends_at,
                       created_by, created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (values["title"], values["content"], int(values.get("pinned", False)),
                 int(values.get("enabled", True)), values.get("starts_at"),
                 values.get("ends_at"), actor["id"], now, now))
            row = _row_to_dict(self.one(
                "SELECT * FROM announcements WHERE id = ?", (int(cur.lastrowid),)))
            self.audit(actor["id"], actor["email"], "announcement_admin_create",
                       target=str(row["id"]), ip=ip, detail="创建公告 #%d" % row["id"])
            response = {"announcement": row}
            self.save_idempotency_record(actor["id"], "announcement_admin_create",
                                         idempotency_key, request_hash, response)
            return response

    def update_announcement(self, actor, announcement_id, values, idempotency_key,
                            request_hash, ip=""):
        with self.transaction():
            cached = self._announcement_cached(actor["id"], "announcement_admin_update",
                                               idempotency_key, request_hash)
            if cached is not None:
                return cached
            row = self.one("SELECT * FROM announcements WHERE id = ?", (int(announcement_id),))
            if row is None:
                raise AnnouncementError("公告不存在", "announcement_not_found", 404)
            if not values:
                raise AnnouncementError("没有需要更新的公告字段")
            starts_at = values.get("starts_at", row["starts_at"])
            ends_at = values.get("ends_at", row["ends_at"])
            if starts_at is not None and ends_at is not None and starts_at >= ends_at:
                raise AnnouncementError("结束时间必须晚于开始时间")
            sets, args = [], []
            for name in ("title", "content", "pinned", "enabled", "starts_at", "ends_at"):
                if name not in values:
                    continue
                value = values[name]
                if name in ("pinned", "enabled"):
                    value = int(bool(value))
                sets.append("%s = ?" % name)
                args.append(value)
            sets.append("updated_at = ?")
            args.extend((time.time(), int(announcement_id)))
            self.execute("UPDATE announcements SET %s WHERE id = ?" % ", ".join(sets),
                         tuple(args))
            row = _row_to_dict(self.one(
                "SELECT * FROM announcements WHERE id = ?", (int(announcement_id),)))
            self.audit(actor["id"], actor["email"], "announcement_admin_update",
                       target=str(announcement_id), ip=ip,
                       detail="更新公告 #%d" % int(announcement_id))
            response = {"announcement": row}
            self.save_idempotency_record(actor["id"], "announcement_admin_update",
                                         idempotency_key, request_hash, response)
            return response

    def delete_announcement(self, actor, announcement_id, idempotency_key, request_hash, ip=""):
        with self.transaction():
            cached = self._announcement_cached(actor["id"], "announcement_admin_delete",
                                               idempotency_key, request_hash)
            if cached is not None:
                return cached
            row = self.one("SELECT id FROM announcements WHERE id = ?", (int(announcement_id),))
            if row is None:
                raise AnnouncementError("公告不存在", "announcement_not_found", 404)
            self.execute("DELETE FROM announcements WHERE id = ?", (int(announcement_id),))
            self.audit(actor["id"], actor["email"], "announcement_admin_delete",
                       target=str(announcement_id), ip=ip,
                       detail="删除公告 #%d" % int(announcement_id))
            response = {"deleted": int(announcement_id)}
            self.save_idempotency_record(actor["id"], "announcement_admin_delete",
                                         idempotency_key, request_hash, response)
            return response

    def active_announcements(self, now=None, limit=100):
        now = time.time() if now is None else float(now)
        rows = self.query(
            """SELECT id, title, content, 'markdown' AS content_format, pinned,
                      starts_at, ends_at, created_at, updated_at
               FROM announcements
               WHERE enabled = 1 AND (starts_at IS NULL OR starts_at <= ?)
                 AND (ends_at IS NULL OR ends_at > ?)
               ORDER BY pinned DESC, created_at DESC, id DESC LIMIT ?""",
            (now, now, max(1, min(100, int(limit)))))
        return [_row_to_dict(row) for row in rows]

    def list_announcements(self, search="", enabled=None, pinned=None, state="",
                           limit=50, offset=0, now=None):
        now = time.time() if now is None else float(now)
        where, args = [], []
        if search:
            where.append("(title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\')")
            like = self._like_pattern(search)
            args.extend((like, like))
        if enabled is not None:
            where.append("enabled = ?")
            args.append(1 if enabled else 0)
        if pinned is not None:
            where.append("pinned = ?")
            args.append(1 if pinned else 0)
        if state == "upcoming":
            where.append("starts_at IS NOT NULL AND starts_at > ?")
            args.append(now)
        elif state == "active":
            where.append("enabled = 1 AND (starts_at IS NULL OR starts_at <= ?) "
                         "AND (ends_at IS NULL OR ends_at > ?)")
            args.extend((now, now))
        elif state == "expired":
            where.append("ends_at IS NOT NULL AND ends_at <= ?")
            args.append(now)
        clause = " WHERE " + " AND ".join(where) if where else ""
        total = int(self.value("SELECT COUNT(*) FROM announcements" + clause, tuple(args), 0))
        rows = self.query(
            """SELECT *, 'markdown' AS content_format FROM announcements%s
               ORDER BY pinned DESC, id DESC LIMIT ? OFFSET ?""" % clause,
            tuple(args + [int(limit), int(offset)]))
        return [_row_to_dict(row) for row in rows], total

    # ------------------------------------------------------------ 兑换码
    def _redeem_cached(self, user_id, scope, idempotency_key, request_hash):
        cached = self.idempotency_record(user_id, scope, idempotency_key)
        if not cached:
            return None
        if cached["request_hash"] != request_hash:
            raise RedeemError("同一幂等键不能用于不同请求", "idempotency_conflict", 409)
        if cached["status"] != 200:
            raise RedeemError("同一请求正在处理中，请稍后重试", "idempotency_pending", 409)
        return json.loads(cached["response_json"] or "{}")

    def create_redeem_codes(self, actor, codes, idempotency_key, request_hash, ip=""):
        now = time.time()
        with self.transaction():
            cached = self._redeem_cached(actor["id"], "redeem_admin_create",
                                         idempotency_key, request_hash)
            if cached is not None:
                return cached
            created = []
            for item in codes:
                cur = self.execute(
                    """INSERT INTO redeem_codes(code, kind, amount, plan_id, max_uses,
                           starts_at, expires_at, enabled, note, created_by, created_at, updated_at)
                       VALUES(?,?,?,?,?,?,?,1,?,?,?,?)""",
                    (item["code"], item["kind"], item["amount"], item["plan_id"],
                     item["max_uses"], item["starts_at"], item["expires_at"], item["note"],
                     actor["id"], now, now))
                created.append(_row_to_dict(self.one(
                    "SELECT * FROM redeem_codes WHERE id = ?", (int(cur.lastrowid),))))
            self.audit(actor["id"], actor["email"], "redeem_admin_create",
                       target=",".join(str(row["id"]) for row in created), ip=ip,
                       detail="生成 %d 张兑换码" % len(created))
            response = {"codes": created, "created": len(created)}
            self.save_idempotency_record(actor["id"], "redeem_admin_create", idempotency_key,
                                         request_hash, response)
            return response

    def list_redeem_codes(self, search="", kind="", enabled=None, limit=50, offset=0):
        where, args = [], []
        if search:
            where.append("(code LIKE ? ESCAPE '\\' COLLATE NOCASE "
                         "OR note LIKE ? ESCAPE '\\' COLLATE NOCASE)")
            like = self._like_pattern(search)
            args.extend((like, like))
        if kind in ("quota", "plan"):
            where.append("kind = ?")
            args.append(kind)
        if enabled is not None:
            where.append("enabled = ?")
            args.append(1 if enabled else 0)
        clause = " WHERE " + " AND ".join(where) if where else ""
        total = int(self.value("SELECT COUNT(*) FROM redeem_codes" + clause, tuple(args), 0))
        rows = self.query(
            "SELECT * FROM redeem_codes%s ORDER BY id DESC LIMIT ? OFFSET ?" % clause,
            tuple(args + [int(limit), int(offset)]))
        return [_row_to_dict(row) for row in rows], total

    def set_redeem_code_enabled(self, actor, code_id, enabled, idempotency_key,
                                request_hash, ip=""):
        with self.transaction():
            cached = self._redeem_cached(actor["id"], "redeem_admin_toggle",
                                         idempotency_key, request_hash)
            if cached is not None:
                return cached
            row = self.one("SELECT * FROM redeem_codes WHERE id = ?", (int(code_id),))
            if row is None:
                raise RedeemError("兑换码不存在", "redeem_code_not_found", 404)
            self.execute("UPDATE redeem_codes SET enabled = ?, updated_at = ? WHERE id = ?",
                         (1 if enabled else 0, time.time(), int(code_id)))
            row = _row_to_dict(self.one("SELECT * FROM redeem_codes WHERE id = ?", (int(code_id),)))
            self.audit(actor["id"], actor["email"], "redeem_admin_toggle",
                       target=str(code_id), ip=ip,
                       detail="%s兑换码 #%d" % ("启用" if enabled else "停用", int(code_id)))
            response = {"code": row}
            self.save_idempotency_record(actor["id"], "redeem_admin_toggle", idempotency_key,
                                         request_hash, response)
            return response

    def redeem_code(self, user_id, code, idempotency_key, request_hash, ip=""):
        now = time.time()
        user_id = int(user_id)
        code = str(code or "").strip().upper()
        with self.transaction():
            cached = self._redeem_cached(user_id, "redeem", idempotency_key, request_hash)
            if cached is not None:
                cached["replayed"] = True
                return cached
            # 幂等记录清理后仍以永久兑换事件兜底，避免同键重复兑换或返回 500。
            previous = self.one(
                "SELECT * FROM redeem_events WHERE user_id = ? AND idempotency_key = ?",
                (user_id, idempotency_key))
            if previous is not None:
                row = self.one("SELECT id FROM redeem_codes WHERE code = ? COLLATE NOCASE", (code,))
                if row is None or int(row["id"]) != int(previous["redeem_code_id"]):
                    raise RedeemError("同一幂等键不能用于不同请求", "idempotency_conflict", 409)
                return {"event": _row_to_dict(previous), "replayed": True,
                        "unlimited_preserved": (previous["kind"] == "quota"
                                                and int(previous["quota_after"]) == 0),
                        "user": {"id": user_id, "plan": previous["plan_after"],
                                 "quota_monthly_tokens": int(previous["quota_after"])}}
            # BEGIN IMMEDIATE 已串行化所有兑换写入；此时读取最新用户，不能使用事务外快照。
            user = self.user_by_id(user_id)
            if user is None:
                raise RedeemError("用户不存在", "not_found", 404)
            row = self.one("SELECT * FROM redeem_codes WHERE code = ? COLLATE NOCASE", (code,))
            if row is None:
                raise RedeemError("兑换码不存在", "redeem_code_not_found", 404)
            if not row["enabled"]:
                raise RedeemError("兑换码已停用", "redeem_code_disabled", 400)
            if row["starts_at"] is not None and now < row["starts_at"]:
                raise RedeemError("兑换码尚未生效", "redeem_code_not_started", 400)
            if row["expires_at"] is not None and now >= row["expires_at"]:
                raise RedeemError("兑换码已过期", "redeem_code_expired", 400)
            if row["used_count"] >= row["max_uses"]:
                raise RedeemError("兑换码次数已用完", "redeem_code_exhausted", 409)
            if user["status"] != "active":
                raise RedeemError("账户已停用，无法兑换", "account_suspended", 403)
            quota_before = int(user["quota_monthly_tokens"] or 0)
            plan_before = str(user.get("plan") or "free")
            fields = {}
            if row["kind"] == "quota":
                # 0 表示不限额度；兑换券被消耗，但不能把不限权益降级为有限额度。
                if quota_before > 0:
                    quota_after = quota_before + int(row["amount"])
                    fields["quota_monthly_tokens"] = quota_after
                else:
                    quota_after = 0
            else:
                plan = self.plan(row["plan_id"])
                if not plan or not int(plan.get("enabled") or 0):
                    raise RedeemError("套餐不存在或已停用", "redeem_plan_unavailable", 400)
                if plans.plan_rank(row["plan_id"]) <= plans.plan_rank(plan_before):
                    raise RedeemError("套餐券只能升级到更高档位", "redeem_plan_not_upgrade", 409)
                quota_after = int(plan["monthly_tokens"])
                fields.update(plan=row["plan_id"], quota_monthly_tokens=quota_after,
                              concurrency_limit=int(plan["concurrency_limit"]))
            cur = self.execute(
                """UPDATE redeem_codes SET used_count = used_count + 1, updated_at = ?
                   WHERE id = ? AND enabled = 1 AND used_count < max_uses
                     AND (starts_at IS NULL OR starts_at <= ?)
                     AND (expires_at IS NULL OR expires_at > ?)""",
                (now, int(row["id"]), now, now))
            if cur.rowcount != 1:
                raise RedeemError("兑换码已失效或次数用完", "redeem_code_unavailable", 409)
            fields["updated_at"] = now
            self.execute("UPDATE users SET %s WHERE id = ?" % ", ".join(
                "%s = ?" % name for name in fields), tuple(fields.values()) + (user_id,))
            event_cur = self.execute(
                """INSERT INTO redeem_events(redeem_code_id, user_id, kind, amount, plan_before,
                           plan_after, quota_before, quota_after, idempotency_key, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (int(row["id"]), user_id, row["kind"], int(row["amount"]), plan_before,
                 str(fields.get("plan") or plan_before), quota_before, quota_after,
                 idempotency_key, now))
            event = _row_to_dict(self.one(
                "SELECT * FROM redeem_events WHERE id = ?", (int(event_cur.lastrowid),)))
            audit_id = self.audit(user["id"], user["email"], "redeem", target=str(row["id"]), ip=ip,
                                  detail="兑换%s #%d" % (row["kind"], int(row["id"])))
            response = {
                "event": event, "replayed": False,
                "unlimited_preserved": row["kind"] == "quota" and quota_before == 0,
                "user": {"id": user_id, "plan": event["plan_after"],
                         "quota_monthly_tokens": quota_after},
                "_audit_id": audit_id,
            }
            self.save_idempotency_record(user["id"], "redeem", idempotency_key,
                                         request_hash, response)
            return response

    def idempotency_record(self, user_id, scope, idempotency_key):
        row = self.one(
            """SELECT request_hash, response_json, status, created_at, expires_at
               FROM idempotency_records
               WHERE user_id = ? AND scope = ? AND idempotency_key = ? AND expires_at > ?""",
            (int(user_id), scope, str(idempotency_key), time.time()))
        return _row_to_dict(row)

    def reserve_idempotency_record(self, user_id, scope, idempotency_key, request_hash,
                                   pending_response, ttl_seconds=86400):
        """在网关副作用前抢占幂等键；返回是否为新抢占。"""
        now = time.time()
        with self.transaction():
            self.execute(
                """DELETE FROM idempotency_records
                   WHERE user_id = ? AND scope = ? AND idempotency_key = ? AND expires_at <= ?""",
                (int(user_id), scope, str(idempotency_key), now))
            cur = self.execute(
                """INSERT OR IGNORE INTO idempotency_records(
                       user_id, scope, idempotency_key, request_hash, response_json, status,
                       created_at, expires_at)
                   VALUES(?,?,?,?,?,102,?,?)""",
                (int(user_id), scope, str(idempotency_key), request_hash,
                 json.dumps(pending_response, ensure_ascii=False, separators=(",", ":")),
                 now, now + int(ttl_seconds)))
            return cur.rowcount == 1

    def start_idempotency_record(self, user_id, scope, idempotency_key):
        cur = self.execute(
            """UPDATE idempotency_records SET status = 103
               WHERE user_id = ? AND scope = ? AND idempotency_key = ? AND status IN (102, 103)""",
            (int(user_id), scope, str(idempotency_key)))
        return cur.rowcount == 1

    def update_pending_idempotency_record(self, user_id, scope, idempotency_key, pending_response):
        cur = self.execute(
            """UPDATE idempotency_records SET response_json = ?
               WHERE user_id = ? AND scope = ? AND idempotency_key = ? AND status IN (102, 103)""",
            (json.dumps(pending_response, ensure_ascii=False, separators=(",", ":")),
             int(user_id), scope, str(idempotency_key)))
        return cur.rowcount == 1

    def confirm_idempotency_record(self, user_id, scope, idempotency_key):
        """仅在网关调用确认成功后标记，可重复确认。"""
        cur = self.execute(
            """UPDATE idempotency_records SET status = 104
               WHERE user_id = ? AND scope = ? AND idempotency_key = ? AND status IN (102, 103, 104)""",
            (int(user_id), scope, str(idempotency_key)))
        return cur.rowcount == 1

    def delete_idempotency_record(self, user_id, scope, idempotency_key):
        self.execute(
            """DELETE FROM idempotency_records
               WHERE user_id = ? AND scope = ? AND idempotency_key = ?""",
            (int(user_id), scope, str(idempotency_key)))

    def prune_idempotency_records(self, now=None):
        self.execute("DELETE FROM idempotency_records WHERE expires_at < ?",
                     (now or time.time(),))

    def save_idempotency_record(self, user_id, scope, idempotency_key, request_hash,
                                response, status=200, ttl_seconds=86400):
        now = time.time()
        with self.transaction():
            self.execute(
                """INSERT INTO idempotency_records(
                       user_id, scope, idempotency_key, request_hash, response_json, status,
                       created_at, expires_at)
                   VALUES(?,?,?,?,?,?,?,?)
                   ON CONFLICT(user_id, scope, idempotency_key) DO UPDATE SET
                       request_hash = excluded.request_hash, response_json = excluded.response_json,
                       status = excluded.status, created_at = excluded.created_at,
                       expires_at = excluded.expires_at""",
                (int(user_id), scope, str(idempotency_key), request_hash,
                 json.dumps(response, ensure_ascii=False, separators=(",", ":")), int(status),
                 now, now + int(ttl_seconds)))

    # ------------------------------------------------------------ sessions
    def create_session(self, token_hash, user_id, csrf, ttl_seconds, ip="", ua=""):
        now = time.time()
        self.execute(
            """INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen, expires_at, ip, ua)
               VALUES(?,?,?,?,?,?,?,?)""",
            (token_hash, user_id, csrf, now, now, now + ttl_seconds, ip, ua[:300]),
        )

    def session(self, token_hash):
        return _row_to_dict(self.one("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)))

    def touch_session(self, token_hash, last_seen, expires_at=None):
        if expires_at is None:
            self.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
                         (last_seen, token_hash))
        else:
            self.execute("UPDATE sessions SET last_seen = ?, expires_at = ? WHERE token_hash = ?",
                         (last_seen, expires_at, token_hash))

    def delete_session(self, token_hash):
        self.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_user_sessions(self, user_id, keep_hash=None):
        if keep_hash:
            self.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?",
                         (user_id, keep_hash))
        else:
            self.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def prune_sessions(self, now=None):
        self.execute("DELETE FROM sessions WHERE expires_at < ?", (now or time.time(),))

    # ------------------------------------------------------------ 验证码
    def create_code(self, email, purpose, code_hash, ttl_seconds, ip="", fp=""):
        now = time.time()
        self.execute("UPDATE email_codes SET used_at = ? WHERE email = ? AND purpose = ? AND used_at IS NULL",
                     (now, email, purpose))
        cur = self.execute(
            """INSERT INTO email_codes(email, purpose, code_hash, created_at, expires_at, ip, fp)
               VALUES(?,?,?,?,?,?,?)""",
            (email, purpose, code_hash, now, now + ttl_seconds, ip, fp),
        )
        return int(cur.lastrowid)

    def latest_code(self, email, purpose):
        return _row_to_dict(self.one(
            "SELECT * FROM email_codes WHERE email = ? AND purpose = ? ORDER BY id DESC LIMIT 1",
            (email, purpose)))

    def code_recent_count(self, email, purpose, since):
        return int(self.value(
            "SELECT COUNT(*) FROM email_codes WHERE email = ? AND purpose = ? AND created_at >= ?",
            (email, purpose, since), 0))

    def bump_code_attempts(self, code_id, max_attempts=None):
        """原子累加尝试次数。

        SQLite 写事务串行化读取与递增，避免并发请求同时绕过上限。
        返回值：递增后的 attempts；已消费或已达上限返回 -1；记录不存在返回 None。
        """
        with self.transaction():
            row = self.one("SELECT attempts, used_at FROM email_codes WHERE id = ?", (int(code_id),))
            if row is None:
                return None
            attempts = int(row["attempts"] or 0)
            if row["used_at"] is not None:
                return -1
            if max_attempts is not None and attempts >= int(max_attempts):
                return -1
            self.execute(
                "UPDATE email_codes SET attempts = attempts + 1 "
                "WHERE id = ? AND used_at IS NULL AND attempts < ?",
                (int(code_id), (int(max_attempts) if max_attempts is not None else 10 ** 6)))
            latest = self.one("SELECT attempts FROM email_codes WHERE id = ?", (int(code_id),))
            return int(latest["attempts"] or 0) if latest is not None else attempts + 1

    def delete_code(self, code_id):
        self.execute("DELETE FROM email_codes WHERE id = ?", (int(code_id),))

    def use_code(self, code_id):
        self.execute("UPDATE email_codes SET used_at = ? WHERE id = ?", (time.time(), code_id))

    def prune_codes(self, now=None):
        cutoff = (now or time.time()) - 7 * 86400
        self.execute("DELETE FROM email_codes WHERE created_at < ?", (cutoff,))
        self.prune_otp_challenges(cutoff)

    # ------------------------------------------------------------ 邮箱 OTP 挑战
    def prune_otp_challenges(self, cutoff):
        """清理已消费、已过期及超过保留期的挑战。"""
        return self.execute(
            """DELETE FROM email_otp_challenges
               WHERE consumed_at IS NOT NULL OR expires_at < ? OR created_at < ?""",
            (time.time(), cutoff)).rowcount

    def create_otp_challenge(self, email, purpose, action, session_hash, code_hash,
                             ttl_seconds, ip, ua, max_attempts=5,
                             invalidate_previous=True):
        """散列入库；发信流程可暂缓旧挑战失效，以便失败时保留旧挑战。"""
        now = time.time()
        with self.transaction():
            if invalidate_previous:
                self.invalidate_otp_challenges(email, purpose, None, now)
            cur = self.execute(
                """INSERT INTO email_otp_challenges(
                       email, purpose, action, session_hash, code_hash,
                       created_at, expires_at, ip, ua, max_attempts)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (email, purpose, action, session_hash, code_hash, now,
                 now + float(ttl_seconds), ip, str(ua or "")[:300], int(max_attempts)))
        return int(cur.lastrowid)

    def invalidate_otp_challenges(self, email, purpose, keep_id, consumed_at=None):
        """使旧挑战失效；给定 keep_id 时保留该挑战及更新的挑战。"""
        sql = """UPDATE email_otp_challenges SET consumed_at = ?
                 WHERE email = ? COLLATE NOCASE AND purpose = ? AND consumed_at IS NULL"""
        args = [consumed_at if consumed_at is not None else time.time(), email, purpose]
        if keep_id is not None:
            sql += " AND id < ?"
            args.append(int(keep_id))
        return self.execute(sql, tuple(args)).rowcount

    def delete_otp_challenge(self, challenge_id):
        return self.execute("DELETE FROM email_otp_challenges WHERE id = ?",
                            (challenge_id,)).rowcount

    def otp_challenge(self, challenge_id):
        return _row_to_dict(self.one(
            "SELECT * FROM email_otp_challenges WHERE id = ?", (challenge_id,)))

    def bump_otp_attempts(self, challenge_id):
        """单条条件更新原子递增；超限或已消费时返回 0。"""
        row = self.one(
            """UPDATE email_otp_challenges SET attempts = attempts + 1
               WHERE id = ? AND consumed_at IS NULL AND attempts < max_attempts
               RETURNING attempts""", (challenge_id,))
        return int(row[0]) if row is not None else 0

    def consume_otp_challenge(self, challenge_id):
        cur = self.execute(
            """UPDATE email_otp_challenges SET consumed_at = ?
               WHERE id = ? AND consumed_at IS NULL""",
            (time.time(), challenge_id))
        return cur.rowcount == 1

    # ------------------------------------------------------------ 待验证注册
    def upsert_pending(self, email, password_hash, ip, fp, ua, referral_invite_code=""):
        now = time.time()
        self.execute(
            """INSERT INTO pending_signups(email, password_hash, ip, fp, ua, referral_invite_code,
                                         created_at, updated_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(email) DO UPDATE SET
                 password_hash = excluded.password_hash, ip = excluded.ip,
                 fp = excluded.fp, ua = excluded.ua,
                 referral_invite_code = excluded.referral_invite_code,
                 updated_at = excluded.updated_at""",
            (email, password_hash, ip, fp, ua[:300], str(referral_invite_code or "").strip(), now, now),
        )

    def pending(self, email):
        return _row_to_dict(self.one("SELECT * FROM pending_signups WHERE email = ? COLLATE NOCASE", (email,)))

    def delete_pending(self, email):
        self.execute("DELETE FROM pending_signups WHERE email = ? COLLATE NOCASE", (email,))

    # ------------------------------------------------------------ 注册计数
    def add_registration(self, user_id, email, ip, fp):
        self.execute("INSERT INTO registrations(user_id, email, ip, fp, created_at) VALUES(?,?,?,?,?)",
                     (user_id, email, ip, fp, time.time()))

    def count_registrations(self, field, value, since):
        if field not in ("ip", "fp"):
            raise ValueError("field")
        return int(self.value(
            "SELECT COUNT(*) FROM registrations WHERE %s = ? AND created_at >= ?" % field,
            (value, since), 0))

    # ------------------------------------------------------------ 套餐
    def plans(self):
        rows = self.query("SELECT * FROM plans ORDER BY sort, id")
        return {row["id"]: _row_to_dict(row) for row in rows}

    def plan(self, plan_id):
        return _row_to_dict(self.one("SELECT * FROM plans WHERE id = ?", (plan_id,)))

    def set_plan(self, plan_id, **fields):
        allowed = {"name", "monthly_tokens", "daily_tokens", "concurrency_limit",
                   "enabled", "sort", "pool_id", "price_month_cents", "price_year_cents"}
        sets, args = [], []
        for name, value in fields.items():
            if name not in allowed:
                raise ValueError(name)
            sets.append("%s = ?" % name)
            args.append(str(value) if name == "name" else
                        None if name == "pool_id" and value in (None, "") else int(value))
        if not sets:
            return
        args.append(plan_id)
        self.execute("UPDATE plans SET %s WHERE id = ?" % ", ".join(sets), tuple(args))

    # ------------------------------------------------------------ 支付通道与商品
    def payment_channels(self, only_enabled=False):
        sql = "SELECT * FROM payment_channels"
        if only_enabled:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY sort ASC, id ASC"
        return [dict(row) for row in self.query(sql)]

    def payment_channel(self, channel_id):
        row = self.one("SELECT * FROM payment_channels WHERE id = ?", (int(channel_id),))
        return dict(row) if row is not None else None

    def create_payment_channel(self, provider, name, enabled=True, sort=0,
                               config=None, secrets=None):
        now = time.time()
        cur = self.execute(
            """INSERT INTO payment_channels(
                   provider, name, enabled, sort, config_json, secrets_json,
                   created_at, updated_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (str(provider).strip(), str(name).strip(), 1 if enabled else 0, int(sort),
             self._json_field(config if config is not None else {}),
             self._json_field(secrets if secrets is not None else {}), now, now))
        return self.payment_channel(cur.lastrowid)

    def update_payment_channel(self, channel_id, **fields):
        allowed = {"provider", "name", "enabled", "sort", "config", "secrets"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError("字段不可写：%s" % ", ".join(sorted(unknown)))
        sets, args = [], []
        for name, value in fields.items():
            if name == "config":
                sets.append("config_json = ?")
                args.append(self._json_field(value))
            elif name == "secrets":
                sets.append("secrets_json = ?")
                args.append(self._json_field(value))
            elif name in ("enabled",):
                sets.append("%s = ?" % name)
                args.append(1 if value else 0)
            elif name == "sort":
                sets.append("sort = ?")
                args.append(int(value))
            elif name in ("provider", "name"):
                sets.append("%s = ?" % name)
                args.append(str(value).strip())
        if not sets:
            return self.payment_channel(channel_id)
        sets.append("updated_at = ?")
        args.append(time.time())
        args.append(int(channel_id))
        self.execute("UPDATE payment_channels SET %s WHERE id = ?" % ", ".join(sets),
                     tuple(args))
        return self.payment_channel(channel_id)

    def delete_payment_channel(self, channel_id):
        self.execute("DELETE FROM payment_channels WHERE id = ?", (int(channel_id),))

    def payment_channel_order_count(self, channel_id):
        return int(self.value(
            "SELECT COUNT(*) FROM payment_orders WHERE channel_id = ?",
            (int(channel_id),), 0))

    def payment_addons(self, only_enabled=False):
        sql = "SELECT * FROM payment_addons"
        if only_enabled:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY sort ASC, id ASC"
        return [dict(row) for row in self.query(sql)]

    def payment_addon(self, addon_id):
        row = self.one("SELECT * FROM payment_addons WHERE id = ?", (str(addon_id),))
        return dict(row) if row is not None else None

    def upsert_payment_addon(self, addon_id, title, tokens, amount_cents,
                             enabled=True, sort=0):
        now = time.time()
        self.execute(
            """INSERT INTO payment_addons(
                   id, title, tokens, amount_cents, enabled, sort, created_at, updated_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
                   title=excluded.title, tokens=excluded.tokens,
                   amount_cents=excluded.amount_cents, enabled=excluded.enabled,
                   sort=excluded.sort, updated_at=excluded.updated_at""",
            (str(addon_id).strip(), str(title).strip(), int(tokens), int(amount_cents),
             1 if enabled else 0, int(sort), now, now))
        return self.payment_addon(addon_id)

    def delete_payment_addon(self, addon_id):
        self.execute("DELETE FROM payment_addons WHERE id = ?", (str(addon_id),))

    def payment_addon_reference_count(self, addon_id):
        """历史订单/加量包购买快照引用数；被引用过的商品只能停用不能删除。"""
        return int(self.value(
            """SELECT COUNT(*) FROM payment_orders
               WHERE product_type = 'addon'
                 AND CASE WHEN json_valid(snapshot_json)
                          THEN json_extract(snapshot_json, '$.addon_id') = ?
                          ELSE 0 END""",
            (str(addon_id),), 0))

    # ------------------------------------------------------------ 网关
    @staticmethod
    def _public_gateway(row):
        if row is None:
            return None
        item = _row_to_dict(row)
        if "panel_password" in item:
            item["panel_password_set"] = int(bool(item.pop("panel_password")))
        else:
            item["panel_password_set"] = int(bool(item.get("panel_password_set")))
        return item

    def list_gateways(self, only_enabled=False):
        sql = """SELECT id, name, base_url, public_base_url, realm, weight, usage_dir,
                        enabled, verify_tls, sort, last_health_at, last_health_ok, last_error,
                        created_at, updated_at,
                        (panel_password <> '') AS panel_password_set
                   FROM gateways
                  WHERE deleted_at IS NULL"""
        args = ()
        if only_enabled:
            sql += " AND enabled = 1"
        sql += " ORDER BY sort ASC, id ASC"
        return [self._public_gateway(row) for row in self.query(sql, args)]

    def gateway(self, gateway_id):
        """返回网关完整内部行，供客户端构造使用；对外列表不要直接返回此结果。"""
        return _row_to_dict(self.one("SELECT * FROM gateways WHERE id = ?", (gateway_id,)))

    def _decrement_migration_event_daily(self, conn, events):
        daily = {}
        for event in events:
            key = (event["day"], event["user_id"], event["served_model"])
            item = daily.setdefault(key, {
                "requests": 0, "errors": 0, "prompt_tokens": 0,
                "prompt_known_count": 0, "completion_tokens": 0,
                "completion_known_count": 0, "total_tokens": 0,
                "total_known_count": 0, "standard_tokens": 0,
                "standard_known_count": 0, "credit": 0.0, "credit_known_count": 0,
                "cost_cny": 0.0, "cost_known_count": 0,
                "cache_read_tokens": 0, "cache_read_known_count": 0,
                "cache_write_tokens": 0, "cache_write_known_count": 0,
                "reasoning_tokens": 0, "reasoning_known_count": 0,
                "elapsed_sum_ms": 0.0, "elapsed_known_count": 0,
                "ttft_sum_ms": 0.0, "ttft_known_count": 0,
                "retry_sum": 0, "retry_known_count": 0,
                "fallback_count": 0, "fallback_known_count": 0,
            })
            count = max(1, int(event.get("request_count") or 1))
            try:
                failed = int(event.get("status") or 0) >= 400
            except (TypeError, ValueError):
                failed = False
            item["requests"] += count
            item["errors"] += count if failed or event.get("outcome") in (
                "failed", "client_aborted", "upstream_aborted") else 0
            for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
                if event.get(field) is not None:
                    item[field] += event[field] * count
                    item[field.replace("_tokens", "_known_count")] += count
            if event.get("total_tokens") is not None:
                item["standard_tokens"] += (event.get("standard_tokens") or 0) * count
                item["standard_known_count"] += count
            for field, known_field in (
                    ("credit", "credit_known_count"), ("cost_cny", "cost_known_count"),
                    ("cache_read_tokens", "cache_read_known_count"),
                    ("cache_write_tokens", "cache_write_known_count"),
                    ("reasoning_tokens", "reasoning_known_count")):
                if event.get(field) is not None:
                    item[field] += event[field] * count
                    item[known_field] += count
            for field, sum_field in (("elapsed_ms", "elapsed_sum_ms"),
                                     ("ttft_ms", "ttft_sum_ms")):
                if event.get(field) is not None:
                    item[sum_field] += event[field]
                    item[field.replace("_ms", "_known_count")] += 1
            if event.get("retry_count") is not None:
                item["retry_sum"] += event["retry_count"] * count
                item["retry_known_count"] += count
            if event.get("fallback_known"):
                item["fallback_known_count"] += count
                if event.get("fallback_from"):
                    item["fallback_count"] += count

        for key, contribution in daily.items():
            row = conn.execute(
                "SELECT * FROM usage_event_daily WHERE day = ? AND user_id = ? AND model = ?",
                key).fetchone()
            if row is None:
                continue
            updates = {}
            for field in ("requests", "errors", "fallback_count", "fallback_known_count"):
                updates[field] = max(0, int(row[field] or 0) - contribution[field])
            for field, known_field in (
                    ("prompt_tokens", "prompt_known_count"),
                    ("completion_tokens", "completion_known_count"),
                    ("total_tokens", "total_known_count"),
                    ("standard_tokens", "standard_known_count"),
                    ("credit", "credit_known_count"), ("cost_cny", "cost_known_count"),
                    ("cache_read_tokens", "cache_read_known_count"),
                    ("cache_write_tokens", "cache_write_known_count"),
                    ("reasoning_tokens", "reasoning_known_count"),
                    ("elapsed_sum_ms", "elapsed_known_count"),
                    ("ttft_sum_ms", "ttft_known_count"),
                    ("retry_sum", "retry_known_count")):
                known = max(0, int(row[known_field] or 0) - contribution[known_field])
                updates[known_field] = known
                updates[field] = (None if known == 0 else
                                  max(0, (row[field] or 0) - contribution[field]))
            conn.execute(
                "UPDATE usage_event_daily SET %s WHERE day = ? AND user_id = ? AND model = ?" %
                ", ".join("%s = ?" % field for field in updates),
                tuple(updates.values()) + key)

    def _decrement_migration_usage_daily(self, conn, events, legacy_rows):
        daily = {}

        def add(row, values):
            key = (row["day"], row["user_id"], row.get("model") or row["served_model"])
            item = daily.setdefault(key, {field: 0 for field in (
                "requests", "errors", "prompt_tokens", "completion_tokens",
                "total_tokens", "standard_tokens", "credit")})
            for field, value in values.items():
                item[field] += value

        for event in events:
            count = max(1, int(event.get("request_count") or 1))
            try:
                failed = int(event.get("status") or 0) >= 400
            except (TypeError, ValueError):
                failed = False
            add(event, {
                "requests": count,
                "errors": count if failed or event.get("outcome") in (
                    "failed", "client_aborted", "upstream_aborted") else 0,
                "prompt_tokens": (event.get("prompt_tokens") or 0) * count,
                "completion_tokens": (event.get("completion_tokens") or 0) * count,
                "total_tokens": (event.get("total_tokens") or 0) * count,
                "standard_tokens": (event.get("standard_tokens") or 0) * count,
                "credit": (event.get("credit") or 0) * count,
            })
        for row in legacy_rows:
            add(row, {field: row.get(field) or 0 for field in (
                "requests", "errors", "prompt_tokens", "completion_tokens",
                "total_tokens", "standard_tokens", "credit")})

        for key, contribution in daily.items():
            row = conn.execute(
                "SELECT * FROM usage_daily WHERE day = ? AND user_id = ? AND model = ?",
                key).fetchone()
            if row is None:
                continue
            updates = {field: max(0, (row[field] or 0) - contribution[field])
                       for field in contribution}
            conn.execute(
                "UPDATE usage_daily SET %s WHERE day = ? AND user_id = ? AND model = ?" %
                ", ".join("%s = ?" % field for field in updates),
                tuple(updates.values()) + key)

    def migrate_legacy_gateway_usage(self, gateway_id):
        """单网关升级时，把 gateway_id=0 的旧用量和全局游标归入默认网关。"""
        gateway_id = int(gateway_id or 0)
        with self.transaction():
            conn = self._connect()
            gateway_ids = [int(row[0]) for row in conn.execute(
                "SELECT id FROM gateways WHERE deleted_at IS NULL")]
            if len(gateway_ids) != 1 or gateway_ids[0] != gateway_id:
                return False
            discarded_events = [dict(row) for row in conn.execute(
                """SELECT * FROM usage_events
                   WHERE gateway_id = ? AND EXISTS (
                       SELECT 1 FROM usage_events old
                       WHERE old.gateway_id = 0 AND old.source = usage_events.source
                         AND old.source_event_key = usage_events.source_event_key)""",
                (gateway_id,))]
            discarded_legacy = {}
            for row in conn.execute(
                    """SELECT rowid AS migration_rowid, * FROM usage_legacy_only
                       WHERE gateway_id = ? AND EXISTS (
                           SELECT 1 FROM usage_legacy_only old
                           WHERE old.gateway_id = 0 AND old.source = usage_legacy_only.source
                             AND old.source_event_key = usage_legacy_only.source_event_key)""",
                    (gateway_id,)):
                discarded_legacy[row["migration_rowid"]] = dict(row)
            for row in conn.execute(
                    """SELECT rowid AS migration_rowid, * FROM usage_legacy_only
                       WHERE (gateway_id = 0 OR gateway_id = ?) AND EXISTS (
                           SELECT 1 FROM usage_events event
                           WHERE event.gateway_id IN (0, ?)
                             AND event.source = usage_legacy_only.source
                             AND event.source_event_key = usage_legacy_only.source_event_key)""",
                    (gateway_id, gateway_id)):
                discarded_legacy[row["migration_rowid"]] = dict(row)
            self._decrement_migration_event_daily(conn, discarded_events)
            self._decrement_migration_usage_daily(
                conn, discarded_events, list(discarded_legacy.values()))

            # 同身份旧事件替换目标事件；同身份旧 legacy 替换目标 legacy。
            conn.execute(
                """DELETE FROM usage_events
                   WHERE gateway_id = ? AND EXISTS (
                       SELECT 1 FROM usage_events old
                       WHERE old.gateway_id = 0 AND old.source = usage_events.source
                         AND old.source_event_key = usage_events.source_event_key)""",
                (gateway_id,))
            conn.execute("UPDATE usage_events SET gateway_id = ? WHERE gateway_id = 0",
                         (gateway_id,))
            conn.execute(
                """DELETE FROM usage_legacy_only
                   WHERE gateway_id = ? AND EXISTS (
                       SELECT 1 FROM usage_legacy_only old
                       WHERE old.gateway_id = 0 AND old.source = usage_legacy_only.source
                         AND old.source_event_key = usage_legacy_only.source_event_key)""",
                (gateway_id,))
            # 精确事件优先于 legacy-only，包括尚未迁移的 gateway_id=0 旧行。
            conn.execute(
                """DELETE FROM usage_legacy_only
                   WHERE (gateway_id = 0 OR gateway_id = ?) AND EXISTS (
                       SELECT 1 FROM usage_events event
                       WHERE event.gateway_id = ? AND event.source = usage_legacy_only.source
                         AND event.source_event_key = usage_legacy_only.source_event_key)""",
                (gateway_id, gateway_id))
            conn.execute("UPDATE usage_legacy_only SET gateway_id = ? WHERE gateway_id = 0",
                         (gateway_id,))
            for name in (
                    "usage_state", "usage_event_state", "usage_event_backfill",
                    "usage_event_backfill_by_source", "usage_http_cursor",
                    "usage_http_quota_compensation", "usage_http_cursor_per_key_migrated",
                    "usage_sqlite_cursor"):
                target = "%s:%d" % (name, gateway_id)
                if conn.execute("SELECT 1 FROM settings WHERE k = ?", (target,)).fetchone():
                    continue
                row = conn.execute("SELECT v FROM settings WHERE k = ?", (name,)).fetchone()
                if row is not None:
                    conn.execute("INSERT INTO settings(k, v) VALUES(?, ?)", (target, row[0]))
            return True

    def upsert_gateway(self, gateway_id=None, name=None, base_url=None,
                       public_base_url=None, panel_password=None, realm=None, weight=None,
                       usage_dir=None, enabled=None, sort=None, verify_tls=None):
        """新增或更新网关；panel_password=None 表示保留原口令，空字符串表示清空。"""
        now = time.time()
        with self.transaction():
            conn = self._connect()
            row = None
            if gateway_id is not None:
                row = conn.execute("SELECT * FROM gateways WHERE id = ? AND deleted_at IS NULL",
                                   (gateway_id,)).fetchone()
            elif base_url:
                # base_url 全局唯一；命中软删除墓碑时恢复原行，避免裸 UNIQUE 冲突。
                row = conn.execute("SELECT * FROM gateways WHERE base_url = ?",
                                   (str(base_url).strip(),)).fetchone()
            if row is not None:
                gateway_id = int(row["id"])
            if row is None:
                if gateway_id is not None:
                    raise ValueError("网关不存在：%s" % gateway_id)
                if not name or not str(name).strip() or not base_url or not str(base_url).strip():
                    raise ValueError("网关名称和地址不能为空")
                cursor = conn.execute(
                    """INSERT INTO gateways(
                           name, base_url, public_base_url, panel_password, realm, weight,
                           usage_dir, enabled, verify_tls, sort, created_at, updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (str(name).strip(), str(base_url).strip(), public_base_url or "",
                     panel_password or "", realm or "", int(weight if weight is not None else 1),
                     usage_dir or "", int(bool(enabled if enabled is not None else True)),
                     int(bool(verify_tls if verify_tls is not None else True)),
                     int(sort if sort is not None else 0), now, now))
                gateway_id = cursor.lastrowid
            else:
                fields = {
                    "name": name, "base_url": base_url, "public_base_url": public_base_url,
                    "panel_password": panel_password, "realm": realm, "weight": weight,
                    "usage_dir": usage_dir, "enabled": enabled, "verify_tls": verify_tls,
                    "sort": sort,
                }
                sets, args = [], []
                for field, value in fields.items():
                    if value is None:
                        continue
                    if field in ("name", "base_url"):
                        value = str(value).strip()
                        if not value:
                            raise ValueError("网关名称和地址不能为空")
                    elif field in ("weight", "sort"):
                        value = int(value)
                    elif field in ("enabled", "verify_tls"):
                        value = int(bool(value))
                    sets.append("%s = ?" % field)
                    args.append(value)
                if row["deleted_at"] is not None:
                    sets.append("deleted_at = NULL")
                sets.append("updated_at = ?")
                args.append(now)
                args.append(gateway_id)
                conn.execute("UPDATE gateways SET %s WHERE id = ?" % ", ".join(sets), tuple(args))
        return self._public_gateway(self.gateway(gateway_id))

    def update_gateway_health(self, gateway_id, ok, error="", at=None):
        self.execute(
            """UPDATE gateways
               SET last_health_at = ?, last_health_ok = ?, last_error = ?, updated_at = ?
               WHERE id = ?""",
            (time.time() if at is None else float(at),
             None if ok is None else int(bool(ok)), str(error or ""), time.time(), gateway_id))

    # ------------------------------------------------------------ 模型
    def upsert_models(self, entries, new_models_visible=False, new_models_tier="free"):
        """entries: [{id, name, owned_by, description, context_length, max_output,
        capabilities, tags, vendor}]；保留管理员已设的 visible / sort / tier。

        新模型默认隐藏（``new_models_visible=False``），必须管理员明确开放；
        档位取管理员配置的 ``new_models_tier``。已存在模型走 ON CONFLICT
        更新，绝不覆盖 visible / sort / tier。
        """
        if new_models_tier not in plans.PLAN_ORDER:
            raise ValueError("new_models_tier must be one of %s" % (plans.PLAN_ORDER,))
        if not entries:
            return 0
        now = time.time()
        rows = []
        for item in entries:
            model_id = item["id"]
            defaults = plans.MODEL_DEFAULTS.get(model_id, {})
            rows.append((
                model_id, item.get("name") or "", item.get("owned_by") or "",
                (item.get("description") or "")[:600], int(item.get("context_length") or 0),
                int(item.get("max_output") or 0),
                json.dumps(item.get("capabilities") or {}, ensure_ascii=False),
                json.dumps(item.get("tags") or [], ensure_ascii=False),
                item.get("vendor") or "", 1 if new_models_visible else 0,
                defaults.get("tier", new_models_tier),
                float(defaults.get("weight", 1.0)),
                float(defaults.get("peak_multiplier", 1.0)),
                now, now,
            ))
        with self.transaction():
            conn = self._connect()
            conn.executemany(
                """INSERT INTO models(id, name, owned_by, description, context_length, max_output,
                                      capabilities, tags, vendor, available, visible, tier,
                                      weight, peak_multiplier, first_seen, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                     name = excluded.name, owned_by = excluded.owned_by,
                     description = excluded.description,
                     context_length = excluded.context_length,
                     max_output = excluded.max_output,
                     capabilities = excluded.capabilities, tags = excluded.tags,
                     vendor = excluded.vendor, available = 1, updated_at = excluded.updated_at""",
                rows)
        return len(rows)

    def mark_models_unavailable(self, keep_ids, allow_empty=False):
        """把不在 keep_ids 中的模型标记为不可用；空集合必须显式 allow_empty。"""
        keep = list(keep_ids or [])
        if not keep and not allow_empty:
            raise ValueError("keep_ids 为空时必须显式 allow_empty=True 才能下线全部模型")
        with self.transaction():
            if not keep:
                self.execute("UPDATE models SET available = 0")
                return
            marks = ",".join("?" * len(keep))
            self.execute("UPDATE models SET available = 0 WHERE id NOT IN (%s)" % marks,
                         tuple(keep))

    def models(self, only_visible=False):
        sql = "SELECT * FROM models WHERE available = 1"
        if only_visible:
            sql += " AND visible = 1"
        sql += " ORDER BY sort ASC, id ASC"
        out = []
        for row in self.query(sql):
            item = _row_to_dict(row)
            try:
                item["capabilities"] = json.loads(item.get("capabilities") or "{}")
            except ValueError:
                item["capabilities"] = {}
            try:
                item["tags"] = json.loads(item.get("tags") or "[]")
            except ValueError:
                item["tags"] = []
            out.append(item)
        return out

    def model(self, model_id):
        return _row_to_dict(self.one("SELECT * FROM models WHERE id = ?", (model_id,)))

    def set_model(self, model_id, **fields):
        allowed = {"visible", "sort", "tier", "weight", "peak_multiplier"}
        sets, args = [], []
        for name, value in fields.items():
            if name not in allowed:
                raise ValueError(name)
            sets.append("%s = ?" % name)
            if name == "tier":
                args.append(str(value or "").strip())
            elif name in ("weight", "peak_multiplier"):
                args.append(float(value))
            else:
                args.append(int(value))
        if not sets:
            return
        args.append(model_id)
        self.execute("UPDATE models SET %s WHERE id = ?" % ", ".join(sets), tuple(args))

    def visible_model_ids(self):
        return [r[0] for r in self.query("SELECT id FROM models WHERE available = 1 AND visible = 1 ORDER BY sort, id")]

    # ------------------------------------------------------------ 用量
    def add_usage(self, rows):
        """rows: (day, user_id, model, requests, errors, prompt, completion, total, credit[, standard])"""
        if not rows:
            return
        with self.transaction():
            normalized = self._normalize_usage_rows(rows)
            conn = self._connect()
            self._upsert_usage_daily(conn, normalized)

    def _normalize_usage_rows(self, rows):
        normalized = []
        weights = {row["id"]: float(row["weight"] or 1.0)
                   for row in self.query("SELECT id, weight FROM models")}
        for row in rows:
            if len(row) == 9:
                standard = int(round(int(row[7]) * weights.get(row[2], 1.0)))
                row = tuple(row[:8]) + (standard, row[8])
            normalized.append(tuple(row))
        return normalized

    @staticmethod
    def _int64_sum_fits(current, increment):
        """SQLite INTEGER 累加必须两端及结果都保持为 int64，禁止悄悄转成 REAL。"""
        if current is None:
            current = 0
        if not isinstance(current, int) or not isinstance(increment, int):
            return False
        result = current + increment
        return usage_ledger.SQLITE_INT64_MIN <= result <= usage_ledger.SQLITE_INT64_MAX

    def _usage_daily_overflow_keys(self, conn, rows, table):
        """按日/用户/模型隔离无法表示的批次，并同时检查数据库既有累计值。"""
        combined = {}
        rejected = set()
        integer_indexes = range(3, 9)  # requests/errors/四种 Token/standard
        for row in rows:
            if len(row) != 10:
                raise ValueError("旧配额行必须包含 10 列")
            key = tuple(row[:3])
            if key not in combined:
                combined[key] = list(row)
                continue
            target = combined[key]
            for index in integer_indexes:
                target[index] += row[index]
            target[9] += row[9]
        for key, row in combined.items():
            if any(not self._int64_sum_fits(0, row[index]) for index in integer_indexes):
                rejected.add(key)
                continue
            existing = conn.execute(
                "SELECT requests, errors, prompt_tokens, completion_tokens, total_tokens, "
                "standard_tokens FROM %s WHERE day=? AND user_id=? AND model=?" % table,
                key).fetchone()
            if existing is not None and any(
                    not self._int64_sum_fits(existing[index], row[index + 3])
                    for index in range(6)):
                rejected.add(key)
        return rejected

    def _upsert_usage_daily(self, conn, rows, dry_run=False, table="usage_daily"):
        """写入 legacy 日配额；返回本批因 int64 累计溢出而隔离的聚合键。"""
        rows = list(rows or [])
        rejected = self._usage_daily_overflow_keys(conn, rows, table)
        if dry_run:
            return rejected
        accepted = [row for row in rows if tuple(row[:3]) not in rejected]
        if accepted:
            conn.executemany(
                """INSERT INTO %s(day, user_id, model, requests, errors,
                                   prompt_tokens, completion_tokens, total_tokens,
                                   standard_tokens, credit)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(day, user_id, model) DO UPDATE SET
                     requests = requests + excluded.requests,
                     errors = errors + excluded.errors,
                     prompt_tokens = prompt_tokens + excluded.prompt_tokens,
                     completion_tokens = completion_tokens + excluded.completion_tokens,
                     total_tokens = total_tokens + excluded.total_tokens,
                     standard_tokens = standard_tokens + excluded.standard_tokens,
                     credit = credit + excluded.credit""" % table,
                accepted)
        return rejected

    def _usage_event_values(self, event, now):
        return (
            int(event.get("gateway_id") or 0),
            event["source"], event["source_event_key"], event.get("event_hash") or "",
            int(event["user_id"]), event.get("caller_key_id") or "",
            event.get("requested_model") or "", int(bool(event.get("requested_model_known"))),
            event.get("served_model") or "", event.get("fallback_from"),
            int(bool(event.get("fallback_known"))), event.get("outcome") or "",
            event.get("status"), event.get("error_type") or "",
            event.get("endpoint") or "", event.get("session_id") or "",
            event["at"], event["day"], max(1, int(event.get("request_count") or 1)),
            event.get("prompt_tokens"), event.get("completion_tokens"),
            event.get("total_tokens"),
            event.get("standard_tokens") if event.get("standard_tokens") is not None
            else int(event.get("total_tokens") or 0),
            event.get("cache_read_tokens"), event.get("cache_write_tokens"),
            event.get("reasoning_tokens"), event.get("credit"), event.get("cost_cny"),
            event.get("elapsed_ms"), event.get("ttft_ms"), event.get("retry_count"),
            event.get("created_at") if event.get("created_at") is not None else now,
        )

    def _upsert_usage_event_daily(self, conn, events, columns, table="usage_event_daily",
                                  dry_run=False):
        daily = {}
        for event in events:
            row = dict(zip(columns, event))
            key = (row["day"], row["user_id"], row["served_model"])
            if key not in daily:
                daily[key] = {
                    "requests": 0, "errors": 0, "prompt_tokens": 0,
                    "prompt_known_count": 0, "completion_tokens": 0,
                    "completion_known_count": 0, "total_tokens": 0,
                    "total_known_count": 0, "standard_tokens": 0,
                    "standard_known_count": 0, "credit": 0, "credit_known_count": 0,
                    "cost_cny": 0, "cost_known_count": 0,
                    "cache_read_tokens": 0, "cache_read_known_count": 0,
                    "cache_write_tokens": 0, "cache_write_known_count": 0,
                    "reasoning_tokens": 0, "reasoning_known_count": 0,
                    "elapsed_sum_ms": 0, "elapsed_known_count": 0,
                    "ttft_sum_ms": 0, "ttft_known_count": 0,
                    "retry_sum": 0, "retry_known_count": 0,
                    "fallback_count": 0, "fallback_known_count": 0,
                }
            item = daily[key]
            count = row["request_count"]
            item["requests"] += count
            try:
                failed = int(row["status"] or 0) >= 400
            except (TypeError, ValueError):
                failed = False
            if failed or row["outcome"] in ("failed", "client_aborted", "upstream_aborted"):
                item["errors"] += count
            for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
                if row[field] is not None:
                    item[field] += row[field] * count
                    item[field.replace("_tokens", "_known_count")] += count
            if row["total_tokens"] is not None:
                item["standard_tokens"] += row["standard_tokens"] * count
                item["standard_known_count"] += count
            for field, known_field in (("credit", "credit_known_count"),
                                       ("cost_cny", "cost_known_count"),
                                       ("cache_read_tokens", "cache_read_known_count"),
                                       ("cache_write_tokens", "cache_write_known_count"),
                                       ("reasoning_tokens", "reasoning_known_count")):
                if row[field] is not None:
                    item[field] += row[field] * count
                    item[known_field] += count
            for field in ("elapsed_ms", "ttft_ms"):
                if row[field] is not None:
                    item[field.replace("_ms", "_sum_ms")] += row[field]
                    item[field.replace("_ms", "_known_count")] += 1
            if row["retry_count"] is not None:
                item["retry_sum"] += row["retry_count"] * count
                item["retry_known_count"] += count
            if row["fallback_known"]:
                item["fallback_known_count"] += count
                if row["fallback_from"]:
                    item["fallback_count"] += count

        for item in daily.values():
            for field, known_field in (
                    ("prompt_tokens", "prompt_known_count"),
                    ("completion_tokens", "completion_known_count"),
                    ("total_tokens", "total_known_count"),
                    ("standard_tokens", "standard_known_count"),
                    ("credit", "credit_known_count"), ("cost_cny", "cost_known_count"),
                    ("cache_read_tokens", "cache_read_known_count"),
                    ("cache_write_tokens", "cache_write_known_count"),
                    ("reasoning_tokens", "reasoning_known_count"),
                    ("elapsed_sum_ms", "elapsed_known_count"),
                    ("ttft_sum_ms", "ttft_known_count"), ("retry_sum", "retry_known_count")):
                if not item[known_field]:
                    item[field] = None

        daily_columns = ()
        if daily:
            daily_columns = ("day", "user_id", "model") + tuple(daily[next(iter(daily))])
        nullable_fields = {
            "prompt_tokens", "completion_tokens", "total_tokens", "standard_tokens",
            "credit", "cost_cny", "cache_read_tokens", "cache_write_tokens",
            "reasoning_tokens", "elapsed_sum_ms", "ttft_sum_ms", "retry_sum",
        }
        integer_fields = {
            "requests", "errors", "prompt_tokens", "prompt_known_count",
            "completion_tokens", "completion_known_count", "total_tokens",
            "total_known_count", "standard_tokens", "standard_known_count",
            "credit_known_count", "cost_known_count", "cache_read_tokens",
            "cache_read_known_count", "cache_write_tokens", "cache_write_known_count",
            "reasoning_tokens", "reasoning_known_count", "elapsed_known_count",
            "ttft_known_count", "retry_sum", "retry_known_count", "fallback_count",
            "fallback_known_count",
        }
        rejected = set()
        for key, item in daily.items():
            if any(item[name] is not None and not self._int64_sum_fits(0, item[name])
                   for name in integer_fields):
                rejected.add(key)
                continue
            existing = conn.execute(
                "SELECT * FROM %s WHERE day=? AND user_id=? AND model=?" % table,
                key).fetchone()
            if existing is None:
                continue
            for name in integer_fields:
                increment = item[name]
                if increment is None:
                    continue
                if not self._int64_sum_fits(existing[name], increment):
                    rejected.add(key)
                    break
        if dry_run:
            return rejected
        for (day, user_id, model), item in daily.items():
            if (day, user_id, model) in rejected:
                continue
            values = (day, user_id, model) + tuple(item[name] for name in daily_columns[3:])
            updates = []
            for name in daily_columns[3:]:
                if name in nullable_fields:
                    updates.append(
                        "%s = CASE WHEN excluded.%s IS NULL THEN %s.%s "
                        "ELSE COALESCE(%s.%s, 0) + excluded.%s END" %
                        (name, name, table, name, table, name, name))
                else:
                    updates.append(
                        "%s = %s.%s + excluded.%s" % (name, table, name, name))
            conn.execute(
                "INSERT INTO %s(%s) VALUES(%s) "
                "ON CONFLICT(day, user_id, model) DO UPDATE SET %s" %
                (table, ", ".join(daily_columns), ", ".join("?" for _ in daily_columns),
                 ", ".join(updates)), values)
        return rejected

    def commit_usage_batch(self, events, legacy_rows=None, cursor_updates=None, update_quota=True,
                           legacy_cursor_updates=None, event_state_key="usage_event_state",
                           gateway_id=0, detailed=False):
        """原子写入请求事件、日汇总、旧配额与来源游标，返回新事件数。

        ``legacy_rows`` 按 ``source_event_key``（或 ``(source, key)``）映射旧
        ``usage_daily`` 行；仅新事件身份和 legacy-only 身份写入旧配额。
        ``update_quota=True`` 时，``legacy_cursor_updates`` 作为
        ``{setting_key: value}`` 映射，与旧配额在同一事务逐项更新。
        int64 无法表达的日/用户/模型桶按批隔离，游标仍推进；``detailed=True``
        额外返回实际入库事件，供统计与邀请奖励避免把被隔离事件当作成功。
        """
        events = list(events or [])
        legacy_rows = legacy_rows or {}
        if len(events) > 500 or len(legacy_rows) > 500:
            raise ValueError("单批最多提交 500 条用量事件")
        with self.transaction():
            conn = self._connect()
            columns = (
                "gateway_id", "source", "source_event_key", "event_hash", "user_id", "caller_key_id",
                "requested_model", "requested_model_known", "served_model",
                "fallback_from", "fallback_known", "outcome", "status", "error_type",
                "endpoint", "session_id", "at", "day", "request_count",
                "prompt_tokens", "completion_tokens", "total_tokens", "standard_tokens",
                "cache_read_tokens", "cache_write_tokens", "reasoning_tokens", "credit",
                "cost_cny", "elapsed_ms", "ttft_ms", "retry_count", "created_at",
            )
            now = time.time()
            new_events, seen = [], set()
            for event in events:
                identity = (int(event.get("gateway_id") or 0), event["source"],
                            event["source_event_key"])
                if identity in seen:
                    continue
                seen.add(identity)
                if conn.execute(
                        "SELECT 1 FROM usage_events WHERE gateway_id = ? AND source = ? "
                        "AND source_event_key = ?", identity).fetchone() is not None:
                    continue
                new_events.append(self._usage_event_values(event, now))
            candidate_count = len(new_events)

            legacy_entries = []
            for key, legacy in legacy_rows.items():
                identity = _usage_identity(key, "file", gateway_id)
                normalized = self._normalize_usage_rows([legacy])[0]
                legacy_entries.append((identity, normalized))
            legacy_candidate_count = len(legacy_entries)

            committed_file_offset = 0
            current_event_state = self.setting_json(event_state_key, {})
            if isinstance(current_event_state, dict):
                file_state = current_event_state.get("file")
                if isinstance(file_state, dict):
                    committed_file_offset = int(file_state.get("offset") or 0)

            def event_key(values):
                return (values[16], values[4], values[8])  # day/user_id/served_model

            def quota_plan(current_events, current_legacy):
                new_identities = {(row[0], row[1], row[2]) for row in current_events}
                quota_rows, legacy_inserts = [], []
                if update_quota:
                    for values in current_events:
                        row = dict(zip(columns, values))
                        identity = (row["gateway_id"], row["source"], row["source_event_key"])
                        mapped = legacy_rows.get(
                            identity, legacy_rows.get((row["source"], row["source_event_key"]),
                                                      legacy_rows.get(row["source_event_key"])))
                        if mapped is not None:
                            quota_rows.append(self._normalize_usage_rows([mapped])[0])
                            continue
                        try:
                            failed = int(row["status"] or 0) >= 400
                        except (TypeError, ValueError):
                            failed = False
                        failed = failed or row["outcome"] in (
                            "failed", "client_aborted", "upstream_aborted")
                        quota_rows.append((
                            row["day"], row["user_id"], row["served_model"],
                            row["request_count"], row["request_count"] if failed else 0,
                            (row["prompt_tokens"] or 0) * row["request_count"],
                            (row["completion_tokens"] or 0) * row["request_count"],
                            (row["total_tokens"] or 0) * row["request_count"],
                            (row["standard_tokens"] or 0) * row["request_count"],
                            (row["credit"] or 0) * row["request_count"]))
                for identity, legacy in current_legacy:
                    if identity in new_identities:
                        continue
                    if conn.execute(
                            "SELECT 1 FROM usage_events WHERE gateway_id = ? AND source = ? "
                            "AND source_event_key = ?", identity).fetchone() is not None:
                        continue
                    if conn.execute(
                            "SELECT 1 FROM usage_legacy_only WHERE gateway_id = ? AND source = ? "
                            "AND source_event_key = ?", identity).fetchone() is not None:
                        continue
                    if identity[1] == "file":
                        try:
                            legacy_offset = int(str(identity[2]).split(":", 1)[1])
                        except (IndexError, TypeError, ValueError):
                            legacy_offset = None
                        if legacy_offset is not None and legacy_offset <= committed_file_offset:
                            continue
                    legacy_inserts.append((identity, legacy))
                    if update_quota:
                        quota_rows.append(tuple(legacy))
                return quota_rows, legacy_inserts

            # 先在 BEGIN IMMEDIATE 内做两类聚合的纯预检，再一次性写入；预检与
            # 应用之间没有其他连接能修改这些行，避免“事件成功但配额溢出”的半状态。
            rejected = self._upsert_usage_event_daily(
                conn, new_events, columns, dry_run=True)
            if rejected:
                new_events = [row for row in new_events if event_key(row) not in rejected]
                legacy_entries = [entry for entry in legacy_entries
                                  if tuple(entry[1][:3]) not in rejected]
            quota_rows, legacy_inserts = quota_plan(new_events, legacy_entries)
            if update_quota:
                rejected = self._upsert_usage_daily(conn, quota_rows, dry_run=True)
                if rejected:
                    new_events = [row for row in new_events if event_key(row) not in rejected]
                    legacy_entries = [entry for entry in legacy_entries
                                      if tuple(entry[1][:3]) not in rejected]
                    quota_rows, legacy_inserts = quota_plan(new_events, legacy_entries)

            new_identities = {(row[0], row[1], row[2]) for row in new_events}
            if new_identities:
                conn.executemany(
                    "DELETE FROM usage_legacy_only WHERE gateway_id = ? AND source = ? "
                    "AND source_event_key = ?", new_identities)
                conn.executemany(
                    "INSERT INTO usage_events(%s) VALUES(%s)" %
                    (", ".join(columns), ", ".join("?" for _ in columns)), new_events)
            self._upsert_usage_event_daily(conn, new_events, columns)
            for identity, legacy in legacy_inserts:
                conn.execute(
                    """INSERT INTO usage_legacy_only(
                           gateway_id, source, source_event_key, day, user_id, model, requests, errors,
                           prompt_tokens, completion_tokens, total_tokens, standard_tokens,
                           credit, created_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    identity + tuple(legacy) + (now,))
            if update_quota:
                if quota_rows:
                    self._upsert_usage_daily(conn, quota_rows)
                if legacy_cursor_updates:
                    for setting_key, value in legacy_cursor_updates.items():
                        self.set_setting(setting_key, value)
            if cursor_updates:
                state = self.setting_json(event_state_key, {})
                if not isinstance(state, dict):
                    state = {}
                for source, cursor in cursor_updates.items():
                    if isinstance(cursor, dict) and isinstance(state.get(source), dict):
                        state[source].update(cursor)
                    else:
                        state[source] = cursor
                self.set_setting(event_state_key, state)
            count = len(new_events)
            if detailed:
                return {
                    "count": count,
                    "events": [dict(zip(columns, row)) for row in new_events],
                    "rejected": candidate_count - count,
                    "legacy_rejected": legacy_candidate_count - len(legacy_entries),
                    "quota_keys": {tuple(row[:3]) for row in quota_rows},
                }
            return count

    def commit_legacy_batch(self, legacy_rows, cursor_updates=None, detailed=False):
        """单事务更新旧配额与通用设置游标，溢出桶隔离后仍推进游标。"""
        legacy_rows = list(legacy_rows or [])
        if len(legacy_rows) > 500:
            raise ValueError("单批最多提交 500 条旧配额行")
        if not legacy_rows and not cursor_updates:
            return {"accepted": [], "rejected": 0, "quota_keys": set()} if detailed else None
        with self.transaction():
            normalized = self._normalize_usage_rows(legacy_rows)
            conn = self._connect()
            rejected = self._upsert_usage_daily(conn, normalized, dry_run=True)
            accepted = [row for row in normalized if tuple(row[:3]) not in rejected]
            if accepted:
                self._upsert_usage_daily(conn, accepted)
            if cursor_updates:
                for setting_key, value in cursor_updates.items():
                    self.set_setting(setting_key, value)
            if detailed:
                return {"accepted": accepted, "rejected": len(normalized) - len(accepted),
                        "quota_keys": {tuple(row[:3]) for row in accepted}}

    def replace_usage_tables(self, events, legacy_rows, cursor_updates=None,
                             legacy_cursor_updates=None, backfill=None, source=None,
                             legacy_only_rows=None, event_state_key="usage_event_state",
                             backfill_by_source_key="usage_event_backfill_by_source",
                             backfill_key="usage_event_backfill", gateway_id=0):
        """用完整快照原子替换用量三表，并同步来源游标与回填状态。

        ``events`` 是替换后的全部规范事件，``legacy_rows`` 是替换后的完整
        旧配额行快照。``legacy_only_rows`` 保存当前来源 legacy-only 行身份；
        其他来源的 legacy-only 行在原事务中保留并计入旧配额。整个替换在同一
        ``BEGIN IMMEDIATE`` 事务（受维护门禁保护）中完成，任何异常都保留原账本。
        """
        events = list(events or [])
        source = source or ((backfill or {}).get("source"))
        tables = ("usage_events", "usage_event_daily", "usage_daily")
        with self.transaction():
            conn = self._connect()
            event_identities = {(int(event.get("gateway_id") or 0), event["source"],
                                 event["source_event_key"]) for event in events}
            if source:
                preserved_legacy_only = [dict(row) for row in conn.execute(
                    "SELECT * FROM usage_legacy_only WHERE NOT (source = ? AND gateway_id = ?) "
                    "ORDER BY gateway_id, source, source_event_key",
                    (source, int(gateway_id or 0)))]
            else:
                preserved_legacy_only = [dict(row) for row in conn.execute(
                    "SELECT * FROM usage_legacy_only ORDER BY gateway_id, source, source_event_key")]
            legacy_only_entries = []
            for key, legacy in (legacy_only_rows or {}).items():
                identity = _usage_identity(key, source or "file", gateway_id)
                if identity not in event_identities:
                    legacy_only_entries.append((identity, self._normalize_usage_rows([legacy])[0]))
            table_sql = {}
            for table in tables:
                row = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
                    (table,)).fetchone()
                if row is None:
                    raise sqlite3.OperationalError("缺少用量表：%s" % table)
                table_sql[table] = row[0]
            index_sql = [row[0] for row in conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL "
                "AND tbl_name IN (?, ?, ?) ORDER BY name", tables)]
            for table in tables:
                conn.execute("DROP TABLE IF EXISTS %s_next" % table)
                conn.execute("DROP TABLE IF EXISTS %s_old" % table)
            try:
                for table in tables:
                    conn.execute(table_sql[table].replace(table, table + "_next", 1))

                columns = (
                    "gateway_id", "source", "source_event_key", "event_hash", "user_id", "caller_key_id",
                    "requested_model", "requested_model_known", "served_model",
                    "fallback_from", "fallback_known", "outcome", "status", "error_type",
                    "endpoint", "session_id", "at", "day", "request_count",
                    "prompt_tokens", "completion_tokens", "total_tokens", "standard_tokens",
                    "cache_read_tokens", "cache_write_tokens", "reasoning_tokens", "credit",
                    "cost_cny", "elapsed_ms", "ttft_ms", "retry_count", "created_at",
                )
                now = time.time()
                values, seen = [], set()
                for event in events:
                    identity = (int(event.get("gateway_id") or 0), event["source"],
                                event["source_event_key"])
                    if identity in seen:
                        continue
                    seen.add(identity)
                    values.append(self._usage_event_values(event, now))
                rejected = self._upsert_usage_event_daily(
                    conn, values, columns, table="usage_event_daily_next", dry_run=True)
                if rejected:
                    values = [row for row in values
                              if (row[16], row[4], row[8]) not in rejected]
                    event_identities = {(int(row[0]), row[1], row[2]) for row in values}
                    legacy_only_entries = [entry for entry in legacy_only_entries
                                           if tuple(entry[1][:3]) not in rejected]

                quota = {}
                for row in self._normalize_usage_rows(list(legacy_rows or [])):
                    key = tuple(row[:3])
                    if key not in quota:
                        quota[key] = list(row)
                    else:
                        for index in range(3, len(row)):
                            quota[key][index] += row[index]
                for row in preserved_legacy_only:
                    identity = (row["gateway_id"], row["source"], row["source_event_key"])
                    if identity in event_identities:
                        continue
                    legacy = (row["day"], row["user_id"], row["model"], row["requests"],
                              row["errors"], row["prompt_tokens"] or 0,
                              row["completion_tokens"] or 0, row["total_tokens"] or 0,
                              row["standard_tokens"] or 0, row["credit"] or 0)
                    key = tuple(legacy[:3])
                    if key not in quota:
                        quota[key] = list(legacy)
                    else:
                        for index in range(3, len(legacy)):
                            quota[key][index] += legacy[index]
                quota_values = [tuple(row) for row in quota.values()]
                rejected = self._upsert_usage_daily(
                    conn, quota_values, dry_run=True, table="usage_daily_next")
                if rejected:
                    values = [row for row in values
                              if (row[16], row[4], row[8]) not in rejected]
                    event_identities = {(int(row[0]), row[1], row[2]) for row in values}
                    legacy_only_entries = [entry for entry in legacy_only_entries
                                           if tuple(entry[1][:3]) not in rejected]
                    quota_values = [row for row in quota_values
                                    if tuple(row[:3]) not in rejected]
                conn.executemany(
                    "INSERT INTO usage_events_next(%s) VALUES(%s)" %
                    (", ".join(columns), ", ".join("?" for _ in columns)), values)
                self._upsert_usage_event_daily(
                    conn, values, columns, table="usage_event_daily_next")
                conn.executemany(
                    "INSERT INTO usage_daily_next(day, user_id, model, requests, errors, "
                    "prompt_tokens, completion_tokens, total_tokens, standard_tokens, credit) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)", quota_values)

                for table in tables:
                    conn.execute("ALTER TABLE %s RENAME TO %s_old" % (table, table))
                    conn.execute("ALTER TABLE %s_next RENAME TO %s" % (table, table))
                    conn.execute("DROP TABLE %s_old" % table)
                for sql in index_sql:
                    conn.execute(sql)
                if source:
                    conn.execute("DELETE FROM usage_legacy_only WHERE source = ? AND gateway_id = ?",
                                 (source, int(gateway_id or 0)))
                if event_identities:
                    conn.executemany(
                        "DELETE FROM usage_legacy_only WHERE gateway_id = ? AND source = ? "
                        "AND source_event_key = ?", event_identities)
                for identity, legacy in legacy_only_entries:
                    conn.execute(
                        """INSERT OR IGNORE INTO usage_legacy_only(
                               gateway_id, source, source_event_key, day, user_id, model, requests, errors,
                               prompt_tokens, completion_tokens, total_tokens, standard_tokens,
                               credit, created_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        identity + tuple(legacy) + (now,))
                if legacy_cursor_updates:
                    for key, value in legacy_cursor_updates.items():
                        self.set_setting(key, value)
                if cursor_updates:
                    state = self.setting_json(event_state_key, {})
                    if not isinstance(state, dict):
                        state = {}
                    for src, cursor in cursor_updates.items():
                        if isinstance(cursor, dict) and isinstance(state.get(src), dict):
                            state[src].update(cursor)
                        else:
                            state[src] = cursor
                    self.set_setting(event_state_key, state)
                if backfill is not None:
                    records = self.setting_json(backfill_by_source_key, {})
                    if not isinstance(records, dict):
                        records = {}
                    records[backfill["source"]] = backfill
                    self.set_setting(backfill_by_source_key, records)
                    self.set_setting(backfill_key, backfill)
            finally:
                for table in tables:
                    try:
                        conn.execute("DROP TABLE IF EXISTS %s_next" % table)
                    except sqlite3.Error:
                        pass

    @staticmethod
    def _usage_filter(user_id, day_from=None, day_to=None, key_id="", model=""):
        clauses = ["user_id = ?"]
        args = [user_id]
        if day_from is not None:
            clauses.append("day >= ?")
            args.append(day_from)
        if day_to is not None:
            clauses.append("day <= ?")
            args.append(day_to)
        if model:
            clauses.append("model = ?")
            args.append(model)
        return " AND ".join(clauses), args

    def _usage_daily_source(self, key_id="", user_id=None, day_from=None, day_to=None):
        """日聚合没有 Key 维度；有 Key 筛选时先从原始事件按 Key 聚合。

        调用方传入 user_id 与业务日范围时下推到子查询，避免扫描该 Key 的全部历史事件。
        """
        if not key_id:
            return "usage_event_daily", ()
        clauses = ["caller_key_id = ?"]
        source_args = [key_id]
        if user_id is not None:
            clauses.append("user_id = ?")
            source_args.append(user_id)
        if day_from is not None:
            clauses.append("day >= ?")
            source_args.append(day_from)
        if day_to is not None:
            clauses.append("day <= ?")
            source_args.append(day_to)
        source = """SELECT day, user_id, served_model AS model,
                   SUM(request_count) AS requests,
                   SUM(CASE WHEN status >= 400 OR outcome IN
                       ('failed', 'client_aborted', 'upstream_aborted')
                       THEN request_count ELSE 0 END) AS errors,
                   SUM(prompt_tokens * request_count) AS prompt_tokens,
                   SUM(CASE WHEN prompt_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS prompt_known_count,
                   SUM(completion_tokens * request_count) AS completion_tokens,
                   SUM(CASE WHEN completion_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS completion_known_count,
                   SUM(total_tokens * request_count) AS total_tokens,
                   SUM(CASE WHEN total_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS total_known_count,
                   SUM(standard_tokens * request_count) AS standard_tokens,
                   SUM(CASE WHEN total_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS standard_known_count,
                   SUM(credit * request_count) AS credit,
                   SUM(CASE WHEN credit IS NOT NULL THEN request_count ELSE 0 END)
                       AS credit_known_count,
                   SUM(cost_cny * request_count) AS cost_cny,
                   SUM(CASE WHEN cost_cny IS NOT NULL THEN request_count ELSE 0 END)
                       AS cost_known_count,
                   SUM(cache_read_tokens * request_count) AS cache_read_tokens,
                   SUM(CASE WHEN cache_read_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS cache_read_known_count,
                   SUM(cache_write_tokens * request_count) AS cache_write_tokens,
                   SUM(CASE WHEN cache_write_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS cache_write_known_count,
                   SUM(reasoning_tokens * request_count) AS reasoning_tokens,
                   SUM(CASE WHEN reasoning_tokens IS NOT NULL THEN request_count ELSE 0 END)
                       AS reasoning_known_count,
                   SUM(elapsed_ms) AS elapsed_sum_ms,
                   SUM(CASE WHEN elapsed_ms IS NOT NULL THEN 1 ELSE 0 END)
                       AS elapsed_known_count,
                   SUM(ttft_ms) AS ttft_sum_ms,
                   SUM(CASE WHEN ttft_ms IS NOT NULL THEN 1 ELSE 0 END)
                       AS ttft_known_count,
                   SUM(CASE WHEN retry_count IS NOT NULL
                       THEN retry_count * request_count ELSE 0 END) AS retry_sum,
                   SUM(CASE WHEN retry_count IS NOT NULL THEN request_count ELSE 0 END)
                       AS retry_known_count,
                   SUM(CASE WHEN fallback_known=1 AND fallback_from IS NOT NULL
                       THEN request_count ELSE 0 END) AS fallback_count,
                   SUM(CASE WHEN fallback_known=1 THEN request_count ELSE 0 END)
                       AS fallback_known_count
            FROM usage_events WHERE %s
            GROUP BY day, user_id, served_model""" % " AND ".join(clauses)
        return "(%s) AS filtered_daily" % source, tuple(source_args)

    def usage_events(self, user_id, page=1, page_size=20, key_id="", model=""):
        page = max(1, int(page))
        page_size = max(1, min(100, int(page_size)))
        where, args = self._usage_filter(user_id, key_id=key_id, model=model)
        if model:
            where = where.replace("model = ?", "served_model = ?")
        if key_id:
            where += " AND caller_key_id = ?"
            args.append(key_id)
        total = int(self.value("SELECT COUNT(*) FROM usage_events WHERE " + where,
                               args, 0))
        rows = self.query(
            "SELECT * FROM usage_events WHERE " + where +
            " ORDER BY at DESC, id DESC LIMIT ? OFFSET ?",
            args + [page_size, (page - 1) * page_size])
        return {
            "rows": [_row_to_dict(row) for row in rows], "total": total, "page": page,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "limit": page_size, "total_exact": True,
        }

    def _usage_daily_summary(self, where, args, source="usage_event_daily", source_args=()):
        row = self.one(
            """SELECT COALESCE(SUM(requests),0) AS requests,
                      COALESCE(SUM(errors),0) AS errors,
                      SUM(prompt_tokens) AS prompt_tokens,
                      COALESCE(SUM(prompt_known_count),0) AS prompt_known_requests,
                      SUM(completion_tokens) AS completion_tokens,
                      COALESCE(SUM(completion_known_count),0) AS completion_known_requests,
                      SUM(total_tokens) AS total_tokens,
                      COALESCE(SUM(total_known_count),0) AS total_known_requests,
                      SUM(standard_tokens) AS standard_tokens,
                      COALESCE(SUM(standard_known_count),0) AS standard_known_requests,
                      SUM(cost_cny) AS cost_cny,
                      COALESCE(SUM(cost_known_count),0) AS cost_known_requests,
                      SUM(credit) AS credit,
                      COALESCE(SUM(credit_known_count),0) AS credit_known_requests,
                      SUM(cache_read_tokens) AS cache_read_tokens,
                      COALESCE(SUM(cache_read_known_count),0) AS cache_read_known_requests,
                      SUM(cache_write_tokens) AS cache_write_tokens,
                      COALESCE(SUM(cache_write_known_count),0) AS cache_write_known_requests,
                      SUM(reasoning_tokens) AS reasoning_tokens,
                      COALESCE(SUM(reasoning_known_count),0) AS reasoning_known_requests,
                      COALESCE(SUM(retry_sum),0) AS retry_sum,
                      COALESCE(SUM(retry_known_count),0) AS retry_known_requests,
                      COALESCE(SUM(fallback_count),0) AS fallback_count,
                      COALESCE(SUM(fallback_known_count),0) AS fallback_known_requests,
                      COUNT(DISTINCT user_id) AS active_users
               FROM %s %s""" % (source, where), tuple(source_args) + tuple(args))
        result = _row_to_dict(row) or {}
        requests = result.get("requests", 0)
        result["total_requests"] = requests
        result["cost_coverage"] = (result["cost_known_requests"] / requests
                                   if requests else None)
        prompt = result.get("prompt_tokens", 0)
        result["cache_hit_rate"] = (result["cache_read_tokens"] / prompt
                                    if prompt and result["cache_read_tokens"] is not None else None)
        result["cache_coverage"] = (result["cache_read_known_requests"] / requests
                                    if requests else None)
        result["error_rate"] = result["errors"] / requests if requests else None
        result["retry_rate"] = (result["retry_sum"] / result["retry_known_requests"]
                                if result["retry_known_requests"] else None)
        result["retry_coverage"] = (result["retry_known_requests"] / requests
                                    if requests else None)
        result["fallback_rate"] = (result["fallback_count"] / result["fallback_known_requests"]
                                   if result["fallback_known_requests"] else None)
        return result

    def usage_insights(self, user_id, day_from, day_to, key_id="", model=""):
        where, args = self._usage_filter(user_id, day_from, day_to, key_id, model)
        source, source_args = self._usage_daily_source(key_id, user_id, day_from, day_to)
        result = self._usage_daily_summary("WHERE " + where, args, source, source_args)
        elapsed_where, elapsed_args = self._usage_filter(
            user_id, day_from, day_to, key_id, model)
        if model:
            elapsed_where = elapsed_where.replace("model = ?", "served_model = ?")
        if key_id:
            elapsed_where += " AND caller_key_id = ?"
            elapsed_args.append(key_id)
        # day 过滤已由 _usage_filter 下推到 SQL；这里只对大样本做系统抽样，
        # 避免把该用户区间内全部事件读入内存计算百分位。
        time_clause, time_args = "", []
        base_where = elapsed_where

        def _sample_column(column):
            count = int(self.value(
                "SELECT COUNT(*) FROM usage_events WHERE " + base_where +
                " AND " + column + " IS NOT NULL", tuple(elapsed_args + time_args), 0))
            if count <= 0:
                return [], 0
            # 大样本按 id 取模系统抽样，至多读取约 2000 个值，防止内存与延迟放大。
            stride = max(1, count // 2000)
            sql = ("SELECT " + column + " FROM usage_events WHERE " + base_where +
                   " AND " + column + " IS NOT NULL")
            query_args = list(elapsed_args) + list(time_args)
            if stride > 1:
                sql += " AND (id % ?) = 0"
                query_args.append(stride)
            sql += " ORDER BY id LIMIT 5000"
            values = [row[0] for row in self.query(sql, tuple(query_args))]
            return values, count

        elapsed_values, elapsed_total = _sample_column("elapsed_ms")
        elapsed_sample_count = 0
        for value in elapsed_values:
            try:
                elapsed_sample_count += int(math.isfinite(float(value)))
            except (TypeError, ValueError):
                pass
        ttft_values, _ttft_total = _sample_column("ttft_ms")
        result.update({
            "elapsed_p50_ms": self._percentile(elapsed_values, 50),
            "elapsed_p95_ms": self._percentile(elapsed_values, 95),
            "elapsed_sample_count": elapsed_sample_count,
            "ttft_p50_ms": self._percentile(ttft_values, 50),
            "elapsed_total_count": elapsed_total,
        })
        return result

    def usage_event_series(self, user_id, day_from, day_to, key_id="", model=""):
        where, args = self._usage_filter(user_id, day_from, day_to, key_id, model)
        source, source_args = self._usage_daily_source(key_id, user_id, day_from, day_to)
        rows = self.query(
            """SELECT day, SUM(requests) AS requests,
                      SUM(prompt_tokens) AS prompt_tokens,
                      SUM(prompt_known_count) AS prompt_known_count,
                      SUM(completion_tokens) AS completion_tokens,
                      SUM(completion_known_count) AS completion_known_count,
                      SUM(total_tokens) AS total_tokens,
                      SUM(total_known_count) AS total_known_count,
                      SUM(standard_tokens) AS standard_tokens,
                      SUM(standard_known_count) AS standard_known_count,
                      SUM(errors) AS errors,
                      SUM(cost_cny) AS cost_cny, SUM(credit) AS credit,
                      SUM(cost_known_count) AS cost_known_count
               FROM %s WHERE %s GROUP BY day ORDER BY day"""
            % (source, where), tuple(source_args) + tuple(args))
        return {row["day"]: _row_to_dict(row) for row in rows}

    def usage_event_by_model(self, user_id, day_from, day_to, key_id="", model=""):
        where, args = self._usage_filter(user_id, day_from, day_to, key_id, model)
        source, source_args = self._usage_daily_source(key_id, user_id, day_from, day_to)
        rows = self.query(
            """SELECT model, SUM(requests) AS requests, SUM(errors) AS errors,
                      SUM(prompt_tokens) AS prompt_tokens,
                      SUM(prompt_known_count) AS prompt_known_count,
                      SUM(completion_tokens) AS completion_tokens,
                      SUM(completion_known_count) AS completion_known_count,
                      SUM(total_tokens) AS total_tokens,
                      SUM(total_known_count) AS total_known_count,
                      SUM(standard_tokens) AS standard_tokens,
                      SUM(standard_known_count) AS standard_known_count,
                      SUM(cost_cny) AS cost_cny, SUM(credit) AS credit,
                      SUM(cache_read_tokens) AS cache_read_tokens,
                      SUM(cache_write_tokens) AS cache_write_tokens,
                      SUM(reasoning_tokens) AS reasoning_tokens,
                      SUM(fallback_count) AS fallback_count,
                      SUM(fallback_known_count) AS fallback_known_requests
               FROM %s WHERE %s GROUP BY model ORDER BY total_tokens DESC, model"""
            % (source, where), tuple(source_args) + tuple(args))
        return [_row_to_dict(row) for row in rows]

    def usage_platform_insights(self, day_from, day_to):
        return self._usage_daily_summary(
            "WHERE day >= ? AND day <= ?", (day_from, day_to))

    def usage_ledger_status(self):
        row = self.one("SELECT MIN(at) AS first_event_at, MAX(at) AS last_event_at, "
                       "COUNT(*) AS event_count FROM usage_events")
        result = _row_to_dict(row) or {}
        result.update({
            "backfill": self.setting_json("usage_event_backfill"),
            "ingest": self.setting_json("usage_event_ingest"),
        })
        return result

    def _percentile(self, values, p):
        numbers = []
        for value in values:
            try:
                number = float(value)
            except (TypeError, ValueError):
                continue
            if math.isfinite(number):
                numbers.append(number)
        if not numbers:
            return None
        numbers.sort()
        rank = (len(numbers) - 1) * max(0, min(100, float(p))) / 100.0
        lower = int(math.floor(rank))
        upper = int(math.ceil(rank))
        if lower == upper:
            return numbers[lower]
        return numbers[lower] + (numbers[upper] - numbers[lower]) * (rank - lower)

    def usage_sum(self, user_id, day_from, day_to):
        row = self.one(
            """SELECT COALESCE(SUM(requests),0) AS requests,
                      COALESCE(SUM(errors),0) AS errors,
                      COALESCE(SUM(prompt_tokens),0) AS prompt_tokens,
                      COALESCE(SUM(completion_tokens),0) AS completion_tokens,
                      COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens,
                      COALESCE(SUM(credit),0) AS credit
               FROM usage_daily WHERE user_id = ? AND day >= ? AND day <= ?""",
            (user_id, day_from, day_to))
        return _row_to_dict(row) or {}

    @staticmethod
    def _legacy_day_bounds(start_at, end_at):
        """返回严格位于半开周期内部的 UTC+8 完整日期范围。"""
        midnight = 16 * 3600
        start_is_boundary = start_at % 86400 == midnight
        end_is_boundary = end_at % 86400 == midnight
        first_at = (start_at if start_is_boundary else
                    start_at - ((start_at - midnight) % 86400) + 86400)
        last_at = end_at - 1
        last_at -= (last_at - midnight) % 86400
        if not end_is_boundary:
            last_at -= 86400
        first = time.strftime("%Y-%m-%d", time.gmtime(first_at + 8 * 3600))
        last = time.strftime("%Y-%m-%d", time.gmtime(last_at + 8 * 3600))
        return first, last

    @staticmethod
    def _effective_period_end(row):
        """cancelled 周期在续费交付时结束；其他周期使用原始 end_at。"""
        return int(row["updated_at"] if row["status"] == "cancelled" else row["end_at"])

    def paid_period_bounds(self, user_id, period_id):
        """返回付费周期开始时间与有效结束时间（半开区间）。"""
        row = self.one(
            "SELECT * FROM user_plan_periods WHERE id=? AND user_id=?",
            (int(period_id), user_id))
        if row is None:
            return None
        return int(row["start_at"]), self._effective_period_end(row)

    def _paid_legacy_days(self, user_id):
        """返回付费周期有效覆盖的 UTC+8 日期（含边界日），供 Free 月排除。"""
        excluded = set()
        rows = self.query(
            "SELECT * FROM user_plan_periods WHERE user_id=? ORDER BY id",
            (user_id,))
        for row in rows:
            day = time.strftime("%Y-%m-%d", time.gmtime(int(row["start_at"]) + 8 * 3600))
            last = time.strftime("%Y-%m-%d", time.gmtime(self._effective_period_end(row) - 1 + 8 * 3600))
            while day <= last:
                excluded.add(day)
                next_at = calendar.timegm(time.strptime(day, "%Y-%m-%d")) + 86400
                day = time.strftime("%Y-%m-%d", time.gmtime(next_at + 8 * 3600))
        return excluded

    def usage_period_legacy_days(self, user_id, start_at, end_at, exclude_paid_days=False):
        """返回内部完整日期中未被精确事件覆盖的 legacy 贡献。"""
        start_at, end_at = int(start_at), int(end_at)
        if end_at <= start_at:
            return []
        first, last = self._legacy_day_bounds(start_at, end_at)
        if first > last:
            return []
        excluded = self._paid_legacy_days(user_id) if exclude_paid_days else set()
        exact = {row["day"]: _row_to_dict(row) for row in self.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM usage_events WHERE user_id=? AND day>=? AND day<=? GROUP BY day""",
            (user_id, first, last))}
        daily = {row["day"]: _row_to_dict(row) for row in self.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM usage_daily WHERE user_id=? AND day>=? AND day<=? GROUP BY day""",
            (user_id, first, last))}
        legacy_only = {row["day"]: _row_to_dict(row) for row in self.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM usage_legacy_only WHERE user_id=? AND day>=? AND day<=? GROUP BY day""",
            (user_id, first, last))}
        rows = []
        for day in sorted(set(daily) | set(legacy_only)):
            if day in excluded:
                continue
            if day in legacy_only:
                # legacy-only 行与精确事件互斥，按既有规则独立纳入。
                total = int(legacy_only[day].get("total_tokens") or 0)
                standard = int(legacy_only[day].get("standard_tokens") or 0)
            else:
                precise = exact.get(day) or {}
                total = max(0, int(daily[day].get("total_tokens") or 0) -
                            int(precise.get("total_tokens") or 0))
                standard = max(0, int(daily[day].get("standard_tokens") or 0) -
                               int(precise.get("standard_tokens") or 0))
            if total or standard:
                rows.append({"day": day, "total_tokens": total, "standard_tokens": standard})
        return rows

    def usage_period_sum(self, user_id, start_at, end_at):
        """按 Resolver 的唯一周期归属统计精确用量与 legacy residual。"""
        from wbportal import period_resolver

        start_at, end_at = int(start_at), int(end_at)
        if end_at <= start_at:
            return {"total_tokens": 0, "standard_tokens": 0}
        spans = period_resolver.resolve_spans(self, user_id)
        targets = [span for span in spans
                   if span.start_at == start_at and span.end_at == end_at]
        if not targets:
            month_start, month_end = period_resolver._month_bounds(start_at)
            if (start_at, end_at) == (month_start, month_end):
                targets = [span for span in spans
                           if span.kind == "free" and span.key == period_resolver._month_key(start_at)]
        if not targets:
            # 旧调用方可能仍传入未截断的原始结束边界；从付费起点识别目标周期，
            # 避免把续费/重叠接替周期的用量吸入旧周期。
            targets = [span for span in spans
                       if span.kind == "paid" and span.start_at == start_at and
                       span.end_at <= end_at]
        if not targets:
            targets = [span for span in spans
                       if span.start_at < end_at and start_at < span.end_at]
        target_keys = {span.key for span in targets}
        result = {"total_tokens": 0, "standard_tokens": 0}
        if not target_keys:
            return result

        for event in self.query(
                """SELECT at, total_tokens, standard_tokens FROM usage_events
                   WHERE user_id=? AND at>=? AND at<?""",
                (user_id, start_at, end_at)):
            owner = period_resolver.span_for_time(spans, event["at"])
            if owner.key in target_keys:
                result["total_tokens"] += int(event["total_tokens"] or 0)
                result["standard_tokens"] += int(event["standard_tokens"] or 0)

        first, last = self._legacy_day_bounds(start_at, end_at)
        if first > last:
            return result
        exact = {row["day"]: _row_to_dict(row) for row in self.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM usage_events WHERE user_id=? AND day>=? AND day<=? GROUP BY day""",
            (user_id, first, last))}
        daily = {row["day"]: _row_to_dict(row) for row in self.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM usage_daily WHERE user_id=? AND day>=? AND day<=? GROUP BY day""",
            (user_id, first, last))}
        legacy_only = {row["day"]: _row_to_dict(row) for row in self.query(
            """SELECT day, COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens
               FROM usage_legacy_only WHERE user_id=? AND day>=? AND day<=? GROUP BY day""",
            (user_id, first, last))}
        for day in sorted(set(daily) | set(legacy_only)):
            owner = period_resolver.span_for_legacy_day(spans, day)
            if owner is None or owner.key not in target_keys:
                continue
            if day in legacy_only:
                # legacy-only 行与精确事件互斥，按既有规则独立纳入。
                total = int(legacy_only[day].get("total_tokens") or 0)
                standard = int(legacy_only[day].get("standard_tokens") or 0)
            else:
                precise = exact.get(day) or {}
                total = max(0, int(daily[day].get("total_tokens") or 0) -
                            int(precise.get("total_tokens") or 0))
                standard = max(0, int(daily[day].get("standard_tokens") or 0) -
                               int(precise.get("standard_tokens") or 0))
            result["total_tokens"] += total
            result["standard_tokens"] += standard
        return result

    def usage_legacy_known_counts(self, user_id, day_from, day_to):
        """统计非精确事件的已知 Token 贡献，用于避免把 legacy 已知值误判为未知。"""
        row = self.one(
            """SELECT
                 (SELECT COUNT(*) FROM usage_legacy_only l
                    WHERE l.user_id=? AND l.day>=? AND l.day<=?
                      AND l.standard_tokens IS NOT NULL)
                 + (SELECT COUNT(*) FROM usage_daily d
                     LEFT JOIN usage_event_daily e
                       ON e.day=d.day AND e.user_id=d.user_id AND e.model=d.model
                    WHERE d.user_id=? AND d.day>=? AND d.day<=? AND e.day IS NULL)
                   AS standard_known,
                 (SELECT COUNT(*) FROM usage_legacy_only l
                    WHERE l.user_id=? AND l.day>=? AND l.day<=?
                      AND l.total_tokens IS NOT NULL)
                 + (SELECT COUNT(*) FROM usage_daily d
                     LEFT JOIN usage_event_daily e
                       ON e.day=d.day AND e.user_id=d.user_id AND e.model=d.model
                    WHERE d.user_id=? AND d.day>=? AND d.day<=? AND e.day IS NULL)
                   AS total_known""",
            (user_id, day_from, day_to, user_id, day_from, day_to,
             user_id, day_from, day_to, user_id, day_from, day_to))
        return _row_to_dict(row) or {"standard_known": 0, "total_known": 0}

    def usage_by_model(self, user_id, day_from, day_to):
        rows = self.query(
            """SELECT d.model, SUM(d.requests) AS requests, SUM(d.errors) AS errors,
                      SUM(d.prompt_tokens) AS prompt_tokens,
                      SUM(d.completion_tokens) AS completion_tokens,
                      CASE WHEN COALESCE(SUM(e.total_known_count),0)=0
                                AND COALESCE(SUM(e.requests),0)>0
                                AND COALESCE(SUM(l.total_known),0)=0
                           THEN NULL ELSE SUM(d.total_tokens) END AS total_tokens,
                      CASE WHEN COALESCE(SUM(e.standard_known_count),0)=0
                                AND COALESCE(SUM(e.requests),0)>0
                                AND COALESCE(SUM(l.standard_known),0)=0
                           THEN NULL ELSE SUM(d.standard_tokens) END AS standard_tokens,
                      COALESCE(SUM(e.total_known_count),0) + COALESCE(SUM(l.total_known),0)
                          AS total_known_count,
                      COALESCE(SUM(e.standard_known_count),0) + COALESCE(SUM(l.standard_known),0)
                          AS standard_known_count,
                      SUM(d.credit) AS credit
               FROM usage_daily d
               LEFT JOIN usage_event_daily e
                 ON e.day=d.day AND e.user_id=d.user_id AND e.model=d.model
               LEFT JOIN (
                   SELECT day, user_id, model,
                          COUNT(total_tokens) AS total_known,
                          COUNT(standard_tokens) AS standard_known
                   FROM usage_legacy_only
                   GROUP BY day, user_id, model
               ) l ON l.day=d.day AND l.user_id=d.user_id AND l.model=d.model
               WHERE d.user_id = ? AND d.day >= ? AND d.day <= ?
               GROUP BY d.model ORDER BY standard_tokens DESC""",
            (user_id, day_from, day_to))
        return [_row_to_dict(r) for r in rows]

    def usage_series(self, user_id, day_from, day_to):
        rows = self.query(
            """SELECT d.day, SUM(d.requests) AS requests,
                      CASE WHEN COALESCE(SUM(e.total_known_count),0)=0
                                AND COALESCE(SUM(e.requests),0)>0
                                AND COALESCE(SUM(l.total_known),0)=0
                           THEN NULL ELSE SUM(d.total_tokens) END AS total_tokens,
                      CASE WHEN COALESCE(SUM(e.standard_known_count),0)=0
                                AND COALESCE(SUM(e.requests),0)>0
                                AND COALESCE(SUM(l.standard_known),0)=0
                           THEN NULL ELSE SUM(d.standard_tokens) END AS standard_tokens,
                      COALESCE(SUM(e.total_known_count),0) + COALESCE(SUM(l.total_known),0)
                          AS total_known_count,
                      COALESCE(SUM(e.standard_known_count),0) + COALESCE(SUM(l.standard_known),0)
                          AS standard_known_count,
                      SUM(d.errors) AS errors
               FROM usage_daily d
               LEFT JOIN usage_event_daily e
                 ON e.day=d.day AND e.user_id=d.user_id AND e.model=d.model
               LEFT JOIN (
                   SELECT day, user_id, model,
                          COUNT(total_tokens) AS total_known,
                          COUNT(standard_tokens) AS standard_known
                   FROM usage_legacy_only
                   GROUP BY day, user_id, model
               ) l ON l.day=d.day AND l.user_id=d.user_id AND l.model=d.model
               WHERE d.user_id = ? AND d.day >= ? AND d.day <= ?
               GROUP BY d.day ORDER BY d.day""",
            (user_id, day_from, day_to))
        return {r["day"]: _row_to_dict(r) for r in rows}

    def usage_totals(self, day_from, day_to):
        row = self.one(
            """SELECT COALESCE(SUM(requests),0) AS requests,
                      COALESCE(SUM(total_tokens),0) AS total_tokens,
                      COALESCE(SUM(standard_tokens),0) AS standard_tokens,
                      COALESCE(SUM(errors),0) AS errors,
                      COUNT(DISTINCT user_id) AS active_users
               FROM usage_daily WHERE day >= ? AND day <= ?""",
            (day_from, day_to))
        return _row_to_dict(row) or {}

    def usage_by_user(self, day_from, day_to):
        rows = self.query(
            """SELECT user_id, SUM(requests) AS requests, SUM(total_tokens) AS total_tokens,
                      SUM(standard_tokens) AS standard_tokens,
                      SUM(prompt_tokens) AS prompt_tokens,
                      SUM(completion_tokens) AS completion_tokens,
                      SUM(credit) AS credit, MAX(day) AS last_day
               FROM usage_daily WHERE day >= ? AND day <= ?
               GROUP BY user_id""",
            (day_from, day_to))
        return {int(r["user_id"]): _row_to_dict(r) for r in rows}

    def wipe_usage(self):
        """清空全部用量派生表；在单个事务内完成，避免残留半清空状态。"""
        with self.transaction():
            for table in ("usage_daily", "usage_events", "usage_event_daily",
                          "usage_legacy_only"):
                if self.value(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (table,)) is not None:
                    self.execute("DELETE FROM %s" % table)

    def purge_non_inference_usage(self, dry_run=True):
        """删除控制面/非推理端点写入的用量事件，并同步扣减日聚合。

        早期门户代理把 ``/v1/models``、``/v1/me`` 等非推理请求也写成
        usage_events（usage_missing），会虚增请求数并拉低缓存覆盖率。
        这里按端点白名单清理历史脏事件；空端点视为历史未知事件保留。
        单事务执行，dry_run=True 只返回影响范围，不修改数据。
        """
        with self.transaction():
            conn = self._connect()
            rows = [dict(row) for row in conn.execute(
                "SELECT * FROM usage_events ORDER BY id")]
            removed = []
            endpoints = {}
            for row in rows:
                endpoint = str(row.get("endpoint") or "").strip()
                if endpoint and not usage_ledger.is_inference_endpoint(endpoint):
                    removed.append(row)
                    normalized = usage_ledger.normalize_endpoint(endpoint) or endpoint
                    endpoints[normalized] = endpoints.get(normalized, 0) + 1
            requests = sum(max(1, int(row.get("request_count") or 1))
                           for row in removed)
            summary = {
                "dry_run": bool(dry_run),
                "events": len(removed),
                "requests": requests,
                "endpoints": endpoints,
                "deleted": 0,
                "daily_rows_deleted": 0,
            }
            if dry_run or not removed:
                return summary
            self._decrement_migration_event_daily(conn, removed)
            self._decrement_migration_usage_daily(conn, removed, [])
            conn.executemany(
                "DELETE FROM usage_events WHERE id=?",
                [(row["id"],) for row in removed])
            daily_deleted = conn.execute(
                "DELETE FROM usage_event_daily WHERE requests <= 0").rowcount
            daily_deleted += conn.execute(
                "DELETE FROM usage_daily WHERE requests <= 0").rowcount
            summary["deleted"] = len(removed)
            summary["daily_rows_deleted"] = max(0, int(daily_deleted or 0))
            return summary

    # ------------------------------------------------------------ 审计 / 设置
    def audit(self, actor_id, actor_email, action, target="", ip="", detail=""):
        cur = self.execute(
            "INSERT INTO audit(at, actor_id, actor_email, action, target, ip, detail) VALUES(?,?,?,?,?,?,?)",
            (time.time(), actor_id, actor_email or "", action, target or "", ip or "", detail or ""))
        return cur.lastrowid

    def update_audit_detail(self, audit_id, detail):
        self.execute("UPDATE audit SET detail = ? WHERE id = ?", (detail, int(audit_id)))

    def update_audit_outcome(self, audit_id, action, detail):
        self.execute("UPDATE audit SET action = ?, detail = ? WHERE id = ?",
                     (action, detail, int(audit_id)))

    def audit_list(self, limit=100, offset=0):
        try:
            limit = max(1, min(500, int(limit)))
        except (TypeError, ValueError):
            limit = 100
        try:
            offset = max(0, int(offset))
        except (TypeError, ValueError):
            offset = 0
        rows = self.query("SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
        total = int(self.value("SELECT COUNT(*) FROM audit", (), 0))
        return [_row_to_dict(r) for r in rows], total

    def prune_audit(self, days=180):
        self.execute("DELETE FROM audit WHERE at < ?", (time.time() - days * 86400,))

    def setting(self, key, default=None):
        row = self.one("SELECT v FROM settings WHERE k = ?", (key,))
        return default if row is None else row["v"]

    def setting_json(self, key, default=None):
        raw = self.setting(key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except ValueError:
            return default

    def set_setting(self, key, value):
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False)
        self.execute("INSERT INTO settings(k, v) VALUES(?, ?) "
                     "ON CONFLICT(k) DO UPDATE SET v = excluded.v", (key, value))

    # 跨进程网关写仲裁：占位只存在于短 SQLite 事务，网络调用绝不持有写锁。
    # 租约用于进程崩溃后的有界恢复；正常成功/失败路径都会原子释放。
    GATEWAY_OPERATION_KEY = "runtime:channel_gateway_operation"
    GATEWAY_OPERATION_LEASE_SECONDS = 300

    def claim_gateway_operation(self, scope, wait_seconds=0):
        from wbportal.gateway import GatewayError

        deadline = time.monotonic() + max(0, float(wait_seconds))
        while True:
            with self.transaction():
                current = self.setting_json(self.GATEWAY_OPERATION_KEY, {}) or {}
                now = time.time()
                if (current.get("token") and float(current.get("expires_at") or 0) > now):
                    if time.monotonic() >= deadline:
                        raise GatewayError("另一渠道操作尚未确认，请稍后重试", status=409,
                                           code="gateway_operation_in_progress")
                else:
                    lease = {"token": uuid.uuid4().hex, "scope": str(scope)[:500],
                             "version": int(current.get("version") or 0) + 1,
                             "claimed_at": now,
                             "expires_at": now + self.GATEWAY_OPERATION_LEASE_SECONDS}
                    self.set_setting(self.GATEWAY_OPERATION_KEY, lease)
                    return lease
            # 等待发生在事务外；绝不为等待并发网关而持有 SQLite 写锁。
            time.sleep(0.05)

    def renew_gateway_operation(self, lease):
        """条件续租：只有 token/version 仍属于当前 owner 才能延长有效期。"""
        from wbportal.gateway import GatewayError

        with self.transaction():
            current = self.setting_json(self.GATEWAY_OPERATION_KEY, {}) or {}
            if (not lease or current.get("token") != lease.get("token")
                    or int(current.get("version") or 0) != int(lease.get("version") or 0)):
                raise GatewayError("渠道操作租约已丢失，停止后续网关副作用", status=409,
                                   code="gateway_operation_conflict")
            expires_at = time.time() + self.GATEWAY_OPERATION_LEASE_SECONDS
            current["expires_at"] = expires_at
            self.set_setting(self.GATEWAY_OPERATION_KEY, current)
            lease["expires_at"] = expires_at
            return lease

    @contextlib.contextmanager
    def keep_gateway_operation_alive(self, lease):
        """用独立连接短事务续租；yield 的 lost 标志供逐调用检查。

        心跳线程复用主 Store 的维护门禁（若已安装备份守卫），并在自身 finally
        中关闭本线程创建的连接，避免跨线程 close 失败导致连接泄漏。
        """
        lost = threading.Event()
        stop = threading.Event()
        worker = Store.__new__(Store)
        worker.path = self.path
        worker._local = threading.local()
        worker._schema_unavailable = self._schema_unavailable
        access = getattr(self, "_backup_access", None)

        def beat():
            interval = max(0.01, float(self.GATEWAY_OPERATION_LEASE_SECONDS) / 3.0)
            try:
                while not stop.wait(interval):
                    try:
                        if access is None:
                            worker.renew_gateway_operation(lease)
                        else:
                            with access():
                                worker.renew_gateway_operation(lease)
                    except Exception:
                        lost.set()
                        return
            finally:
                try:
                    worker.close()
                except Exception:
                    pass

        thread = threading.Thread(target=beat, name="gateway-lease-heartbeat", daemon=True)
        thread.start()
        try:
            yield lost
        finally:
            stop.set()
            thread.join()

    def finish_gateway_operation(self, lease):
        from wbportal.gateway import GatewayError

        with self.transaction():
            current = self.setting_json(self.GATEWAY_OPERATION_KEY, {}) or {}
            if (not lease or current.get("token") != lease.get("token")
                    or int(current.get("version") or 0) != int(lease.get("version") or 0)):
                raise GatewayError("渠道操作版本已变化，请使用新的幂等键重试", status=409,
                                   code="gateway_operation_conflict")
            self.set_setting(self.GATEWAY_OPERATION_KEY,
                             {"version": int(current.get("version") or 0)})

    def release_gateway_operation(self, lease):
        with self.transaction():
            current = self.setting_json(self.GATEWAY_OPERATION_KEY, {}) or {}
            if lease and current.get("token") == lease.get("token"):
                previous = current
                previous.pop("token", None)
                previous.pop("scope", None)
                previous.pop("claimed_at", None)
                previous.pop("expires_at", None)
                self.set_setting(self.GATEWAY_OPERATION_KEY, previous)


class _Transaction(object):
    def __init__(self, conn):
        self.conn = conn
        self.nested = conn.in_transaction
        self.savepoint = "portal_sp_%d" % id(self)

    def __enter__(self):
        if self.nested:
            self.conn.execute("SAVEPOINT %s" % self.savepoint)
        else:
            self.conn.execute("BEGIN IMMEDIATE")
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.nested:
            if exc_type is None:
                self.conn.execute("RELEASE SAVEPOINT %s" % self.savepoint)
            else:
                self.conn.execute("ROLLBACK TO SAVEPOINT %s" % self.savepoint)
                self.conn.execute("RELEASE SAVEPOINT %s" % self.savepoint)
        elif exc_type is None:
            self.conn.execute("COMMIT")
        else:
            self.conn.execute("ROLLBACK")
        return False
