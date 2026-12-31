"""SQLite 一致性备份、保留清理与安全恢复。

备份位于当前数据库所在部署数据目录的 ``backups/``。恢复在进程内门禁中
通过 SQLite 备份 API 写回数据库；HTTP 与后台同步共用 Store 且所有写事务都
经过门禁，因此会在恢复期间等待，避免并发写入。跨线程连接不直接关闭，而是
通过连接代次失效并在所属线程下次访问时重新打开。
"""

import contextlib
import datetime
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time

from wbportal.service import PortalError
from wbportal import store as store_module


BACKUP_COLUMNS = ("id", "filename", "size_bytes", "sha256", "kind", "status",
                  "created_by", "created_at", "completed_at", "error")
_BACKUP_DEFAULTS = {
    "id": 0, "filename": "", "size_bytes": 0, "sha256": "", "kind": "manual",
    "status": "completed", "created_by": None, "created_at": 0.0,
    "completed_at": None, "error": "",
}
# settings 中不属于 runtime schema 的凭据；与迁移快照共用 store.scrub_secrets。
NON_RUNTIME_SECRET_SETTINGS = store_module.NON_RUNTIME_SECRET_SETTINGS
# gateway_state:<base_url 的 SHA-256>:<field>；Key ID / realm 等非秘密状态保留。
GATEWAY_STATE_SECRET_FIELDS = store_module.GATEWAY_STATE_SECRET_FIELDS

_GUARD_INSTALL_LOCK = threading.Lock()


class _BackupGuardState(object):
    """同一 Store 的全部 BackupManager 共用门禁、连接注册表与连接代次。"""

    def __init__(self):
        self.gate = threading.RLock()
        self.connections = {}
        self.connections_lock = threading.Lock()
        self.generation = 0


def _public(row):
    if row is None:
        return None
    try:
        data = dict(row)
    except (TypeError, ValueError):
        data = dict(row or {})
    return {key: data.get(key, _BACKUP_DEFAULTS[key]) for key in BACKUP_COLUMNS}


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _integrity_ok(path):
    conn = sqlite3.connect(path, timeout=20, isolation_level=None)
    try:
        rows = conn.execute("PRAGMA integrity_check").fetchall()
        return len(rows) == 1 and str(rows[0][0]).lower() == "ok"
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def _connection_integrity_ok(conn):
    rows = conn.execute("PRAGMA integrity_check").fetchall()
    return len(rows) == 1 and str(rows[0][0]).lower() == "ok"


def _table_exists(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _inspect_snapshot(path):
    """在写回前预检快照结构与 schema 版本，不兼容时拒绝恢复且不改动当前库。"""
    conn = sqlite3.connect(path, timeout=20, isolation_level=None)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"settings", "users"}.issubset(tables):
            raise PortalError("备份缺少必要的业务表，拒绝恢复", code="backup_schema_incompatible")
        row = conn.execute("SELECT v FROM settings WHERE k='schema_version'").fetchone()
        if row is None:
            raise PortalError("备份缺少 schema_version，拒绝恢复", code="backup_schema_incompatible")
        try:
            version = int(str(row[0]).strip())
        except (TypeError, ValueError):
            raise PortalError("备份 schema_version 非法，拒绝恢复", code="backup_schema_incompatible")
        if version < 1:
            raise PortalError("备份 schema_version 非法，拒绝恢复", code="backup_schema_incompatible")
        if version > store_module.SCHEMA_VERSION:
            raise PortalError(
                "备份 schema 版本（%d）高于当前程序支持的版本（%d），拒绝恢复"
                % (version, store_module.SCHEMA_VERSION), code="backup_schema_incompatible")
        return version
    except sqlite3.Error as exc:
        raise PortalError("备份完整性校验失败，未修改当前数据库",
                          code="backup_integrity_failed") from exc
    finally:
        conn.close()


def _fsync_file(path):
    with open(path, "rb+") as handle:
        os.fsync(handle.fileno())


def _fsync_directory(path):
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class BackupManager(object):
    def __init__(self, store, on_restore=None, restore_lock=None, log=None):
        self.store = store
        self.on_restore = on_restore
        self.restore_lock = restore_lock
        self.log = log
        # Portal.set_maintenance_gate 会注入等待在途同步结束的回调。
        self.before_restore = None
        self.directory = os.path.join(os.path.dirname(store.path), "backups")
        self._installed = False
        os.makedirs(self.directory, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        with _GUARD_INSTALL_LOCK:
            state = getattr(store, "_backup_guard_state", None)
            if state is None:
                state = _BackupGuardState()
                store._backup_guard_state = state
            self._guard_state = state
            self._gate = state.gate
            # id(conn) -> (thread_ident, generation)，不持有连接强引用，数量受活跃线程约束。
            self._connections = state.connections
            self._connections_lock = state.connections_lock
            self._install_store_guard()

    @property
    def _generation(self):
        return self._guard_state.generation

    def _log(self, message, level="WARN"):
        if self.log is None:
            return
        try:
            self.log(message, level=level)
        except TypeError:
            try:
                self.log(message)
            except Exception:
                pass
        except Exception:
            pass

    @contextlib.contextmanager
    def _restore_access(self):
        # 全系统锁序统一为设置锁 -> 备份门禁，避免与设置保存形成反向死锁。
        if self.restore_lock is None:
            with self.access():
                yield
        else:
            with self.restore_lock:
                with self.access():
                    yield

    @contextlib.contextmanager
    def access(self):
        with self._gate:
            yield

    # ------------------------------------------------------------ 连接生命周期
    def _prune_locked(self):
        live = {thread.ident for thread in threading.enumerate()}
        for key, meta in list(self._connections.items()):
            if meta[0] not in live:
                self._connections.pop(key, None)

    def _register(self, conn, generation):
        with self._connections_lock:
            self._prune_locked()
            self._connections[id(conn)] = (threading.get_ident(), int(generation))

    def _unregister(self, conn):
        if conn is None:
            return
        with self._connections_lock:
            self._connections.pop(id(conn), None)

    def _invalidate_connections(self):
        """递增代次使全部旧连接失效；只在本线程关闭本线程的旧连接。"""
        with self._connections_lock:
            self._guard_state.generation += 1
            generation = self._guard_state.generation
        conn = getattr(self.store._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
            self._unregister(conn)
            self.store._local.conn = None
            self.store._local.conn_generation = None
        return generation

    def _install_store_guard(self):
        if getattr(self.store, "_backup_guard_installed", False):
            self._installed = True
            return
        manager = self
        original_connect = self.store._connect
        original_transaction = self.store.transaction
        originals = {name: getattr(self.store, name) for name in
                     ("query", "one", "value", "execute", "executemany", "close")}

        def connect():
            conn = getattr(manager.store._local, "conn", None)
            if conn is not None:
                generation = getattr(manager.store._local, "conn_generation", None)
                if generation != manager._generation:
                    # 连接由本线程创建，跨代次失效后在本线程安全关闭并重开。
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass
                    manager._unregister(conn)
                    manager.store._local.conn = None
                    conn = None
            if conn is not None:
                return conn
            with manager._connections_lock:
                generation = manager._generation
            conn = original_connect()
            manager.store._local.conn_generation = generation
            manager._register(conn, generation)
            return conn

        def require_writable():
            reason = getattr(manager.store, "_schema_unavailable", None)
            if reason:
                raise sqlite3.OperationalError(
                    "数据库结构迁移未完成，已暂停写入（%s）；请重启服务或恢复有效备份"
                    % str(reason)[:120])

        def guarded(name):
            original = originals[name]

            def call(*args, **kwargs):
                if name in ("execute", "executemany"):
                    require_writable()
                with manager.access():
                    return original(*args, **kwargs)
            return call

        def close_current():
            with manager.access():
                conn = getattr(manager.store._local, "conn", None)
                manager._unregister(conn)
                try:
                    return originals["close"]()
                finally:
                    manager.store._local.conn_generation = None

        @contextlib.contextmanager
        def transaction():
            # 门禁必须覆盖整个事务，而不能只覆盖 transaction() 调用本身。
            require_writable()
            with manager.access():
                with original_transaction() as current:
                    yield current

        self.store._connect = connect
        self.store.transaction = transaction
        for name in originals:
            if name == "close":
                setattr(self.store, name, close_current)
            else:
                setattr(self.store, name, guarded(name))
        self.store._backup_access = self.access
        self.store._backup_guard_installed = True
        self._installed = True

    def _sidecar_path(self, filename):
        return os.path.join(self.directory, filename + ".json")

    def _write_sidecar(self, row):
        path = self._sidecar_path(row["filename"])
        fd, temporary = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=self.directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(dict(row), handle, ensure_ascii=False, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
            _fsync_directory(self.directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _sidecar_rows(self):
        rows = []
        try:
            names = os.listdir(self.directory)
        except OSError:
            return rows
        for name in names:
            if not name.endswith(".db.json"):
                continue
            try:
                with open(os.path.join(self.directory, name), encoding="utf-8") as handle:
                    row = json.load(handle)
                if not isinstance(row, dict):
                    continue
                row["id"] = int(row["id"])
                row["size_bytes"] = int(row["size_bytes"])
                if (row.get("status") == "completed" and row.get("filename")
                        and row.get("path")):
                    for key, default in _BACKUP_DEFAULTS.items():
                        row.setdefault(key, default)
                    rows.append(row)
            except (OSError, ValueError, TypeError, KeyError):
                self._log("忽略损坏的备份清单：%s" % name, level="WARN")
                continue
        return rows

    def _row(self, backup_id):
        try:
            backup_id = int(backup_id)
        except (TypeError, ValueError):
            raise PortalError("备份编号无效", code="bad_backup_id")
        row = self.store.one("SELECT * FROM backups WHERE id = ?", (backup_id,))
        if row is None:
            row = next((item for item in self._sidecar_rows() if item["id"] == backup_id), None)
        if row is None:
            raise PortalError("备份不存在", status=404, code="backup_not_found")
        return row

    def _safe_path(self, row):
        directory = os.path.realpath(self.directory)
        raw_path = str(row["path"] or "")
        path = os.path.realpath(raw_path)
        if os.path.dirname(path) != directory or not os.path.basename(raw_path):
            raise PortalError("备份路径无效", code="invalid_backup_path")
        if os.path.basename(path) != row["filename"]:
            raise PortalError("备份路径无效", code="invalid_backup_path")
        return path

    def list(self):
        with self.access():
            rows = self.store.query(
                "SELECT * FROM backups WHERE status = 'completed' ORDER BY created_at DESC, id DESC")
            merged = {row["id"]: _public(row) for row in rows}
            for row in self._sidecar_rows():
                merged.setdefault(row["id"], _public(row))
            return sorted(merged.values(), key=lambda item: (item["created_at"], item["id"]),
                          reverse=True)

    def create(self, kind="manual", created_by=None):
        with self.access():
            os.makedirs(self.directory, exist_ok=True)
            now = time.time()
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            filename = "portal-%s-%s.db" % (stamp, secrets.token_hex(4))
            final_path = os.path.join(self.directory, filename)
            fd, temporary = tempfile.mkstemp(prefix=".backup-", suffix=".tmp", dir=self.directory)
            os.close(fd)
            destination = None
            published = False
            try:
                source = self.store._connect()
                destination = sqlite3.connect(temporary, timeout=20, isolation_level=None)
                source.backup(destination)
                # 下载快照不得保留明文秘密；与迁移前快照共用同一脱敏清单。
                # VACUUM 同时清除 freelist 中可能残留的旧页。部署配置文件中的
                # 秘密不受影响。
                store_module.scrub_secrets(
                    destination,
                    totp_key_file=os.path.join(os.path.dirname(self.store.path), "totp.key"))
                destination.execute("VACUUM")
                destination.close()
                destination = None
                if not _integrity_ok(temporary):
                    raise PortalError("备份完整性校验失败", code="backup_integrity_failed")
                os.chmod(temporary, 0o600)
                _fsync_file(temporary)
                os.replace(temporary, final_path)
                published = True
                _fsync_directory(self.directory)
                size = os.path.getsize(final_path)
                digest = _sha256(final_path)
                # DB 元数据与 sidecar 同属一次发布：sidecar 失败会回滚 completed 行，
                # 由外层异常路径登记 failed，绝不留下指向已删除文件的幽灵记录。
                with self.store.transaction():
                    cursor = self.store.execute(
                        """INSERT INTO backups(filename, path, size_bytes, sha256, kind, status,
                                               created_by, created_at, completed_at, error)
                           VALUES(?,?,?,?,?,'completed',?,?,?,?)""",
                        (filename, final_path, size, digest, kind, created_by, now, now, ""))
                    result = _public(self.store.one("SELECT * FROM backups WHERE id = ?",
                                                    (cursor.lastrowid,)))
                    # 独立清单在写回前登记自动备份；恢复后即使数据库元数据写入
                    # 失败，列表与下载仍能发现这份安全网。清单附带版本元数据，
                    # 但 backups 表不新增列。
                    try:
                        import wbportal as portal_package
                        app_version = getattr(portal_package, "__version__", "")
                    except Exception:
                        app_version = ""
                    manifest = dict(result)
                    manifest["path"] = final_path
                    manifest["app_version"] = app_version
                    manifest["schema_version"] = int(store_module.SCHEMA_VERSION)
                    manifest["includes_secrets"] = False
                    self._write_sidecar(manifest)
                return result
            except Exception as exc:
                if destination is not None:
                    try:
                        destination.close()
                    except sqlite3.Error:
                        pass
                if published:
                    for path in (final_path, self._sidecar_path(filename)):
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
                self._log("备份创建失败：%s" % type(exc).__name__, level="WARN")
                try:
                    self.store.execute(
                        """INSERT INTO backups(filename, path, size_bytes, sha256, kind, status,
                                               created_by, created_at, completed_at, error)
                           VALUES(?,?,0,'',?,'failed',?,?,?,?)""",
                        (filename, final_path, kind, created_by, now, now,
                         "备份失败：%s" % type(exc).__name__))
                except Exception:
                    pass
                if isinstance(exc, PortalError):
                    raise
                raise PortalError("备份失败，请检查数据目录权限与磁盘空间",
                                  code="backup_failed") from exc
            finally:
                if os.path.exists(temporary):
                    try:
                        os.unlink(temporary)
                    except OSError:
                        pass

    def _validated_download(self, backup_id):
        row = self._row(backup_id)
        if row["status"] != "completed":
            raise PortalError("备份不可用", code="backup_unavailable")
        path = self._safe_path(row)
        if not os.path.isfile(path):
            raise PortalError("备份文件不存在", status=404, code="backup_file_missing")
        if os.path.getsize(path) != row["size_bytes"] or _sha256(path) != row["sha256"]:
            raise PortalError("备份文件校验失败", code="backup_integrity_failed")
        return row, path

    def download(self, backup_id):
        with self.access():
            row, path = self._validated_download(backup_id)
            chunks = []
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    chunks.append(chunk)
            return row["filename"], b"".join(chunks)

    @contextlib.contextmanager
    def open_download(self, backup_id):
        """供 HTTP 层流式下载：yield (filename, fileobj, size_bytes)。"""
        with self.access():
            row, path = self._validated_download(backup_id)
            with open(path, "rb") as handle:
                yield row["filename"], handle, int(row["size_bytes"])

    def open_download_handle(self, backup_id):
        """校验并返回已打开文件句柄；调用方负责分块发送并关闭。"""
        with self.access():
            row, path = self._validated_download(backup_id)
            handle = open(path, "rb")
            return row["filename"], handle, int(row["size_bytes"])

    def delete(self, backup_id):
        with self.access():
            row = self._row(backup_id)
            path = self._safe_path(row)
            if os.path.isfile(path):
                os.unlink(path)
            try:
                os.unlink(self._sidecar_path(row["filename"]))
            except FileNotFoundError:
                pass
            _fsync_directory(self.directory)
            self.store.execute("DELETE FROM backups WHERE id = ?", (row["id"],))
            return {"deleted": row["id"], "filename": row["filename"]}

    def cleanup(self, keep=10):
        try:
            keep = int(keep)
        except (TypeError, ValueError):
            raise PortalError("保留份数必须是整数", code="bad_retention")
        if keep < 1 or keep > 100:
            raise PortalError("保留份数必须在 1–100 之间", code="bad_retention")
        with self.access():
            rows = self.list()
            removed = []
            for item in rows[keep:]:
                row = dict(item)
                row["path"] = os.path.join(self.directory, item["filename"])
                try:
                    path = self._safe_path(row)
                    if os.path.isfile(path):
                        os.unlink(path)
                    try:
                        os.unlink(self._sidecar_path(row["filename"]))
                    except FileNotFoundError:
                        pass
                except (OSError, PortalError):
                    continue
                self.store.execute("DELETE FROM backups WHERE id = ?", (row["id"],))
                removed.append(row["id"])
            if removed:
                _fsync_directory(self.directory)
            return {"keep": keep, "removed": len(removed), "removed_ids": removed}

    @staticmethod
    def _restore_claims(store):
        try:
            return [dict(row) for row in store.query(
                "SELECT * FROM idempotency_records WHERE status IN (102, 103, 104)")]
        except sqlite3.Error:
            return []

    def restore(self, backup_id, confirmation, actor=None):
        if confirmation != "RESTORE":
            raise PortalError("请输入 RESTORE 完成二次确认", code="restore_confirmation_required")
        actor = actor or {}
        if self.before_restore is not None:
            try:
                self.before_restore()
            except Exception:
                pass
        with self._restore_access():
            row = self._row(backup_id)
            if row["status"] != "completed":
                raise PortalError("备份不可用", code="backup_unavailable")
            source = self._safe_path(row)
            if (not os.path.isfile(source) or os.path.getsize(source) != row["size_bytes"]
                    or _sha256(source) != row["sha256"]):
                raise PortalError("备份文件校验失败", code="backup_integrity_failed")

            database = self.store.path
            fd, staged = tempfile.mkstemp(prefix=".restore-", suffix=".db",
                                          dir=os.path.dirname(database))
            os.close(fd)
            try:
                shutil.copyfile(source, staged)
                os.chmod(staged, 0o600)
                if not _integrity_ok(staged):
                    raise PortalError("备份完整性校验失败，未修改当前数据库",
                                      code="backup_integrity_failed")
                _inspect_snapshot(staged)
                # 自动备份必须成功，否则不执行恢复。
                automatic = self.create(kind="pre_restore", created_by=actor.get("id"))

                # 保留进行中的幂等记录（102/103/104）；写回后按用户是否存在过滤。
                started_claims = self._restore_claims(self.store)

                # 停写并递增连接代次；其他线程连接不再跨线程 close，而是在各自
                # 线程下一次访问时检测代次失效并重开。
                self._invalidate_connections()
                # 通过 SQLite 自身的备份 API 写回，避免 Windows 上替换仍被
                # WAL 句柄占用的数据库文件；写回期间所有 Store 访问均被门禁拦截。
                destination = sqlite3.connect(database, timeout=20, isolation_level=None)
                restored_source = None
                replaced = False
                try:
                    restored_source = sqlite3.connect(staged, timeout=20, isolation_level=None)
                    restored_source.backup(destination)
                    replaced = True
                finally:
                    if restored_source is not None:
                        restored_source.close()
                    if not replaced:
                        destination.close()
                        destination = None
                warnings = []
                partial_reasons = []
                integrity = "ok"
                if destination is not None:
                    try:
                        # 快照可能早于本次幂等占位；把进行中的幂等记录随写回保留，
                        # 确保写回后失败或进程中断都不会让同一请求再次执行副作用。
                        if _table_exists(destination, "idempotency_records"):
                            destination.executemany(
                                """INSERT OR IGNORE INTO idempotency_records(id, user_id, scope,
                                       idempotency_key, request_hash, response_json, status, created_at, expires_at)
                                   SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS(
                                       SELECT 1 FROM users WHERE id = ?)""",
                                [(claim["id"], claim["user_id"], claim["scope"], claim["idempotency_key"],
                                  claim["request_hash"], claim["response_json"], claim["status"],
                                  claim["created_at"], claim["expires_at"], claim["user_id"])
                                 for claim in started_claims])
                        else:
                            warnings.append("快照缺少 idempotency_records 表，未回写进行中的幂等记录")
                            partial_reasons.append("idempotency")
                        if not _connection_integrity_ok(destination):
                            integrity = "failed"
                            warnings.append("恢复后完整性校验未通过，数据库状态不确定")
                            partial_reasons.append("integrity")
                    except sqlite3.Error as exc:
                        partial_reasons.append("idempotency")
                        warnings.append("幂等记录回写未完成：%s" % type(exc).__name__)
                    finally:
                        destination.close()
                    try:
                        _fsync_file(database)
                    except OSError as exc:
                        partial_reasons.append("fsync")
                        warnings.append("数据库落盘同步失败：%s" % type(exc).__name__)

                    migration_ok = True
                    try:
                        self.store._init_db()
                        # 恢复的旧快照可能保留明文 TOTP：写回后立即加密迁移，
                        # 缺少主密钥时在数据库同目录创建 0600 密钥文件。
                        store_module.encrypt_legacy_totp_secrets(self.store)
                    except Exception as exc:
                        migration_ok = False
                        partial_reasons.append("migration")
                        warnings.append("数据库迁移未完成：%s" % type(exc).__name__)
                    # 快照生成时尚未登记它自身；恢复后同时补回目标备份与
                    # 自动备份元数据，并保留原 ID，避免列表编号跳变。独立清单
                    # 已在写回前落盘，因此这里的失败不会丢掉自动备份入口。
                    try:
                        self.store.execute(
                            """INSERT OR IGNORE INTO backups(id, filename, path, size_bytes, sha256, kind,
                                   status, created_by, created_at, completed_at, error)
                               VALUES(?,?,?,?,?,?,'completed',?,?,?,?)""",
                            (row["id"], row["filename"], row["path"], row["size_bytes"], row["sha256"],
                             row["kind"], row["created_by"], row["created_at"], row["completed_at"], row["error"]))
                        self.store.execute(
                            """INSERT OR IGNORE INTO backups(id, filename, path, size_bytes, sha256, kind,
                                   status, created_by, created_at, completed_at, error)
                               VALUES(?,?,?,?,?,?,'completed',?,?,?,?)""",
                            (automatic["id"], automatic["filename"],
                             os.path.join(self.directory, automatic["filename"]),
                             automatic["size_bytes"], automatic["sha256"], "pre_restore",
                             actor.get("id"), automatic["created_at"], automatic["completed_at"], ""))
                    except Exception as exc:
                        partial_reasons.append("metadata")
                        warnings.append("备份元数据回写未完成：%s" % type(exc).__name__)
                    reload_ok = False
                    if self.on_restore is not None:
                        try:
                            self.on_restore()
                            reload_ok = True
                        except Exception as exc:
                            partial_reasons.append("reload")
                            warnings.append("运行时配置重载失败：%s" % type(exc).__name__)
                    actor_id = actor.get("id")
                    try:
                        if actor_id is not None and self.store.user_by_id(actor_id) is None:
                            actor_id = None
                        self.store.audit(actor_id, actor.get("email") or "", "backup_restore",
                                         target=str(row["id"]), ip=actor.get("ip") or "",
                                         detail=json.dumps({"status": "partial" if warnings else "success",
                                                            "backup_id": row["id"],
                                                            "auto_backup_id": automatic["id"],
                                                            "integrity": integrity,
                                                            "warnings": partial_reasons},
                                                           ensure_ascii=False))
                    except Exception as exc:
                        partial_reasons.append("audit")
                        warnings.append("恢复审计写入失败：%s" % type(exc).__name__)
                    if not migration_ok:
                        # 迁移失败后暂停写入，避免服务继续按旧 schema 写库。
                        self.store._schema_unavailable = "restore_migration_failed"
                    restart_required = bool(
                        warnings or not reload_ok or not migration_ok or integrity != "ok")
                    return {"restored": row["id"], "filename": row["filename"],
                            "auto_backup_id": automatic["id"], "integrity": integrity,
                            "reload_ok": reload_ok, "restart_required": restart_required,
                            "partial": bool(warnings), "warnings": warnings}
                raise PortalError("恢复失败，请检查自动备份与数据目录状态",
                                  code="restore_failed")
            except Exception as exc:
                # 当前数据库仍在时记录失败；已替换的数据库由上面的成功审计负责。
                try:
                    if os.path.isfile(database) and not getattr(
                            self.store, "_schema_unavailable", None):
                        self.store.audit(actor.get("id"), actor.get("email") or "",
                                         "backup_restore_failed", target=str(row["id"]),
                                         ip=actor.get("ip") or "",
                                         detail=json.dumps({"status": "failed",
                                                            "error_type": type(exc).__name__},
                                                           ensure_ascii=False))
                except Exception:
                    pass
                if isinstance(exc, PortalError):
                    raise
                self._log("备份恢复失败：%s" % type(exc).__name__, level="ERROR")
                raise PortalError("恢复失败，请检查自动备份与数据目录状态",
                                  code="restore_failed") from exc
            finally:
                if os.path.exists(staged):
                    try:
                        os.unlink(staged)
                    except OSError:
                        pass
