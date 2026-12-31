#!/usr/bin/env python3
"""WorkBuddy2API-Hub-Portal 启动入口。

用法：
  python run.py --config config.json            # 启动门户
  python run.py --config config.json --check    # 只自检配置与数据库，不启动
  python run.py --version                       # 打印版本

设计取舍：
* 只依赖标准库（与仓库其余部分「纯 Python 标准库」口径一致）。
* 配置文件相对路径一律相对配置文件所在目录解析，任意工作目录启动结果一致。
* 数据库目录、outbox 目录在启动前自动创建；Store 自身也会建目录，这里提前
  建是为了让 --check 与首次启动的报错信息更早、更直白。
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sqlite3
import sys
import threading

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import wbportal as pkg  # noqa: E402
import wbportal.config as config_mod  # noqa: E402


def _read_version():
    path = os.path.join(ROOT, "VERSION")
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read().strip()
        return text or pkg.__version__
    except OSError:
        return pkg.__version__


def _resolve_paths(cfg, config_path):
    """把 database / outbox_dir 等相对路径解析成绝对路径（相对配置文件目录）。"""
    base = os.path.dirname(os.path.abspath(config_path)) if config_path else os.getcwd()
    cfg = json.loads(json.dumps(cfg))
    db = cfg.get("database") or "data/portal.db"
    if not os.path.isabs(db):
        db = os.path.join(base, db)
    cfg["database"] = os.path.normpath(db)
    smtp = cfg.setdefault("smtp", {})
    outbox = smtp.get("outbox_dir") or ""
    if outbox and not os.path.isabs(outbox):
        smtp["outbox_dir"] = os.path.normpath(os.path.join(base, outbox))
    usage = cfg.get("usage") or {}
    usage_dir = usage.get("usage_dir") or ""
    if usage_dir and not os.path.isabs(usage_dir):
        usage["usage_dir"] = os.path.normpath(os.path.join(base, usage_dir))
    return cfg


def run_check(cfg, config_path):
    from wbportal.store import SCHEMA_VERSION

    problems = []
    try:
        config_mod.host_guard_problem(cfg)
    except Exception as exc:
        problems.append("Host 门禁：%s" % exc)

    db_path = cfg.get("database") or ""
    if not db_path:
        problems.append("未配置 database")
    elif os.path.isfile(db_path):
        try:
            uri = "file:" + db_path.replace("\\", "/") + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5)
            try:
                row = conn.execute(
                    "SELECT version FROM schema_version WHERE id=1").fetchone()
                if row is None:
                    problems.append("数据库缺少 schema_version")
                elif int(row[0]) > SCHEMA_VERSION:
                    problems.append("数据库 schema 版本 %d 高于本程序支持的 %d"
                                    % (int(row[0]), SCHEMA_VERSION))
                qc = conn.execute("PRAGMA quick_check").fetchone()
                if not qc or qc[0] != "ok":
                    problems.append("数据库完整性自检失败")
            finally:
                conn.close()
        except Exception as exc:
            problems.append("数据库检查失败：%s" % exc)
    else:
        problems.append("数据库不存在（首次启动会自动创建）：%s" % db_path)

    gateway = cfg.get("gateway") or {}
    if not str(gateway.get("panel_password") or "").strip() and \
            not str(os.environ.get(gateway.get("panel_password_env") or "") or "").strip():
        print("WARN: 未配置网关面板口令（gateway.panel_password 或环境变量 %s），"
              "管理面同步将不可用" % (gateway.get("panel_password_env") or "WB_PANEL_PASSWORD"))

    smtp = cfg.get("smtp") or {}
    sec = cfg.get("security") or {}
    if smtp.get("backend") != "smtp" and not sec.get("allow_console_otp", False):
        problems.append("smtp.backend 非 smtp 且未显式 security.allow_console_otp=true")

    if problems:
        print("CHECK FAILED:")
        for item in problems:
            print(" -", item)
        return 1
    print("CHECK OK")
    print("database=%s schema=%d listen=%s:%s"
          % (db_path, SCHEMA_VERSION, cfg.get("listen_host"), cfg.get("listen_port")))
    return 0


def build_portal(cfg):
    """按配置组装 Store / Mailer / GatewayClient / Portal，返回 (portal, store)。"""
    from wbportal.gateway import GatewayClient
    from wbportal.mailer import Mailer
    from wbportal.service import Portal
    from wbportal.store import Store

    def log(message, level="INFO"):
        logging.getLogger("wbportal").log(getattr(logging, str(level).upper(), logging.INFO),
                                          "%s", message)

    store = Store(cfg["database"])
    mailer = Mailer(cfg, log=log)
    gateway = GatewayClient(cfg, store, log=log)
    portal = Portal(cfg, store, gateway, mailer, log=log)
    portal.bootstrap()
    return portal, store


def main(argv=None):
    parser = argparse.ArgumentParser(description="WorkBuddy2API-Hub-Portal")
    parser.add_argument("--version", action="store_true", help="打印版本后退出")
    parser.add_argument("--config", default=None, help="配置文件路径")
    parser.add_argument("--host", default=None, help="覆盖监听地址（不改配置文件）")
    parser.add_argument("--port", type=int, default=None, help="覆盖监听端口（不改配置文件）")
    parser.add_argument("--check", action="store_true", help="只自检配置与数据库，不启动服务")
    args = parser.parse_args(argv)

    if args.version:
        print(_read_version())
        return 0
    if args.port is not None and not (1 <= args.port <= 65535):
        print("port 必须在 1-65535", file=sys.stderr)
        return 2

    config_path = args.config
    if config_path is None:
        default_path = os.path.join(os.getcwd(), "config.json")
        if os.path.isfile(default_path):
            config_path = default_path
    if config_path is None:
        print("未指定 --config，且当前目录没有 config.json", file=sys.stderr)
        return 2
    try:
        cfg = config_mod.load(config_path)
    except Exception as exc:
        print("配置加载失败：%s" % exc, file=sys.stderr)
        return 2
    cfg = _resolve_paths(cfg, config_path)
    if args.host:
        cfg["listen_host"] = args.host
    if args.port:
        cfg["listen_port"] = args.port

    if args.check:
        return run_check(cfg, config_path)

    try:
        problem = config_mod.host_guard_problem(cfg)
    except Exception as exc:
        problem = str(exc)
    if problem:
        print("启动拒绝：%s" % problem, file=sys.stderr)
        return 2

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        portal, store = build_portal(cfg)
    except Exception as exc:
        print("初始化失败：%s" % exc, file=sys.stderr)
        return 2

    from wbportal.api import make_server

    host = str(cfg["listen_host"])
    port = int(cfg["listen_port"])
    try:
        server, _api = make_server(cfg, portal)
    except OSError as exc:
        print("监听失败 %s:%s：%s" % (host, port, exc), file=sys.stderr)
        return 2

    portal.start_background()

    def _stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
    except Exception:
        pass

    logging.getLogger("wbportal").info("listening on %s:%s", host, port)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        portal.stop_background()
        server.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
