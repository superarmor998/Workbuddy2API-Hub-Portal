"""多网关同步结果的纯函数聚合 helpers。

输入结果只做读取，返回的网关列表与嵌套统计均为独立副本。同步结果默认
只包含启用网关；空结果不视为成功。
"""

from copy import deepcopy


def _count(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _text(value):
    return "" if value is None else str(value)


def _error_entry(gateway):
    return {
        "gateway_id": gateway.get("gateway_id"),
        "name": _text(gateway.get("name")),
        "error": _text(gateway.get("error")),
    }


def merge_ingest_results(results):
    """汇总各网关用量摄入结果；单网关错误不会中断聚合。"""
    gateways = []
    totals = {"rows": 0, "events": 0, "skipped": 0}
    errors = []
    backfill = False

    for result in results or []:
        if not isinstance(result, dict):
            result = {"error": "无效的网关摄入结果"}
        raw_stats = result.get("stats")
        stats = deepcopy(raw_stats) if isinstance(raw_stats, dict) else {}
        for field in totals:
            stats[field] = _count(stats.get(field))
            totals[field] += stats[field]
        stats["rebuilt"] = bool(stats.get("rebuilt"))
        stats["backfill"] = bool(stats.get("backfill") or stats["rebuilt"])
        error = _text(result.get("error") or stats.get("error"))
        stats["error"] = error
        gateway = {
            "gateway_id": result.get("gateway_id"),
            "name": _text(result.get("name")),
            "ok": not error,
            "stats": stats,
            "error": error,
        }
        gateways.append(gateway)
        backfill = backfill or stats["backfill"]
        if error:
            errors.append(_error_entry(gateway))

    return {
        "ok": bool(gateways) and not errors,
        "gateways": gateways,
        "totals": totals,
        "errors": errors,
        "backfill": backfill,
    }


def merge_sync_results(results):
    """汇总启用网关的 Key/配额同步结果。

    ``gateway_synced`` 仅在所有网关均成功且没有缺失 Key 时为真；只要
    存在完全同步或已取得部分进度的网关、但整体未完成时状态为
    ``partial``，否则为 ``failed``。
    """
    gateways = []
    totals = {"checked": 0, "changed": 0, "missing": 0}
    errors = []

    for result in results or []:
        if not isinstance(result, dict):
            result = {"ok": False, "error": "无效的网关同步结果"}
        gateway = deepcopy(result)
        gateway["gateway_id"] = result.get("gateway_id")
        gateway["name"] = _text(result.get("name"))
        gateway["ok"] = bool(result.get("ok"))
        for field in totals:
            gateway[field] = _count(result.get(field))
            totals[field] += gateway[field]
        gateway["error"] = _text(result.get("error"))
        # status 统一由 ok/missing/changed/checked 推导，覆盖上游自带的矛盾状态。
        if gateway["ok"] and not gateway["missing"]:
            gateway["status"] = "success"
        elif gateway["ok"] or gateway["changed"] or (
                gateway["missing"] and gateway["missing"] < gateway["checked"]):
            gateway["status"] = "partial"
        else:
            gateway["status"] = "failed"
        gateways.append(gateway)
        if gateway["error"]:
            errors.append(_error_entry(gateway))

    synced = [gateway for gateway in gateways
              if gateway["ok"] and not gateway["missing"]]
    progressed = any(gateway["status"] == "partial" for gateway in gateways)
    gateway_synced = bool(gateways) and len(synced) == len(gateways)
    if gateway_synced:
        status = "success"
    elif synced or progressed:
        status = "partial"
    else:
        status = "failed"

    return {
        "ok": gateway_synced,
        "gateway_synced": gateway_synced,
        "partial": status == "partial",
        "status": status,
        "gateways": gateways,
        "totals": totals,
        "errors": errors,
    }


def summarize_gateway_health(rows):
    """汇总网关健康摘要，兼容即时 ``ok`` 与存储层 ``last_health_ok``。"""
    gateways = []
    reachable = 0
    healthy = 0

    for row in rows or []:
        if not isinstance(row, dict):
            row = {"ok": False, "error": "无效的网关健康摘要"}
        gateway = deepcopy(row)
        if "ok" in row:
            is_reachable = bool(row.get("ok"))
        elif "last_health_ok" in row:
            is_reachable = bool(row.get("last_health_ok"))
        elif "reachable" in row:
            is_reachable = bool(row.get("reachable"))
        else:
            is_reachable = bool(row.get("healthy"))
        error = _text(row.get("error") or row.get("last_error"))
        is_healthy = is_reachable and not error
        gateway["ok"] = is_healthy
        gateway["error"] = error
        gateways.append(gateway)
        reachable += int(is_reachable)
        healthy += int(is_healthy)

    total = len(gateways)
    unhealthy = total - healthy
    return {
        "ok": total > 0 and unhealthy == 0,
        "reachable": reachable,
        "total": total,
        "healthy": healthy,
        "unhealthy": unhealthy,
        "gateways": gateways,
    }
