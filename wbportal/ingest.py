"""把网关用量账本折叠成「用户 × 天 × 模型」的聚合。

两种数据源
----------
``file``（推荐）
    直接读 ``usage/usage.jsonl`` 及其封存段 ``usage.jsonl.segments/``。
    网关轮转时会把整份文件改名成段，逻辑顺序不变，所以这里用**逻辑偏移**
    续读：偏移之前的字节永远不再解析，只有段丢失 / 文件被截断时才整份重建。
    精度最高，也不额外压网关。

``http``（跨机部署）
    通过网关 ``/usage/recent?key=<id>`` 按 Key 拉最近记录，用每用户 ``at``
    水位线去重。最多回看 5000 条；网关只保留最近的账本时老数据自然取不到，
    所以跨机场景建议同时把 usage 目录挂给门户。

无论哪种源，聚合都是**增量累加**的：行只加一次，重启后从偏移/水位继续。
"""

import gzip
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

import logging

from wbportal import credit_rates, invites, usage_ledger

_LOG = logging.getLogger(__name__)

SEGMENT_RE = re.compile(r"^(\d{20})\.(\d+)\.(\d+)\.(\d+)\.jsonl(?:\.gz)?$")
_INGEST_LOCK = threading.Lock()


def _day_of(row):
    """统一业务日（UTC+8）；优先由 at 计算，缺失/非法时按 iso 校验口径回退。"""
    at = row.get("at")
    if at not in (None, ""):
        try:
            day = usage_ledger.business_day(float(at))
        except (TypeError, ValueError, OverflowError):
            day = ""
        if day:
            return day
    return usage_ledger.day_from_iso(row.get("iso"))


def _segments(path):
    directory = path + ".segments"
    try:
        names = os.listdir(directory)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise OSError("读取用量段目录失败（%s）：%s" % (directory, exc))
    items = []
    for name in names:
        match = SEGMENT_RE.match(name)
        if match is None:
            if ".jsonl" in name and not name.startswith("."):
                _LOG.warning("忽略无法识别的用量段文件：%s", os.path.join(directory, name))
            continue
        start, size = int(match.group(1)), int(match.group(4))
        items.append((start, size, os.path.join(directory, name)))
    items.sort(key=lambda item: item[0])
    return items


def _open_segment(entry):
    _start, _size, path = entry
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def _validate_segments(path, segments):
    expected = 0
    for start, size, full in segments:
        if start != expected:
            raise OSError("用量段不连续：期望起始偏移 %d，实际 %d（%s）" %
                          (expected, start, full))
        expected += size
    return expected


def _segments_contiguous(segments):
    expected = 0
    for start, size, _full in segments:
        if start != expected:
            return False
        expected += size
    return True


def _segment_layout(segments):
    """记录不可变封存段身份；活动文件的追加不会改变这些元数据。"""
    layout = []
    for start, size, full in segments:
        stat = os.stat(full)
        layout.append({
            "name": os.path.basename(full), "start": int(start), "size": int(size),
            "disk_size": int(stat.st_size), "mtime_ns": int(stat.st_mtime_ns),
        })
    return layout


def _active_start(segments):
    if not segments:
        return 0
    start, size, _full = segments[-1]
    return int(start + size)


def _file_chain_next(chain, offset, raw):
    """把逻辑偏移与完整行内容纳入链哈希，任何已读前缀变化都会改变结果。"""
    metadata = int(offset).to_bytes(8, "big") + len(raw).to_bytes(8, "big")
    return hashlib.sha256(chain + metadata + raw).hexdigest()


def _file_prefix_state(path, offset, segments):
    """流式重放已读前缀；不抽样，避免中段等长重写绕过游标校验。"""
    if offset == 0:
        return 0, "", 0
    last_offset = 0
    chain = b""
    rows = 0
    for new_offset, raw in _iter_logical(path, 0, allow_gaps=True, segments=segments):
        if new_offset > offset or not raw.endswith(b"\n"):
            break
        chain = bytes.fromhex(_file_chain_next(chain, new_offset, raw))
        rows += 1
        last_offset = new_offset
        if last_offset == offset:
            break
    return last_offset, chain.hex(), rows


def _file_cursor(path, offset, segments=None, chain="", rows=0):
    segments = _segments(path) if segments is None else segments
    return {
        "offset": int(offset), "chain": chain, "rows": int(rows),
        "segments": _segment_layout(segments),
        "active_start": _active_start(segments),
    }


def _file_cursor_matches(path, cursor, segments):
    """旧 offset-only/抽样锚点游标一律先重建；新游标验证完整前缀链。"""
    if not isinstance(cursor, dict) or "chain" not in cursor or "rows" not in cursor:
        return False
    try:
        offset = int(cursor.get("offset") or 0)
        last_offset, chain, rows = _file_prefix_state(path, offset, segments)
        return (last_offset == offset and chain == cursor.get("chain") and
                rows == int(cursor.get("rows") or 0))
    except (OSError, TypeError, ValueError, OverflowError):
        return False


def _layout_requires_rebuild(cursor, segments):
    """识别段缺失/替换，同时允许正常轮转在旧活动位置追加新段。"""
    current = _segment_layout(segments)
    previous = cursor.get("segments") if isinstance(cursor, dict) else None
    if not isinstance(previous, list):
        return not _segments_contiguous(segments)
    if current == previous:
        return False
    current_by_name = {item["name"]: item for item in current}
    previous_names = set()
    for old in previous:
        if not isinstance(old, dict) or "name" not in old:
            return True
        name = old["name"]
        previous_names.add(name)
        if current_by_name.get(name) != old:
            return True
    try:
        expected = int(cursor.get("active_start"))
    except (TypeError, ValueError, OverflowError):
        return True
    additions = sorted((item for item in current if item["name"] not in previous_names),
                       key=lambda item: item["start"])
    if not additions:
        return True
    for item in additions:
        if int(item["start"]) != expected:
            return True
        expected += int(item["size"])
    return False


def _iter_logical(path, offset, allow_gaps=False, segments=None):
    """从逻辑偏移 ``offset`` 起逐行产出 (new_offset, raw_bytes)。"""
    segments = _segments(path) if segments is None else segments
    if not allow_gaps:
        _validate_segments(path, segments)
    base = 0
    for entry in segments:
        start, size, _full = entry
        if start + size <= offset:
            base = start + size
            continue
        chunk_base = start
        skip = max(0, offset - chunk_base)
        handle = _open_segment(entry)
        try:
            if skip:
                handle.read(skip)
            position = chunk_base + skip
            for line in handle:
                position += len(line)
                yield position, line
        finally:
            handle.close()
        base = start + size
    try:
        active_size = os.path.getsize(path)
    except OSError as exc:
        raise OSError("读取用量账本失败（%s）：%s" % (path, exc))
    base = _active_start(segments)
    if base + active_size <= offset:
        return
    with open(path, "rb") as handle:
        skip = max(0, offset - base)
        if skip:
            if skip > active_size:
                return
            handle.seek(skip)
        position = base + skip
        for line in handle:
            position += len(line)
            yield position, line


def _logical_size(path, segments=None):
    segments = _segments(path) if segments is None else segments
    total = _active_start(segments)
    try:
        total += os.path.getsize(path)
    except FileNotFoundError:
        pass
    return total


class IngestStats(object):
    def __init__(self):
        self.gateway_id = 0
        self.rows = 0       # 读入的用量记录条数
        self.written = 0    # 落到 usage_daily 的聚合行数
        self.skipped = 0
        self.rebuilt = False
        self.error = ""
        self.users = 0
        self.events = 0    # 规范化为账本事件的记录条数
        self.backfill = False
        self.partial = False  # 末尾存在尚未写完的 JSONL 行 / 截断的 Key 窗口
        self.partial_keys = []  # 截断/仅部分拉取的 Key 明细


def _gateway_setting_key(name, gateway_id):
    """gateway_id=0 沿用旧设置键，非零网关使用独立游标与回填状态。"""
    gateway_id = int(gateway_id or 0)
    return name if gateway_id == 0 else "%s:%d" % (name, gateway_id)


def _normalize_event(row, source, source_event_key, user_id, weight_resolver, gateway_id=0):
    """在摄入边界补上网关身份，兼容尚无 gateway_id 参数的规范化器。"""
    event = usage_ledger.normalize_event(
        row, source, source_event_key, user_id, weight_resolver)
    if event is not None:
        event["gateway_id"] = int(gateway_id or 0)
    return event


def _fold_row(row, user_id, buckets, weight_resolver=None):
    day = _day_of(row)
    if not day or not usage_ledger.valid_token_numbers(row):
        return False
    model = str(row.get("model") or "unknown")
    try:
        prompt = int(row.get("prompt_tokens") or 0)
        completion = int(row.get("completion_tokens") or 0)
        total = int(row.get("total_tokens") or 0) or (prompt + completion)
        credit = float(row.get("credit") or 0)
    except (TypeError, ValueError, OverflowError):
        return False
    if not all(0 <= value <= usage_ledger.SQLITE_INT64_MAX
               for value in (prompt, completion, total)):
        return False
    status = row.get("status")
    outcome = str(row.get("outcome") or "")
    error = 1 if (outcome in ("failed", "client_aborted", "upstream_aborted")
                  or (isinstance(status, int) and status >= 400)) else 0
    key = (day, int(user_id), model)
    try:
        count = max(1, int(row.get("n") or 1))
    except (TypeError, ValueError, OverflowError):
        count = 1
    if count > usage_ledger.SQLITE_INT64_MAX:
        return False
    standard = total
    if weight_resolver is not None:
        try:
            at = float(row.get("at") or time.time())
            resolved = weight_resolver(model, at)
            weighted = None
            if isinstance(resolved, dict):
                rates = resolved.get("rates")
                if isinstance(rates, dict):
                    if row.get("prompt_tokens") is None and row.get("completion_tokens") is None:
                        weighted = None
                    else:
                        cache_read = row.get("cache_read_tokens")
                        if cache_read is None:
                            cache_read = row.get("cached_tokens")
                        weighted = credit_rates.compute_standard_tokens(
                            model, prompt, completion, cache_read or 0,
                            resolved.get("multiplier", 1.0))
                if weighted is None:
                    weighted = int(round(total * max(0.0, float(resolved.get("fallback") or 0.0))))
            else:
                weighted = int(round(total * float(resolved)))
            if 0 <= weighted <= usage_ledger.SQLITE_INT64_MAX:
                standard = weighted
        except (TypeError, ValueError, OverflowError):
            standard = min(total, max(0, int(round(total * 0.003186))))
    if not usage_ledger.derived_integers_fit(row, count, standard):
        return False
    slot = buckets.get(key)
    if slot is None:
        slot = buckets[key] = [0, 0, 0, 0, 0, 0.0, 0]
    slot[0] += count
    slot[1] += error * count
    slot[2] += prompt
    slot[3] += completion
    slot[4] += total
    slot[5] += credit
    slot[6] += standard
    return True


def _flush(store, buckets, stats):
    if not buckets:
        return
    rows = [(day, user_id, model, values[0], values[1], values[2],
             values[3], values[4], values[6], values[5])
            for (day, user_id, model), values in buckets.items()]
    store.add_usage(rows)
    stats.written += len(rows)


def _fold_legacy_row(row, user_id, source_event_key, weight_resolver):
    """保留旧折叠口径，并返回带来源身份的旧配额行。"""
    buckets = {}
    if not _fold_row(row, user_id, buckets, weight_resolver):
        return None
    (day, _user_id, model), values = next(iter(buckets.items()))
    return (source_event_key, day, user_id, model), values


def _legacy_rows(buckets):
    return {identity: (day, user_id, model, values[0], values[1], values[2],
                       values[3], values[4], values[6], values[5])
            for (identity, day, user_id, model), values in buckets.items()}


def _source_legacy_rows(rows, source):
    """非 file 来源显式携带 source，避免旧配额兜底误判为 file 身份。"""
    return {(source, key): value for key, value in rows.items()}


def _other_source_events(store, source, gateway_id=0):
    return [dict(row) for row in store.query(
        "SELECT * FROM usage_events WHERE NOT (source = ? AND gateway_id = ?) ORDER BY id",
        (source, int(gateway_id or 0)))]


def _fallback_legacy_rows(events):
    """为保留的其他来源事件重建旧配额行，沿用原 ``_fold_row`` 口径。"""
    rows = []
    for event in events:
        count = event["request_count"]
        try:
            failed = int(event.get("status") or 0) >= 400
        except (TypeError, ValueError):
            failed = False
        errors = count if (failed or event.get("outcome") in
                          ("failed", "client_aborted", "upstream_aborted")) else 0
        rows.append((
            event["day"], event["user_id"], event["served_model"], count, errors,
            event.get("prompt_tokens") or 0,
            event.get("completion_tokens") or 0,
            event.get("total_tokens") or 0,
            event.get("standard_tokens") or 0,
            event.get("credit") or 0))
    return rows


def _rebuild_backfill(source, stats, started_at):
    return {
        "status": "complete", "source": source, "started_at": started_at,
        "completed_at": time.time(), "rows": stats.rows, "skipped": stats.skipped,
        "error": "", "rebuilt": True,
    }


def _compensate_file_quota(store, path, users, start, end, stats, weight_resolver):
    """只补齐旧配额，不重复写事件；每批原子提交旧配额与游标。"""
    buckets = {}
    pending = []
    position = start
    lines = 0
    cursor_key = _gateway_setting_key("usage_state", stats.gateway_id)

    def flush_batch():
        nonlocal buckets, pending
        if pending:
            stored = usage_ledger.stored_standard_tokens(store, [
                (stats.gateway_id, "file", identity)
                for _row, _user_id, identity in pending
            ])
            for row, user_id, identity in pending:
                folded = _fold_legacy_row(row, user_id, identity, weight_resolver)
                if folded is not None:
                    key, values = folded
                    standard = stored.get((int(stats.gateway_id or 0), "file", identity))
                    if standard is not None:
                        values[6] = standard
                    buckets[key] = values
            pending = []
        rows = _legacy_rows(buckets)
        store.commit_legacy_batch(
            list(rows.values()),
            cursor_updates={cursor_key: {"offset": int(position), "at": time.time()}})
        stats.written += len({tuple(row[:3]) for row in rows.values()})
        buckets = {}

    for new_offset, raw in _iter_logical(path, start):
        if new_offset > end:
            break
        position = new_offset
        if not raw.endswith(b"\n"):
            position -= len(raw)
            break
        lines += 1
        line = raw.strip()
        if line:
            try:
                row = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                row = None
            if isinstance(row, dict):
                user_id = users.get(str(row.get("key") or ""))
                if user_id:
                    pending.append((row, user_id, "file:%d" % new_offset))
        if lines % 500 == 0:
            flush_batch()
    flush_batch()
    return position


def ingest_file(cfg, store, log=None, weight_resolver=None, gateway_id=0):
    """增量读取 JSONL 账本。返回 IngestStats。"""
    log = log or (lambda message, level="INFO": None)
    stats = IngestStats()
    stats.gateway_id = int(gateway_id or 0)
    usage_dir = cfg["usage"]["usage_dir"]
    path = os.path.join(usage_dir, cfg["usage"]["usage_log"])
    users = usage_ledger.key_user_map(store)
    stats.users = len(users)
    state_key = _gateway_setting_key("usage_state", gateway_id)
    event_state_key = _gateway_setting_key("usage_event_state", gateway_id)
    state = store.setting_json(state_key, {}) or {}
    event_state = store.setting_json(event_state_key, {}) or {}
    file_cursor = event_state.get("file") if isinstance(event_state, dict) else None
    backfill = not isinstance(file_cursor, dict) or "offset" not in file_cursor
    stats.backfill = backfill
    backfill_record, started_at = _backfill_context(store, "file", stats)
    if not os.path.exists(path):
        stats.error = "找不到用量账本：%s" % path
        _fail_backfill(store, "file", stats, backfill_record, started_at)
        return stats
    try:
        segments = _segments(path)
        total = _logical_size(path, segments)
        quota_offset = int(state.get("offset") or 0)
        quota_rebuild = quota_offset < 0 or quota_offset > total
        event_offset = 0 if backfill else int(file_cursor.get("offset") or 0)
        event_rebuild = event_offset < 0 or event_offset > total
        layout_rebuild = _layout_requires_rebuild(file_cursor, segments)
        content_rebuild = (event_offset > 0 and
                           not _file_cursor_matches(path, file_cursor, segments))
    except (OSError, TypeError, ValueError, OverflowError) as exc:
        stats.error = "读取用量账本失败：%s" % exc
        log(stats.error, level="WARN")
        _fail_backfill(store, "file", stats, backfill_record, started_at)
        return stats
    stats.rebuilt = (quota_rebuild or event_rebuild or layout_rebuild or content_rebuild)
    if stats.rebuilt:
        quota_offset = 0
        event_offset = 0
        stats.backfill = True
    compensate_quota = stats.backfill or stats.rebuilt
    events = []
    legacy_buckets = {}
    batch_rows = 0
    batch_end = event_offset
    chain = "" if event_offset == 0 else str(file_cursor.get("chain") or "")
    source_rows = 0 if event_offset == 0 else int(file_cursor.get("rows") or 0)

    def flush_batch():
        nonlocal events, legacy_buckets, batch_rows, batch_end
        if not batch_rows or stats.rebuilt:
            return
        # 旧配额行已按事件身份关联，与事件/游标在同一事务提交。
        rows = _legacy_rows(legacy_buckets)
        legacy_cursor_updates = (None if compensate_quota else
                                 {state_key: {"offset": int(batch_end), "at": time.time()}})
        cursor = _file_cursor(path, batch_end, segments, chain, source_rows)
        store.commit_usage_batch(
            events, legacy_rows=rows,
            cursor_updates={"file": cursor},
            update_quota=not compensate_quota,
            legacy_cursor_updates=legacy_cursor_updates,
            event_state_key=event_state_key, gateway_id=gateway_id)
        invites.reward_committed_events(store, events, cfg, log)
        if not compensate_quota:
            stats.written += len({tuple(row[:3]) for row in rows.values()})
        events = []
        legacy_buckets = {}
        batch_rows = 0

    try:
        for new_offset, raw in _iter_logical(path, event_offset, allow_gaps=True):
            if not raw.endswith(b"\n"):
                # 最后一行还没写完，留给下一轮；游标只越过完整行。
                stats.partial = True
                break
            batch_end = new_offset
            chain = _file_chain_next(bytes.fromhex(chain), new_offset, raw)
            source_rows += 1
            batch_rows += 1
            line = raw.strip()
            if not line:
                if batch_rows % 500 == 0:
                    flush_batch()
                continue
            source_event_key = "file:%d" % new_offset
            try:
                row = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                stats.skipped += 1
                row = None
            if row is None:
                pass
            elif not isinstance(row, dict):
                stats.skipped += 1
            else:
                user_id = users.get(str(row.get("key") or ""))
                if not user_id:
                    stats.skipped += 1
                else:
                    event = _normalize_event(
                        row, "file", source_event_key, user_id, weight_resolver,
                        gateway_id=gateway_id)
                    folded = _fold_legacy_row(
                        row, user_id, source_event_key, weight_resolver)
                    if folded is not None:
                        key, values = folded
                        legacy_buckets[key] = values
                    if event is None:
                        stats.skipped += 1
                    else:
                        events.append(event)
                        stats.events += 1
                    if folded is not None:
                        stats.rows += 1
                    else:
                        stats.skipped += 1
            if batch_rows % 500 == 0:
                flush_batch()
        if stats.rebuilt:
            other_events = _other_source_events(store, "file", gateway_id)
            rebuild_events = events + other_events
            stored_standard = usage_ledger.preserve_stored_standard_tokens(
                store, rebuild_events)
            for identity_key, values in legacy_buckets.items():
                standard = stored_standard.get(
                    (int(gateway_id or 0), "file", identity_key[0]))
                if standard is not None:
                    values[6] = standard
            current_legacy_rows = _source_legacy_rows(_legacy_rows(legacy_buckets), "file")
            legacy_rows = list(current_legacy_rows.values())
            legacy_rows.extend(_fallback_legacy_rows(other_events))
            cursor = _file_cursor(path, batch_end, segments, chain, source_rows)
            store.replace_usage_tables(
                rebuild_events, legacy_rows,
                cursor_updates={"file": cursor},
                legacy_cursor_updates={state_key: {
                    "offset": int(batch_end), "at": time.time()}},
                backfill=_rebuild_backfill("file", stats, started_at),
                source="file", legacy_only_rows=current_legacy_rows,
                event_state_key=event_state_key,
                backfill_by_source_key=_gateway_setting_key(
                    "usage_event_backfill_by_source", gateway_id),
                backfill_key=_gateway_setting_key("usage_event_backfill", gateway_id),
                gateway_id=gateway_id)
            invites.reward_committed_events(store, events, cfg, log)
            stats.written = len({tuple(row[:3]) for row in legacy_rows})
            return stats
        read_rows = batch_rows
        flush_batch()
        if stats.backfill and not read_rows:
            # 空账本也要记录事件游标，避免每轮重新回填。
            cursor = _file_cursor(path, batch_end, segments, chain, source_rows)
            store.commit_usage_batch(
                [], cursor_updates={"file": cursor},
                update_quota=False, event_state_key=event_state_key)
        if compensate_quota and quota_offset < batch_end:
            quota_offset = _compensate_file_quota(
                store, path, users, quota_offset, batch_end, stats, weight_resolver)
        if stats.backfill:
            _finish_backfill(store, "file", stats, backfill_record, started_at)
    except (OSError, sqlite3.Error, MemoryError) as exc:
        stats.error = ("内存不足，读取用量账本失败：%s" % exc
                       if isinstance(exc, MemoryError) else "读取用量账本失败：%s" % exc)
        log(stats.error, level="WARN")
        if stats.backfill and not stats.rebuilt:
            _fail_backfill(store, "file", stats, backfill_record, started_at)
    return stats


def _backfill_context(store, source, stats):
    records_key = _gateway_setting_key("usage_event_backfill_by_source", stats.gateway_id)
    latest_key = _gateway_setting_key("usage_event_backfill", stats.gateway_id)
    records = store.setting_json(records_key, {}) or {}
    record = records.get(source) if isinstance(records, dict) else None
    if not isinstance(record, dict):
        latest = store.setting_json(latest_key, {}) or {}
        record = latest if isinstance(latest, dict) and latest.get("source") == source else {}
    resumed = bool(record and record.get("status") != "complete")
    stats.backfill = stats.backfill or resumed
    started_at = (record.get("started_at") if resumed else None) or time.time()
    return record, started_at


def _store_backfill(store, source, payload, gateway_id=0):
    records_key = _gateway_setting_key("usage_event_backfill_by_source", gateway_id)
    latest_key = _gateway_setting_key("usage_event_backfill", gateway_id)
    records = store.setting_json(records_key, {}) or {}
    if not isinstance(records, dict):
        records = {}
    records[source] = payload
    store.set_setting(records_key, records)
    store.set_setting(latest_key, payload)


def _finish_backfill(store, source, stats, record, started_at):
    payload = {
        "status": "partial" if stats.error or stats.partial else "complete", "source": source,
        "started_at": started_at, "completed_at": time.time(),
        "rows": stats.rows + (int(record.get("rows") or 0)),
        "skipped": stats.skipped + (int(record.get("skipped") or 0)),
        "error": stats.error,
    }
    if stats.partial_keys:
        payload["partial_keys"] = list(stats.partial_keys)
    _store_backfill(store, source, payload, gateway_id=stats.gateway_id)


def _fail_backfill(store, source, stats, record, started_at):
    _store_backfill(store, source, {
        "status": "failed", "source": source,
        "started_at": started_at, "completed_at": None,
        "rows": stats.rows + (int(record.get("rows") or 0)),
        "skipped": stats.skipped + (int(record.get("skipped") or 0)),
        "error": stats.error,
    }, gateway_id=stats.gateway_id)


def _http_source_rows(rows, key_id):
    """为一次网关响应生成稳定身份；无 ID 的重复行按出现序号区分。"""
    occurrences = {}
    sourced = []
    for row in rows:
        stable_id = row.get("id") or row.get("request_id")
        if stable_id not in (None, ""):
            suffix = str(stable_id)
        else:
            fingerprint = usage_ledger.event_fingerprint(row)
            occurrence = occurrences.get(fingerprint, 0) + 1
            occurrences[fingerprint] = occurrence
            suffix = "%s:%d" % (fingerprint, occurrence)
        sourced.append((row, "http:%s:%s" % (key_id, suffix)))
    return sourced


def _http_timestamp(row):
    try:
        return float(row.get("at") or 0)
    except (TypeError, ValueError):
        return 0.0


def _compensate_http_quota(store, key_users, cursor, stats, weight_resolver):
    """从已提交事件补偿旧 HTTP 配额；每批配额、游标与恢复点原子提交。"""
    event_state_key = _gateway_setting_key("usage_event_state", stats.gateway_id)
    cursor_key = _gateway_setting_key("usage_http_cursor", stats.gateway_id)
    progress_key = _gateway_setting_key("usage_http_quota_compensation", stats.gateway_id)
    event_state = store.setting_json(event_state_key, {}) or {}
    event_cursors = event_state.get("http", {}) if isinstance(event_state, dict) else {}
    progress = store.setting_json(progress_key, {}) or {}
    if not isinstance(progress, dict):
        progress = {}
    for key_id in key_users:
        if key_id not in event_cursors:
            continue
        target = float(event_cursors.get(key_id) or 0)
        watermark = float(cursor.get(key_id) or 0)
        checkpoint = progress.get(key_id) if isinstance(progress.get(key_id), dict) else {}
        resuming = bool(checkpoint)
        if not resuming and target <= watermark:
            continue
        target_row = store.one(
            """SELECT at, id FROM usage_events
               WHERE source = 'http' AND gateway_id = ? AND caller_key_id = ? AND at <= ?
               ORDER BY at DESC, id DESC LIMIT 1""",
            (stats.gateway_id, key_id, target))
        if target_row is None:
            continue
        target_at = float(target_row["at"])
        target_id = int(target_row["id"])
        resume_at = float(checkpoint.get("at") or watermark)
        last_id = int(checkpoint.get("id") or 0)
        batch_cursor = max(watermark, resume_at)
        while True:
            # 旧游标只有时间；恢复点必须加入事件 ID，否则同秒下一批会被跳过。
            events = store.query(
                """SELECT * FROM usage_events
                   WHERE source = 'http' AND gateway_id = ? AND caller_key_id = ?
                     AND (at > ? OR (at = ? AND id > ?))
                     AND (at < ? OR (at = ? AND id <= ?))
                   ORDER BY at ASC, id ASC LIMIT 500""",
                (stats.gateway_id, key_id, resume_at, resume_at, last_id,
                 target_at, target_at, target_id))
            if not events:
                break
            legacy_buckets = {}
            for event in events:
                resume_at = float(event["at"])
                last_id = int(event["id"])
                batch_cursor = max(batch_cursor, resume_at)
                row = {
                    "at": event["at"], "iso": event["day"], "model": event["served_model"],
                    "n": event["request_count"], "outcome": event["outcome"],
                    "status": event["status"],
                    "prompt_tokens": event["prompt_tokens"] or 0,
                    "completion_tokens": event["completion_tokens"] or 0,
                    "total_tokens": event["total_tokens"] or 0,
                    "credit": event["credit"] or 0,
                }
                folded = _fold_legacy_row(
                    row, event["user_id"], event["source_event_key"], None)
                if folded is not None:
                    legacy_key, values = folded
                    values[6] = int(event["standard_tokens"])
                    legacy_buckets[legacy_key] = values
            legacy_rows = list(_legacy_rows(legacy_buckets).values())
            cursor[key_id] = batch_cursor
            progress[key_id] = {"id": last_id, "at": resume_at}
            store.commit_legacy_batch(
                legacy_rows, cursor_updates={
                    cursor_key: dict(cursor),
                    progress_key: progress,
                })
            stats.written += len({tuple(row[:3]) for row in legacy_rows})
        cursor[key_id] = target
        progress.pop(key_id, None)
        store.commit_legacy_batch(
            [], cursor_updates={
                cursor_key: dict(cursor),
                progress_key: progress,
            })


def ingest_http(cfg, store, gateway, log=None, weight_resolver=None, gateway_id=0):
    """按用户全部网关 Key 独立拉取、提交事件与旧配额。"""
    log = log or (lambda message, level="INFO": None)
    stats = IngestStats()
    stats.gateway_id = int(gateway_id or 0)
    cursor_key = _gateway_setting_key("usage_http_cursor", gateway_id)
    event_state_key = _gateway_setting_key("usage_event_state", gateway_id)
    migration_key = _gateway_setting_key("usage_http_cursor_per_key_migrated", gateway_id)
    compensation_key = _gateway_setting_key("usage_http_quota_compensation", gateway_id)
    compensation_progress = store.setting_json(compensation_key, {}) or {}
    if not isinstance(compensation_progress, dict):
        compensation_progress = {}
    cursor = store.setting_json(cursor_key, {}) or {}
    if not isinstance(cursor, dict):
        cursor = {}
    event_state = store.setting_json(event_state_key, {}) or {}
    event_cursors = event_state.get("http", {}) if isinstance(event_state, dict) else {}
    if not isinstance(event_cursors, dict):
        event_cursors = {}
    users = {}
    gateway_keys = {str(row["gateway_key_id"]): int(row["user_id"])
                    for row in store.query(
                        "SELECT gateway_key_id, user_id FROM api_keys "
                        "WHERE gateway_key_id IS NOT NULL AND gateway_key_id <> ''")}
    gateway_users = set(gateway_keys.values())
    key_owners = usage_ledger.key_user_map(store)
    for key_id, user_id in key_owners.items():
        if key_id not in gateway_keys and user_id in gateway_users:
            continue
        users.setdefault(int(user_id), []).append(key_id)
    key_users = {key_id: user_id for user_id, keys in users.items() for key_id in keys}
    stats.users = len(users)
    for key_id in key_users:
        event_cursor = event_cursors.get(key_id)
        if (event_cursor is None or float(cursor.get(key_id) or 0) < float(event_cursor)
                or isinstance(compensation_progress.get(key_id), dict)):
            stats.backfill = True
    backfill_record, started_at = _backfill_context(store, "http", stats)
    realm_map = None
    try:
        entries = gateway.list_keys()
        if isinstance(entries, list):
            realm_map = {
                str(item.get("id")): str(item.get("realm") or "").strip().lower()
                for item in entries
                if isinstance(item, dict) and item.get("id")
            }
    except Exception as exc:
        log("读取网关 Key 列表失败，回退逐页查询 realm：%s" %
            getattr(exc, "message", exc), level="WARN")
    previous_realm_map = getattr(gateway, "_key_realm_map", None)
    if realm_map is not None:
        try:
            gateway._key_realm_map = realm_map
        except Exception:
            pass
    try:
        if store.setting_json(migration_key) is not True:
            legacy_user_cursors = [(user_id, cursor[str(user_id)]) for user_id in users
                                   if str(user_id) in cursor]
            if legacy_user_cursors:
                migrated_cursor = dict(cursor)
                for user_id, legacy_cursor in legacy_user_cursors:
                    for key_id in users[user_id]:
                        migrated_cursor[key_id] = max(
                            migrated_cursor.get(key_id) or 0, legacy_cursor)
                # 游标复制与迁移标记同事务；事件游标不迁移，仍从 0 回填。
                store.commit_legacy_batch(
                    [], cursor_updates={
                        cursor_key: migrated_cursor,
                        migration_key: True,
                    })
                cursor = migrated_cursor
        for key_id, user_id in key_users.items():
            # 每个 Key 独立续读与回填；其他 Key 触发全局恢复时不压制本 Key 新配额。
            watermark = float(event_cursors.get(key_id) or 0)
            key_backfill = (
                key_id not in event_cursors or
                float(cursor.get(key_id) or 0) < float(event_cursors.get(key_id) or 0) or
                isinstance(compensation_progress.get(key_id), dict))
            try:
                rows = gateway.usage_rows(key_id, max_rows=5000)
            except Exception as exc:
                stats.error = "读取网关用量失败：%s" % getattr(exc, "message", exc)
                log(stats.error, level="WARN")
                continue
            if not isinstance(rows, list):
                rows = list(rows or [])
            truncated = bool(getattr(rows, "truncated", False))
            if truncated:
                stats.partial = True
                stats.partial_keys.append(str(key_id))
                log("网关 Key %s 用量窗口被截断（返回 %d 行），已处理当前窗口并继续下一轮：%s" %
                    (key_id, len(rows), getattr(rows, "total", "") or "unknown"),
                    level="WARN")
            events = []
            legacy_buckets = {}
            batch_rows = 0
            batch_cursor = watermark

            def flush_batch():
                nonlocal events, legacy_buckets, batch_rows
                if not batch_rows:
                    return
                legacy_rows = _source_legacy_rows(_legacy_rows(legacy_buckets), "http")
                if not key_backfill:
                    cursor[key_id] = batch_cursor
                legacy_cursor_updates = (None if key_backfill else
                                         {cursor_key: dict(cursor)})
                inserted = store.commit_usage_batch(
                    events, legacy_rows=legacy_rows,
                    cursor_updates={"http": {key_id: batch_cursor}},
                    update_quota=not key_backfill,
                    legacy_cursor_updates=legacy_cursor_updates,
                    event_state_key=event_state_key, gateway_id=stats.gateway_id)
                stats.events += int(inserted or 0)
                invites.reward_committed_events(store, events, cfg, log)
                if not key_backfill:
                    stats.written += len({tuple(row[:3]) for row in legacy_rows.values()})
                event_cursors[key_id] = batch_cursor
                events = []
                legacy_buckets = {}
                batch_rows = 0

            sourced = _http_source_rows(rows, key_id)
            sourced.sort(key=lambda item: _http_timestamp(item[0]))
            for row, identity in sourced:
                row_key = str(row.get("key") or "")
                if row_key and key_owners.get(row_key) != user_id:
                    continue
                try:
                    at = float(row.get("at") or 0)
                except (TypeError, ValueError):
                    stats.skipped += 1
                    continue
                batch_rows += 1
                batch_cursor = max(batch_cursor, at)
                event = _normalize_event(
                    row, "http", identity, user_id, weight_resolver, gateway_id=gateway_id)
                folded = _fold_legacy_row(
                    row, user_id, identity, weight_resolver)
                if event is not None:
                    # 网关响应可能省略 key；查询 Key 是该事件的可靠归属身份。
                    event["caller_key_id"] = key_id
                    events.append(event)
                if folded is not None:
                    legacy_key, values = folded
                    legacy_buckets[legacy_key] = values
                    stats.rows += 1
                else:
                    stats.skipped += 1
                if batch_rows % 500 == 0:
                    flush_batch()
            flush_batch()
            if key_backfill and key_id not in event_cursors:
                store.commit_usage_batch(
                    [], cursor_updates={"http": {key_id: watermark}},
                    update_quota=False, event_state_key=event_state_key)
                event_cursors[key_id] = watermark
        if stats.partial_keys:
            log("用量摄入存在截断/部分 Key：%s" % ", ".join(stats.partial_keys[:20]),
                level="WARN")
        if stats.backfill:
            _compensate_http_quota(
                store, key_users, cursor, stats, weight_resolver)
        if stats.backfill:
            if stats.error:
                _fail_backfill(store, "http", stats, backfill_record, started_at)
            else:
                _finish_backfill(store, "http", stats, backfill_record, started_at)
    except (OSError, sqlite3.Error, MemoryError) as exc:
        stats.error = ("内存不足，写入网关用量失败：%s" % exc
                       if isinstance(exc, MemoryError) else "写入网关用量失败：%s" % exc)
        log(stats.error, level="WARN")
        if stats.backfill:
            _fail_backfill(store, "http", stats, backfill_record, started_at)
    finally:
        try:
            if previous_realm_map is None:
                if hasattr(gateway, "_key_realm_map"):
                    delattr(gateway, "_key_realm_map")
            else:
                gateway._key_realm_map = previous_realm_map
        except Exception:
            pass
    return stats


_SQLITE_BASE_COLUMNS = (
    "id", "at", "model", "key", "outcome", "n", "prompt_tokens",
    "completion_tokens", "total_tokens", "credit",
)
_SQLITE_OPTIONAL_COLUMNS = (
    "status", "error_type", "endpoint", "session_id", "cost_cny",
    "cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
    "elapsed_ms", "ttft_ms", "retry_count", "fallback_from",
)


def _sqlite_columns(conn):
    present = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    columns = _SQLITE_BASE_COLUMNS + tuple(
        name for name in _SQLITE_OPTIONAL_COLUMNS if name in present)
    return columns


def _iter_sqlite_rows(conn, columns, start, end=None):
    sql = "SELECT %s FROM events WHERE id > ?" % ", ".join(columns)
    args = [start]
    if end is not None:
        sql += " AND id <= ?"
        args.append(end)
    sql += " ORDER BY id ASC"
    result = conn.execute(sql, args)
    while True:
        rows = result.fetchmany(500)
        if not rows:
            return
        yield rows


def _sqlite_chain_next(chain, item):
    fingerprint = bytes.fromhex(usage_ledger.event_fingerprint(item))
    return hashlib.sha256(chain + fingerprint).hexdigest()


def _sqlite_prefix_state(conn, columns, end):
    """流式计算已读前缀链，识别同 ID 更新、删除及空洞内插入。"""
    chain = b""
    rows = 0
    last_id = 0
    for chunk in _iter_sqlite_rows(conn, columns, 0, end):
        for values in chunk:
            item = dict(zip(columns, values))
            last_id = int(item["id"])
            chain = bytes.fromhex(_sqlite_chain_next(chain, item))
            rows += 1
    return last_id, chain.hex(), rows


def _sqlite_file_identity(path):
    stat = os.stat(path)
    identity = [int(stat.st_dev), int(stat.st_ino)]
    if os.name == "nt":
        # Windows 的 ctime 是创建时间；Unix 仅使用设备/inode，追加不改变身份。
        identity.append(int(stat.st_ctime_ns))
    return identity


def _sqlite_event_cursor(last_id, chain, rows, identity):
    return {
        "id": int(last_id), "chain": chain, "rows": int(rows),
        "identity": list(identity),
    }


def _compensate_sqlite_quota(store, conn, columns, users, start, end, stats,
                             weight_resolver):
    """只补齐旧 SQLite 配额，不重复写事件；每批原子提交旧游标。"""
    position = start
    cursor_key = _gateway_setting_key("usage_sqlite_cursor", stats.gateway_id)
    for rows in _iter_sqlite_rows(conn, columns, start, end):
        pending = []
        for values in rows:
            item = dict(zip(columns, values))
            position = max(position, int(item["id"]))
            user_id = users.get(str(item.get("key") or ""))
            if user_id:
                pending.append((item, user_id, "sqlite:%d" % int(item["id"])))
        stored = usage_ledger.stored_standard_tokens(store, [
            (stats.gateway_id, "sqlite", identity)
            for _item, _user_id, identity in pending
        ])
        legacy_rows = []
        for item, user_id, identity in pending:
            folded = _fold_legacy_row(item, user_id, identity, weight_resolver)
            if folded is not None:
                key, values = folded
                standard = stored.get((int(stats.gateway_id or 0), "sqlite", identity))
                if standard is not None:
                    values[6] = standard
                legacy_rows.extend(_legacy_rows({key: values}).values())
        store.commit_legacy_batch(
            legacy_rows, cursor_updates={cursor_key: position})
        stats.written += len({tuple(row[:3]) for row in legacy_rows})
    store.commit_legacy_batch(
        [], cursor_updates={cursor_key: end})
    return end


def ingest_sqlite(cfg, store, log=None, weight_resolver=None, gateway_id=0):
    """增量读取 Go 网关 SQLite 账本，并原子推进事件游标与旧配额游标。"""
    log = log or (lambda message, level="INFO": None)
    stats = IngestStats()
    stats.gateway_id = int(gateway_id or 0)
    usage_dir = cfg["usage"]["usage_dir"]
    path = os.path.join(usage_dir, "ledger.sqlite3")
    users = usage_ledger.key_user_map(store)
    stats.users = len(set(users.values()))
    cursor_key = _gateway_setting_key("usage_sqlite_cursor", gateway_id)
    event_state_key = _gateway_setting_key("usage_event_state", gateway_id)
    event_state = store.setting_json(event_state_key, {}) or {}
    sqlite_state = event_state.get("sqlite") if isinstance(event_state, dict) else None
    backfill = not isinstance(sqlite_state, dict) or "id" not in sqlite_state
    stats.backfill = backfill
    backfill_record, started_at = _backfill_context(store, "sqlite", stats)
    if not os.path.exists(path):
        stats.error = "找不到 Go 网关用量账本：%s" % path
        _fail_backfill(store, "sqlite", stats, backfill_record, started_at)
        return stats
    try:
        uri = Path(path).as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=20)
        try:
            columns = _sqlite_columns(conn)
            max_id = int(conn.execute(
                "SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0])
            cursor = int(store.setting(cursor_key, 0) or 0)
            event_cursor = 0 if backfill else int(sqlite_state.get("id") or 0)
            source_identity = _sqlite_file_identity(path)
            old_identity = (sqlite_state.get("identity")
                            if isinstance(sqlite_state, dict) else None)
            identity_rebuild = (old_identity is not None and
                                (not isinstance(old_identity, list) or
                                 old_identity != source_identity))
            stats.rebuilt = (cursor > max_id or event_cursor > max_id or
                             identity_rebuild)
            chain = ""
            source_rows = 0
            if not stats.rebuilt and event_cursor > 0:
                stored_chain = sqlite_state.get("chain")
                if not stored_chain or old_identity is None:
                    # 升级前游标无法证明已读内容未变，不能拿当前内容伪造基线后续读。
                    stats.rebuilt = True
                else:
                    prefix_id, prefix_chain, prefix_rows = _sqlite_prefix_state(
                        conn, columns, event_cursor)
                    stats.rebuilt = (
                        prefix_id != event_cursor or prefix_chain != stored_chain or
                        prefix_rows != int(sqlite_state.get("rows") or 0))
                    chain = prefix_chain
                    source_rows = prefix_rows
            if stats.rebuilt:
                stats.backfill = True
                cursor = 0
                event_cursor = 0
                chain = ""
                source_rows = 0
            last_id = event_cursor
            events = []
            legacy_buckets = {}
            batch_rows = 0

            def flush_batch():
                nonlocal events, legacy_buckets, batch_rows
                if not batch_rows or stats.rebuilt:
                    return
                rows = _source_legacy_rows(_legacy_rows(legacy_buckets), "sqlite")
                legacy_cursor_updates = (None if stats.backfill else
                                         {cursor_key: last_id})
                store.commit_usage_batch(
                    events, legacy_rows=rows,
                    cursor_updates={"sqlite": _sqlite_event_cursor(
                        last_id, chain, source_rows, source_identity)},
                    update_quota=not stats.backfill,
                    legacy_cursor_updates=legacy_cursor_updates,
                    event_state_key=event_state_key, gateway_id=gateway_id)
                invites.reward_committed_events(store, events, cfg, log)
                if not stats.backfill:
                    stats.written += len({tuple(row[:3]) for row in rows.values()})
                events = []
                legacy_buckets = {}
                batch_rows = 0

            for chunk in _iter_sqlite_rows(conn, columns, event_cursor):
                for values in chunk:
                    item = dict(zip(columns, values))
                    last_id = max(last_id, int(item["id"]))
                    chain = _sqlite_chain_next(bytes.fromhex(chain), item)
                    source_rows += 1
                    batch_rows += 1
                    user_id = users.get(str(item.get("key") or ""))
                    if not user_id:
                        stats.skipped += 1
                    else:
                        identity = "sqlite:%d" % int(item["id"])
                        event = _normalize_event(
                            item, "sqlite", identity, user_id, weight_resolver,
                            gateway_id=gateway_id)
                        folded = _fold_legacy_row(
                            item, user_id, identity, weight_resolver)
                        if event is not None:
                            events.append(event)
                            stats.events += 1
                        if folded is not None:
                            legacy_key, fold_values = folded
                            legacy_buckets[legacy_key] = fold_values
                            stats.rows += 1
                        else:
                            stats.skipped += 1
                    if batch_rows % 500 == 0:
                        flush_batch()
            if stats.rebuilt:
                other_events = _other_source_events(store, "sqlite", gateway_id)
                rebuild_events = events + other_events
                stored_standard = usage_ledger.preserve_stored_standard_tokens(
                    store, rebuild_events)
                for identity_key, values in legacy_buckets.items():
                    standard = stored_standard.get(
                        (int(gateway_id or 0), "sqlite", identity_key[0]))
                    if standard is not None:
                        values[6] = standard
                current_legacy_rows = _source_legacy_rows(_legacy_rows(legacy_buckets), "sqlite")
                legacy_rows = list(current_legacy_rows.values())
                legacy_rows.extend(_fallback_legacy_rows(other_events))
                store.replace_usage_tables(
                    rebuild_events, legacy_rows,
                    cursor_updates={"sqlite": _sqlite_event_cursor(
                        last_id, chain, source_rows, source_identity)},
                    legacy_cursor_updates={cursor_key: last_id},
                    backfill=_rebuild_backfill("sqlite", stats, started_at),
                    source="sqlite", legacy_only_rows=current_legacy_rows,
                    event_state_key=event_state_key,
                    backfill_by_source_key=_gateway_setting_key(
                        "usage_event_backfill_by_source", gateway_id),
                    backfill_key=_gateway_setting_key("usage_event_backfill", gateway_id),
                    gateway_id=gateway_id)
                invites.reward_committed_events(store, events, cfg, log)
                stats.written = len({tuple(row[:3]) for row in legacy_rows})
                return stats
            flush_batch()
            if stats.backfill and last_id == event_cursor:
                store.commit_usage_batch(
                    [], cursor_updates={"sqlite": _sqlite_event_cursor(
                        event_cursor, chain, source_rows, source_identity)},
                    update_quota=False, event_state_key=event_state_key)
            if stats.backfill and cursor < last_id:
                cursor = _compensate_sqlite_quota(
                    store, conn, columns, users, cursor, last_id, stats,
                    weight_resolver)
            if stats.backfill:
                _finish_backfill(store, "sqlite", stats, backfill_record, started_at)
        finally:
            conn.close()
    except (OSError, sqlite3.Error, MemoryError) as exc:
        stats.error = ("内存不足，读取 Go 网关用量账本失败：%s" % exc
                       if isinstance(exc, MemoryError)
                       else "读取 Go 网关用量账本失败：%s" % exc)
        log(stats.error, level="WARN")
        if stats.backfill and not stats.rebuilt:
            _fail_backfill(store, "sqlite", stats, backfill_record, started_at)
    return stats


def ingest(cfg, store, gateway, log=None, weight_resolver=None, gateway_id=0):
    # 读取来源快照与提交必须作为同一进程内的串行临界区，避免旧快照覆盖新提交。
    with _INGEST_LOCK:
        return _ingest_unlocked(cfg, store, gateway, log, weight_resolver,
                                gateway_id=gateway_id)


def _ingest_unlocked(cfg, store, gateway, log=None, weight_resolver=None, gateway_id=0):
    log = log or (lambda message, level="INFO": None)
    try:
        invites.retry_pending_rewards(store, cfg, log)
    except Exception as exc:
        message = "待发奖邀请重试失败：%s" % exc
        log(message, level="WARN")
    if cfg["usage"]["source"] == "http":
        stats = ingest_http(cfg, store, gateway, log, weight_resolver,
                            gateway_id=gateway_id)
    elif cfg["usage"]["source"] == "sqlite":
        stats = ingest_sqlite(cfg, store, log, weight_resolver, gateway_id=gateway_id)
    else:
        stats = ingest_file(cfg, store, log, weight_resolver, gateway_id=gateway_id)
    store.set_setting(_gateway_setting_key("usage_ingest", gateway_id), {
        "at": time.time(),
        "gateway_id": int(gateway_id or 0),
        "rows": stats.rows,
        "skipped": stats.skipped,
        "rebuilt": stats.rebuilt,
        "error": stats.error,
        "users": stats.users,
    })
    return stats
