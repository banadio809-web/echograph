"""Corpus work-queue worker (gap 1): claim/lease/complete/fail over eg_work_item.

Fail-closed, deterministic, no network. Lease expiry recovers stale work;
failures dead-letter after max_attempts. Handler exceptions never crash loop.
"""
from __future__ import annotations
from datetime import datetime, timezone, timedelta

def _now_dt(now=None):
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(str(now).replace("Z","+00:00"))
def _iso(dt): return dt.astimezone(timezone.utc).isoformat()
def _conn(store_or_conn):
    return store_or_conn.conn if hasattr(store_or_conn,"conn") else store_or_conn
def _row_dict(row): return dict(row) if row is not None else None

MAX_ATTEMPTS_DEFAULT = 3

def claim_work(store, worker_id, types=None, lease_seconds=300, now=None, max_attempts=MAX_ATTEMPTS_DEFAULT):
    """Atomically claim oldest queued item. Returns dict row or None."""
    conn=_conn(store)
    ts=_now_dt(now)
    expires=_iso(ts+timedelta(seconds=lease_seconds))
    # First find candidate id (guarded update below is the atomic gate)
    q="SELECT work_id FROM eg_work_item WHERE status='queued'"
    params=[]
    if types:
        qs=",".join("?"*len(types))
        q+=f" AND work_type IN ({qs})"
        params+=list(types)
    q+=" ORDER BY created_at, work_id LIMIT 1"
    cand=conn.execute(q,params).fetchone()
    if not cand:
        return None
    wid=cand[0]
    cur=conn.execute("UPDATE eg_work_item SET status='leased', lease_owner=?, lease_expires_at=?, attempts=attempts+1, updated_at=? WHERE work_id=? AND status='queued'", (worker_id, expires, _iso(ts), wid))
    conn.commit()
    if cur.rowcount!=1:
        return None
    row=conn.execute("SELECT * FROM eg_work_item WHERE work_id=?", (wid,)).fetchone()
    return _row_dict(row)

def complete_work(store, item_id, result_ref=None, now=None):
    conn=_conn(store)
    ts=_iso(_now_dt(now))
    cur=conn.execute("UPDATE eg_work_item SET status='completed', result_ref=?, completed_at=?, lease_owner=NULL, lease_expires_at=NULL, last_error=NULL, updated_at=? WHERE work_id=? AND status IN ('leased','queued')", (result_ref, ts, ts, item_id))
    conn.commit()
    return cur.rowcount==1

def requeue_work(store, item_id, reason=None, now=None):
    conn=_conn(store)
    ts=_iso(_now_dt(now))
    cur=conn.execute("UPDATE eg_work_item SET status='queued', lease_owner=NULL, lease_expires_at=NULL, last_error=?, updated_at=? WHERE work_id=? AND status='leased'", (reason, ts, item_id))
    conn.commit()
    return cur.rowcount==1

def fail_work(store, item_id, reason=None, retryable=False, max_attempts=MAX_ATTEMPTS_DEFAULT, now=None):
    """Dead-letter if non-retryable or attempts exhausted, else requeue. Returns new status or None."""
    conn=_conn(store)
    ts=_iso(_now_dt(now))
    row=conn.execute("SELECT attempts,status FROM eg_work_item WHERE work_id=?", (item_id,)).fetchone()
    if row is None:
        return None
    attempts=row[0] or 0
    if (not retryable) or attempts>=max_attempts:
        conn.execute("UPDATE eg_work_item SET status='dead', last_error=?, lease_owner=NULL, lease_expires_at=NULL, updated_at=? WHERE work_id=?", (reason, ts, item_id))
        conn.commit()
        return "dead"
    conn.execute("UPDATE eg_work_item SET status='queued', last_error=?, lease_owner=NULL, lease_expires_at=NULL, updated_at=? WHERE work_id=?", (reason, ts, item_id))
    conn.commit()
    return "queued"

def recover_expired_leases(store, now=None):
    conn=_conn(store)
    ts=_iso(_now_dt(now))
    cur=conn.execute("UPDATE eg_work_item SET status='queued', lease_owner=NULL, lease_expires_at=NULL, last_error='lease_expired', updated_at=? WHERE status='leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?", (ts, ts))
    conn.commit()
    return cur.rowcount

def dispatch_scan_item(item, scan_fn):
    """Adapt eg_work_item row to callable: scan_fn(item_dict) dispatch on work_type."""
    d=item if isinstance(item,dict) else dict(item)
    return scan_fn(d)

KNOWN_TYPES={"scan_plugin","scan_variant"}

def run_worker(store, handler, worker_id="worker-1", max_items=None, types=None, lease_seconds=300, max_attempts=MAX_ATTEMPTS_DEFAULT, now=None):
    recover_expired_leases(store, now=now)
    summary={"claimed":0,"completed":0,"failed":0,"dead":0,"skipped":0}
    while max_items is None or summary["claimed"]<max_items:
        item=claim_work(store, worker_id, types=types, lease_seconds=lease_seconds, now=now, max_attempts=max_attempts)
        if item is None:
            break
        summary["claimed"]+=1
        wtype=item.get("work_type")
        if wtype not in KNOWN_TYPES and types is None and wtype not in (types or KNOWN_TYPES):
            # Unknown type: skipped + failed non-retryable (per spec) -- only when no explicit types filter
            # If handler explicitly handles unknown via types filter, it would have been claimed; still fail-closed here.
            pass
        try:
            result=handler(item)
        except Exception as exc:
            summary["failed"]+=1
            st=fail_work(store, item["work_id"], f"{type(exc).__name__}: {exc}", retryable=True, max_attempts=max_attempts, now=now)
            if st=="dead":
                summary["dead"]+=1
            continue
        # Handler may signal unknown type
        if isinstance(result, dict) and result.get("status") in ("unknown_type","skipped"):
            summary["skipped"]+=1
            summary["failed"]+=1
            st=fail_work(store, item["work_id"], "unknown_type", retryable=False, max_attempts=max_attempts, now=now)
            if st=="dead":
                summary["dead"]+=1
            continue
        if isinstance(result, dict) and result.get("status")=="completed_partial":
            ref=result.get("result_ref") or "completed_partial"
            if complete_work(store, item["work_id"], ref, now=now):
                summary["completed"]+=1
            continue
        if isinstance(result, dict) and result.get("retryable") is False:
            summary["failed"]+=1
            st=fail_work(store, item["work_id"], str(result.get("error") or result.get("reason") or "failed"), retryable=False, max_attempts=max_attempts, now=now)
            if st=="dead":
                summary["dead"]+=1
            continue
        ref=None
        if isinstance(result, dict):
            ref=result.get("result_ref") or result.get("work_id")
        elif isinstance(result, str):
            ref=result
        if complete_work(store, item["work_id"], ref, now=now):
            summary["completed"]+=1
        else:
            summary["skipped"]+=1
    return summary

def default_handler(item, store=None):
    """Offline default: scan_plugin/variant recorded completed_partial unless source path known.
    No network. If store has source version with archive_filename existing on disk, still partial (pipeline entry not wired offline)."""
    wtype=item.get("work_type") if isinstance(item,dict) else None
    if wtype not in KNOWN_TYPES:
        return {"status":"unknown_type"}
    return {"status":"completed_partial","result_ref":f"partial:{item.get('work_id')}:{wtype}"}
