"""
In-process scan job manager.

Uses a simple dict-based store (per-process) to track scan state and stream
results via Server-Sent Events.  No external broker needed — all scans run
in background threads inside the Flask process.

For production use, swap this out for Celery + Redis.
"""
import threading
import time
import uuid
from typing import Any, Callable, Dict, Generator, List, Optional
from datetime import datetime, timezone


# --------------------------------------------------------------------------- #
#  In-memory scan store                                                        #
# --------------------------------------------------------------------------- #

# scan_id -> { status, tool, target, params, results, error, created_at,
#              finished_at, _lock }
_scans: Dict[str, Dict[str, Any]] = {}
_store_lock = threading.Lock()


def _new_scan(tool: str, target: str, params: dict) -> str:
    scan_id = str(uuid.uuid4())
    with _store_lock:
        _scans[scan_id] = {
            "id": scan_id,
            "tool": tool,
            "target": target,
            "params": params,
            "status": "pending",
            "results": [],
            "error": None,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "_lock": threading.Lock(),
        }
    return scan_id


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    """Return a shallow copy of scan metadata (safe to serialise)."""
    with _store_lock:
        scan = _scans.get(scan_id)
    if scan is None:
        return None
    with scan["_lock"]:
        copy = {k: v for k, v in scan.items() if k != "_lock"}
    return copy


def list_scans() -> List[Dict[str, Any]]:
    """Return all scans sorted newest-first."""
    with _store_lock:
        ids = list(_scans.keys())
    result = []
    for sid in ids:
        s = get_scan(sid)
        if s:
            result.append(s)
    result.sort(key=lambda s: s["created_at"], reverse=True)
    return result


def _append_result(scan_id: str, row: dict):
    with _store_lock:
        scan = _scans.get(scan_id)
    if scan is None:
        return
    with scan["_lock"]:
        scan["results"].append(row)


def _set_status(scan_id: str, status: str, error: str = None):
    with _store_lock:
        scan = _scans.get(scan_id)
    if scan is None:
        return
    with scan["_lock"]:
        scan["status"] = status
        if error:
            scan["error"] = error
        if status in ("done", "error", "cancelled"):
            scan["finished_at"] = datetime.now(timezone.utc).isoformat()


def cancel_scan(scan_id: str) -> bool:
    """
    Request cancellation of a running scan.

    Sets the status to 'cancelled' so the SSE stream will terminate and
    worker functions that check is_cancelled() will stop gracefully.
    Returns True if the scan existed and was in a cancellable state.
    """
    with _store_lock:
        scan = _scans.get(scan_id)
    if scan is None:
        return False
    with scan["_lock"]:
        if scan["status"] in ("running", "pending"):
            scan["status"] = "cancelled"
            scan["finished_at"] = datetime.now(timezone.utc).isoformat()
            return True
    return False


def is_cancelled(scan_id: str) -> bool:
    """Worker functions can call this to check if they should stop early."""
    with _store_lock:
        scan = _scans.get(scan_id)
    if scan is None:
        return True
    with scan["_lock"]:
        return scan["status"] == "cancelled"


# --------------------------------------------------------------------------- #
#  Background job runner                                                        #
# --------------------------------------------------------------------------- #

def submit_scan(tool: str, target: str, params: dict,
                worker_fn: Callable) -> str:
    """
    Create a scan record and launch the worker function in a daemon thread.

    worker_fn signature:
        worker_fn(scan_id: str, target: str, params: dict,
                  append_result: Callable, set_status: Callable) -> None
    """
    scan_id = _new_scan(tool, target, params)
    _set_status(scan_id, "running")

    def _run():
        try:
            worker_fn(
                scan_id=scan_id,
                target=target,
                params=params,
                append_result=lambda row: _append_result(scan_id, row),
                set_status=lambda status, error=None: _set_status(scan_id, status, error),
            )
        except Exception as exc:  # pylint: disable=broad-except
            _set_status(scan_id, "error", str(exc))

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return scan_id


# --------------------------------------------------------------------------- #
#  SSE generator                                                               #
# --------------------------------------------------------------------------- #

def sse_stream(scan_id: str) -> Generator[str, None, None]:
    """
    Yield SSE-formatted events for a scan.

    Streams result rows as they arrive, then emits a final 'done' event.
    """
    sent_count = 0
    poll_interval = 0.5  # seconds

    while True:
        scan = get_scan(scan_id)
        if scan is None:
            yield _sse_event("error", {"message": "Scan not found"})
            return

        results = scan["results"]
        # Push any new rows
        while sent_count < len(results):
            yield _sse_event("result", results[sent_count])
            sent_count += 1

        status = scan["status"]
        if status == "done":
            yield _sse_event("done", {
                "scan_id": scan_id,
                "total": len(results),
                "finished_at": scan["finished_at"],
            })
            return
        if status == "cancelled":
            yield _sse_event("cancelled", {
                "scan_id": scan_id,
                "total": len(results),
                "finished_at": scan["finished_at"],
            })
            return
        if status == "error":
            yield _sse_event("error", {"message": scan.get("error", "Unknown error")})
            return

        time.sleep(poll_interval)


def _sse_event(event: str, data: Any) -> str:
    import json
    payload = json.dumps(data)
    return f"event: {event}\ndata: {payload}\n\n"
