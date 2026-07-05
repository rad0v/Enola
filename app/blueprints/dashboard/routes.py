"""Dashboard blueprint — home + scan history."""
import json
from flask import Blueprint, render_template, jsonify, request, Response, current_app
from app.tasks.worker import list_scans, get_scan, sse_stream, cancel_scan

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def index():
    return render_template("index.html")


@dashboard_bp.route("/history")
def history():
    return render_template("history.html", scans=list_scans())


@dashboard_bp.route("/scan/<scan_id>/status")
def scan_status(scan_id):
    """Polling fallback — returns JSON snapshot of scan state."""
    scan = get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan)


@dashboard_bp.route("/scan/<scan_id>/stream")
def scan_stream(scan_id):
    """Server-Sent Events endpoint for live result streaming."""
    def generate():
        yield from sse_stream(scan_id)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",  # nginx: disable proxy buffering
        },
    )


@dashboard_bp.route("/scan/<scan_id>/cancel", methods=["POST"])
def cancel_scan_route(scan_id):
    """Cancel a running scan."""
    ok = cancel_scan(scan_id)
    if not ok:
        scan = get_scan(scan_id)
        if scan is None:
            return jsonify({"error": "Scan not found"}), 404
        return jsonify({"error": f"Scan is not running (status: {scan['status']})"}), 409
    return jsonify({"ok": True, "scan_id": scan_id})


@dashboard_bp.route("/scan/<scan_id>/export/<fmt>")
def export_scan(scan_id, fmt):
    """Export scan results as CSV or JSON."""
    scan = get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    if fmt == "json":
        data = json.dumps(scan["results"], indent=2)
        return Response(
            data,
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=scan-{scan_id[:8]}.json"},
        )
    if fmt == "csv":
        rows = scan["results"]
        if not rows:
            csv_data = "no results\n"
        else:
            import csv, io
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
            csv_data = buf.getvalue()
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=scan-{scan_id[:8]}.csv"},
        )
    return jsonify({"error": "Unknown format"}), 400
