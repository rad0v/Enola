"""Port scanner routes."""
from flask import (
    Blueprint, render_template, request, jsonify, current_app, redirect, url_for
)
from app.tasks.worker import submit_scan
from app.utils.validators import validate_target, check_ssrf
from app.blueprints.portscan.service import nmap_available, run_portscan
from app import limiter

portscan_bp = Blueprint("portscan", __name__)


@portscan_bp.route("/", methods=["GET"])
def index():
    return render_template("portscan.html", nmap_ok=bool(nmap_available()))


@portscan_bp.route("/scan", methods=["POST"])
@limiter.limit("10 per minute")
def start_scan():
    # Authorization checkbox
    if not request.form.get("authorized"):
        return jsonify({"error": "You must confirm authorization before scanning."}), 400

    target_raw = request.form.get("target", "").strip()
    ok, target = validate_target(target_raw)
    if not ok:
        return jsonify({"error": target}), 400

    # SSRF guard
    allow_internal = current_app.config.get("ALLOW_INTERNAL_TARGETS", False)
    allowed, reason = check_ssrf(target, allow_internal)
    if not allowed:
        return jsonify({"error": reason}), 400

    profile = request.form.get("profile", "quick")
    if profile not in ("quick", "full", "custom"):
        profile = "quick"

    custom_ports = ""
    if profile == "custom":
        custom_ports = request.form.get("ports", "").strip()
        # basic sanity: only digits, commas, hyphens
        import re
        if not re.match(r"^[\d,\-]+$", custom_ports):
            return jsonify({"error": "Invalid custom port list."}), 400

    params = {
        "profile": profile,
        "ports": custom_ports,
        "udp": request.form.get("udp") == "true",
        "sV": request.form.get("sV") == "true",
    }

    scan_id = submit_scan("portscan", target, params, run_portscan)
    return jsonify({"scan_id": scan_id})
