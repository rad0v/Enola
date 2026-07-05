"""Directory/file fuzzer routes."""
import os
from flask import Blueprint, render_template, request, jsonify, current_app
from app.tasks.worker import submit_scan
from app.utils.validators import validate_url, check_ssrf
from app.blueprints.fuzzer.service import run_fuzzer, _EXTENSIONS
from app import limiter

fuzzer_bp = Blueprint("fuzzer", __name__)

WORDLIST_OPTIONS = {
    "small": "wordlists/directories-small.txt",
    "medium": "wordlists/directories-medium.txt",
    "large": "wordlists/directories-large.txt",
}


@fuzzer_bp.route("/", methods=["GET"])
def index():
    return render_template("fuzzer.html")


@fuzzer_bp.route("/scan", methods=["POST"])
@limiter.limit("5 per minute")
def start_scan():
    if not request.form.get("authorized"):
        return jsonify({"error": "You must confirm authorization before scanning."}), 400

    url_raw = request.form.get("url", "").strip()
    ok, url = validate_url(url_raw)
    if not ok:
        return jsonify({"error": url}), 400

    # SSRF guard — extract hostname from URL
    from urllib.parse import urlparse
    host = urlparse(url).hostname or ""
    allow_internal = current_app.config.get("ALLOW_INTERNAL_TARGETS", False)
    allowed, reason = check_ssrf(host, allow_internal)
    if not allowed:
        return jsonify({"error": reason}), 400

    wordlist_key = request.form.get("wordlist", "medium")
    wordlist_path = WORDLIST_OPTIONS.get(wordlist_key, WORDLIST_OPTIONS["medium"])

    # Optional: custom extensions override
    ext_raw = request.form.get("extensions", "")
    extensions = _EXTENSIONS
    if ext_raw.strip():
        extensions = [e.strip() for e in ext_raw.split(",") if e.strip()]

    delay_ms = 0
    try:
        delay_ms = int(request.form.get("delay_ms", "0"))
        delay_ms = max(0, min(delay_ms, 5000))  # cap at 5s
    except ValueError:
        pass

    max_workers = 10
    try:
        max_workers = int(request.form.get("workers", "10"))
        max_workers = max(1, min(max_workers, current_app.config.get("MAX_FUZZER_WORKERS", 20)))
    except ValueError:
        pass

    params = {
        "wordlist": wordlist_path,
        "extensions": extensions,
        "max_workers": max_workers,
        "delay_ms": delay_ms,
        "timeout": 8,
    }

    scan_id = submit_scan("fuzzer", url, params, run_fuzzer)
    return jsonify({"scan_id": scan_id})
