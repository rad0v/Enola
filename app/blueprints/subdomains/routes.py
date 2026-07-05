"""Subdomain finder routes."""
import os
from flask import Blueprint, render_template, request, jsonify, current_app
from app.tasks.worker import submit_scan
from app.utils.validators import validate_domain, check_ssrf
from app.blueprints.subdomains.service import run_subdomain_scan
from app import limiter

subdomains_bp = Blueprint("subdomains", __name__)

WORDLIST_OPTIONS = {
    "small": "wordlists/subdomains-small.txt",
    "medium": "wordlists/subdomains-medium.txt",
}


@subdomains_bp.route("/", methods=["GET"])
def index():
    return render_template("subdomains.html")


@subdomains_bp.route("/scan", methods=["POST"])
@limiter.limit("5 per minute")
def start_scan():
    if not request.form.get("authorized"):
        return jsonify({"error": "You must confirm authorization before scanning."}), 400

    domain_raw = request.form.get("domain", "").strip()
    ok, domain = validate_domain(domain_raw)
    if not ok:
        return jsonify({"error": domain}), 400

    allow_internal = current_app.config.get("ALLOW_INTERNAL_TARGETS", False)
    allowed, reason = check_ssrf(domain, allow_internal)
    if not allowed:
        return jsonify({"error": reason}), 400

    wordlist_key = request.form.get("wordlist", "small")
    wordlist_path = WORDLIST_OPTIONS.get(wordlist_key, WORDLIST_OPTIONS["small"])

    params = {
        "passive": request.form.get("passive", "true") == "true",
        "active": request.form.get("active", "true") == "true",
        "http_probe": request.form.get("http_probe", "true") == "true",
        "wordlist": wordlist_path,
        "max_workers": current_app.config.get("MAX_SUBDOMAIN_WORKERS", 50),
    }

    scan_id = submit_scan("subdomain", domain, params, run_subdomain_scan)
    return jsonify({"scan_id": scan_id})
