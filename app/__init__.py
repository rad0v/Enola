"""Flask application factory for ReconSuite (Enola)."""
import os
from flask import Flask
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per hour"],
    storage_uri="memory://",
)


def create_app(config_object=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")

    # --- default config ---
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-in-prod")
    app.config["WTF_CSRF_ENABLED"] = True
    app.config["ALLOW_INTERNAL_TARGETS"] = os.environ.get("ALLOW_INTERNAL_TARGETS", "false").lower() == "true"
    app.config["ALLOW_PUBLIC_TARGETS"] = os.environ.get("ALLOW_PUBLIC_TARGETS", "false").lower() == "true"
    app.config["MAX_FUZZER_WORKERS"] = int(os.environ.get("MAX_FUZZER_WORKERS", "20"))
    app.config["MAX_SUBDOMAIN_WORKERS"] = int(os.environ.get("MAX_SUBDOMAIN_WORKERS", "50"))

    if config_object:
        app.config.from_object(config_object)

    # --- extensions ---
    csrf.init_app(app)
    limiter.init_app(app)

    # --- blueprints ---
    from app.blueprints.dashboard.routes import dashboard_bp
    from app.blueprints.subdomains.routes import subdomains_bp
    from app.blueprints.fuzzer.routes import fuzzer_bp
    from app.blueprints.portscan.routes import portscan_bp

    app.register_blueprint(dashboard_bp)
    app.register_blueprint(subdomains_bp, url_prefix="/subdomains")
    app.register_blueprint(fuzzer_bp, url_prefix="/fuzzer")
    app.register_blueprint(portscan_bp, url_prefix="/portscan")

    return app
