"""Flask application factory."""

import logging
from flask import Flask, render_template
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix
from app.config import Config, is_production_env

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=["200 per day", "60 per hour"])
logger = logging.getLogger(__name__)


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    is_prod = is_production_env()
    if not app.config.get("SECRET_KEY"):
        if is_prod and not app.config.get("TESTING"):
            raise RuntimeError("FLASK_SECRET_KEY must be set in production.")
        # Fallback only for local dev/tests if env var is unset; production sets FLASK_SECRET_KEY.
        app.config["SECRET_KEY"] = "dev-only-change-in-production"

    # Trust reverse-proxy headers (X-Forwarded-For, X-Forwarded-Proto) in production
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    csrf.init_app(app)
    limiter.init_app(app)

    from app.routes.admin import admin_bp
    from app.routes.auth import auth_bp
    from app.routes.user import user_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none';",
        )
        return response

    @app.route("/health")
    def health():
        return {"status": "ok"}, 200

    # Never expose database errors or stack traces to users.
    @app.errorhandler(403)
    def forbidden(_err):
        return render_template("error.html", title="403 Forbidden", message="Access denied."), 403

    @app.errorhandler(404)
    def not_found(_err):
        return render_template("error.html", title="404 Not Found", message="Page not found."), 404

    @app.errorhandler(413)
    def payload_too_large(_err):
        return (
            render_template(
                "error.html",
                title="413 Payload Too Large",
                message="Request payload exceeds the maximum allowed size.",
            ),
            413,
        )

    @app.errorhandler(429)
    def too_many_requests(_err):
        return (
            render_template(
                "error.html",
                title="429 Too Many Requests",
                message="Please slow down and try again.",
            ),
            429,
        )

    @app.errorhandler(500)
    def internal_error(err):
        logger.exception("Unhandled server error: %s", err)
        return (
            render_template(
                "error.html",
                title="500 Server Error",
                message="An unexpected error occurred.",
            ),
            500,
        )

    return app
