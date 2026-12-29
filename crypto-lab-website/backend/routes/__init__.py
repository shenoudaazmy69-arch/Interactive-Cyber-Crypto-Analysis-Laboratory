"""Flask blueprint registration package."""

from flask import Flask

from .algorithms import algorithms_bp
from .crypto import crypto_bp
from .metrics import metrics_bp
from .hiding import hiding_bp
from .frontend import frontend_bp


def register_blueprints(app: Flask) -> None:
    """Register all Crypto Lab blueprints on the Flask application."""
    app.register_blueprint(algorithms_bp)
    app.register_blueprint(crypto_bp)
    app.register_blueprint(metrics_bp)
    app.register_blueprint(hiding_bp)
    app.register_blueprint(frontend_bp)
