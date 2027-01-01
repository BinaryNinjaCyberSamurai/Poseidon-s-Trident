"""Poseidon's Trident web server.

Run ``python app.py`` and open the link it prints.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
import webbrowser
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from api import api, watch_request
from config_manager import ConfigError, Settings
from ids import RuleError
from logger import setup_logging
from trident import Trident

logger = logging.getLogger("poseidon")
DASHBOARD = Path(__file__).parent / "frontend" / "build"

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; manifest-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

NOT_BUILT = """<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Poseidon's Trident</title>
<h1>The dashboard still has to be built</h1>
<p>Trident is running, but its web pages aren't there yet. With Node.js installed, run
these two commands and reload this page:</p>
<pre>npm --prefix frontend ci
npm --prefix frontend run build</pre>
"""


def create_app(engine: Trident) -> Flask:
    """Build the web app around an engine."""
    app = Flask(__name__, static_folder=None)
    app.extensions["trident"] = engine
    app.config["MAX_CONTENT_LENGTH"] = engine.settings.max_upload_mb * 1024 * 1024
    app.config["MAX_FORM_MEMORY_SIZE"] = 2 * 1024 * 1024
    if engine.settings.trusted_proxies:
        hops = engine.settings.trusted_proxies
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)
    app.register_blueprint(api)
    add_protection(app, engine)
    add_pages(app, engine)
    return app


def add_protection(app: Flask, engine: Trident) -> None:
    """Check every request, and send safe headers with every answer."""

    @app.before_request
    def guard():
        """Turn blocked addresses away and check every request for attacks."""
        if request.path == "/health":
            return None
        if request.remote_addr and engine.firewall.is_blocked(request.remote_addr):
            return blocked()
        watch_request()
        if request.remote_addr and engine.firewall.is_blocked(request.remote_addr):
            return blocked()
        return None

    def blocked():
        message = "This address is blocked."
        if request.path.startswith("/api/"):
            return jsonify(error=message, code="blocked"), 403
        return Response(message, 403, mimetype="text/plain")

    @app.after_request
    def protect(response: Response) -> Response:
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if request.path.startswith("/assets/") and response.status_code == 200:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response


def add_pages(app: Flask, engine: Trident) -> None:
    """Serve the dashboard's files and the health check."""

    @app.get("/health")
    def health():
        """Say whether Trident and its database work."""
        if engine.db.is_healthy():
            return jsonify(status="healthy")
        return jsonify(status="unhealthy"), 503

    @app.get("/")
    def dashboard():
        if not (DASHBOARD / "index.html").is_file():
            return NOT_BUILT
        return send_from_directory(DASHBOARD, "index.html")

    @app.get("/<path:path>")
    def files(path: str):
        if path.startswith("api/") or not (DASHBOARD / "index.html").is_file():
            abort(404)
        return send_from_directory(DASHBOARD, path)

    @app.errorhandler(404)
    def missing(_error):
        if request.path.startswith("/api/"):
            return jsonify(error="There is nothing at this address.", code="http"), 404
        return Response("There is no page here.", 404, mimetype="text/plain")


def run(settings: Settings, open_browser: bool = False) -> int:
    """Serve the dashboard and the API until someone stops it."""
    from cheroot import wsgi
    from cheroot.ssl.builtin import BuiltinSSLAdapter

    setup_logging(level=settings.log_level)
    engine = Trident(settings)
    scheme = "https" if settings.tls_cert else "http"
    server = wsgi.Server(
        (settings.host, settings.port),
        create_app(engine),
        numthreads=10,
        server_name="Trident",  # Sent to visitors, so no version number.
    )
    server.max_request_body_size = (settings.max_upload_mb + 1) * 1024 * 1024
    if settings.tls_cert:
        try:
            server.ssl_adapter = BuiltinSSLAdapter(settings.tls_cert, settings.tls_key)
        except OSError as error:
            raise ConfigError(
                f"The certificate can't be used: {error.strerror or error}"
            ) from None
    try:
        server.prepare()
    except OSError:
        engine.stop()
        raise ConfigError(
            f"Port {settings.port} can't be used. Close the program that uses it, or "
            "set another PORT."
        ) from None
    address = settings.public_url or f"{scheme}://localhost:{settings.port}"
    print("\nPoseidon's Trident is running.")
    if engine.accounts.setup_code:
        address = f"{address}/#setup={engine.accounts.setup_code}"
        print("Create your admin account here (the link works once):")
        print(f"\n    {address}\n", flush=True)
    else:
        print(f"Open {address}\n", flush=True)
    if open_browser:
        threading.Thread(target=webbrowser.open, args=[address], daemon=True).start()
    engine.start()
    try:
        server.serve()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        engine.stop()
        server.stop()
    return 0


def read_command_line(description: str) -> argparse.Namespace:
    """Read the options. Settings don't belong here but in .env."""
    parser = argparse.ArgumentParser(
        description=description,
        epilog="The settings come from the environment or a file named .env. "
        ".env.example explains all of them.",
    )
    parser.add_argument(
        "--open", action="store_true", help="open the dashboard in your browser"
    )
    return parser.parse_args()


def main() -> int:
    """Start Trident with the settings from the environment."""
    options = read_command_line("Serve the dashboard and the API.")
    # Docker and system services stop programs with SIGTERM.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        return run(Settings.from_env(), options.open)
    except (ConfigError, RuleError) as error:
        print(f"Trident can't start: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
