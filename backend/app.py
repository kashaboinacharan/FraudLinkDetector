"""Flask backend API for FraudLink Detector.

Provides endpoints to inspect suspicious messages and URLs using deterministic
rule-based cybersecurity analysis. Never opens or visits submitted URLs.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Tuple

from flask import Flask, jsonify, request

from detector import analyze_submission

try:
    from flask_cors import CORS
except ImportError:
    CORS = None


MAX_URL_LENGTH = 2048
MAX_MESSAGE_LENGTH = 10000


def _looks_like_valid_url_input(url: str) -> bool:
    """Basic sanity check that a user-supplied URL does not contain spaces or control chars."""
    if not url or len(url) > MAX_URL_LENGTH:
        return False
    if any(ch.isspace() for ch in url):
        return False
    # Must contain either a scheme or at least one dot (domain/IP) or localhost
    lowered = url.lower()
    return (
        "://" in url
        or "." in url
        or lowered.startswith("localhost")
        or bool(re.match(r"^\[?[0-9a-fA-F:]+\]?$", url))
    )


def create_app() -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KB limit per request
    app.config["JSON_SORT_KEYS"] = False

    cors_origins_env = os.environ.get("CORS_ORIGINS", "*").strip()
    if cors_origins_env == "*" or not cors_origins_env:
        allowed_origins: Any = "*"
    else:
        allowed_origins = [
            origin.strip() for origin in cors_origins_env.split(",") if origin.strip()
        ]

    if CORS is not None:
        CORS(app, resources={r"/api/*": {"origins": allowed_origins}})
    else:
        @app.after_request
        def add_cors_headers(response):
            if allowed_origins == "*":
                response.headers["Access-Control-Allow-Origin"] = "*"
            else:
                req_origin = request.headers.get("Origin", "")
                if req_origin in allowed_origins:
                    response.headers["Access-Control-Allow-Origin"] = req_origin
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            return response

    @app.get("/")
    def root() -> Tuple[Any, int]:
        return (
            jsonify(
                {
                    "service": "FraudLink Detector API",
                    "status": "running",
                    "analysis_type": "rule-based",
                    "endpoints": {
                        "health": "GET /api/health",
                        "analyze": "POST /api/analyze",
                        "analyze_url": "POST /api/analyze-url",
                    },
                }
            ),
            200,
        )

    @app.get("/api/health")
    def health() -> Tuple[Any, int]:
        return (
            jsonify(
                {
                    "status": "ok",
                    "service": "FraudLink Detector Backend",
                    "analysis_type": "rule-based",
                }
            ),
            200,
        )

    @app.post("/api/analyze")
    @app.post("/api/analyze-url")
    def analyze() -> Tuple[Any, int]:
        if not request.is_json:
            return (
                jsonify(
                    {
                        "error": "Request must be JSON with Content-Type: application/json.",
                        "status": 400,
                    }
                ),
                400,
            )

        payload: Any = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return (
                jsonify(
                    {
                        "error": "Invalid JSON body. Expected a JSON object like {\"url\": \"...\"}.",
                        "status": 400,
                    }
                ),
                400,
            )

        raw_url = payload.get("url")
        raw_message = payload.get("message")

        if raw_url is not None and not isinstance(raw_url, str):
            return (
                jsonify({"error": "'url' must be a text string.", "status": 400}),
                400,
            )

        if raw_message is not None and not isinstance(raw_message, str):
            return (
                jsonify({"error": "'message' must be a text string.", "status": 400}),
                400,
            )

        url_text = (raw_url or "").strip()
        message_text = (raw_message or "").strip()

        if not url_text and not message_text:
            return (
                jsonify(
                    {
                        "error": "Please provide a suspicious 'url', a 'message', or both.",
                        "status": 400,
                    }
                ),
                400,
            )

        if url_text and len(url_text) > MAX_URL_LENGTH:
            return (
                jsonify(
                    {
                        "error": f"URL is too long (maximum {MAX_URL_LENGTH} characters).",
                        "status": 400,
                    }
                ),
                400,
            )

        if url_text and not _looks_like_valid_url_input(url_text):
            return (
                jsonify(
                    {
                        "error": (
                            "Please enter a valid URL without spaces "
                            "(for example: https://example.com)."
                        ),
                        "status": 400,
                    }
                ),
                400,
            )

        if message_text and len(message_text) > MAX_MESSAGE_LENGTH:
            return (
                jsonify(
                    {
                        "error": f"Message is too long (maximum {MAX_MESSAGE_LENGTH} characters).",
                        "status": 400,
                    }
                ),
                400,
            )

        result: Dict[str, Any] = analyze_submission(
            url=url_text or None,
            message=message_text or None,
        )
        return jsonify(result), 200

    @app.errorhandler(400)
    def handle_bad_request(error) -> Tuple[Any, int]:
        return jsonify({"error": "Bad request.", "status": 400}), 400

    @app.errorhandler(404)
    def handle_not_found(error) -> Tuple[Any, int]:
        return jsonify({"error": "Endpoint not found.", "status": 404}), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(error) -> Tuple[Any, int]:
        return (
            jsonify({"error": "HTTP method not allowed on this endpoint.", "status": 405}),
            405,
        )

    @app.errorhandler(413)
    def handle_payload_too_large(error) -> Tuple[Any, int]:
        return jsonify({"error": "Request payload is too large.", "status": 413}), 413

    @app.errorhandler(500)
    def handle_server_error(error) -> Tuple[Any, int]:
        return jsonify({"error": "Internal server error.", "status": 500}), 500

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
