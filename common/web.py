"""Shared HTTP helpers for the offensive and validation APIs.

Both APIs only listen on 127.0.0.1, but a web page open in your browser, and any other
local process or account, can still send requests to localhost. Four guards:

1. API token: every request except a CORS preflight must carry
   `Authorization: Bearer <token>` (common/auth.py). Other local accounts can reach the
   port but can't read the token file, so they can't run attacks or read alerts.
2. CORS only allows the HUD's own origin (http://127.0.0.1:8080 / localhost:8080),
   so other sites can't read the responses.
3. POST requests must be `Content-Type: application/json`. Browsers can't send that
   header (or Authorization) cross-site without a CORS preflight, and the preflight fails
   for origins not on the list, so other sites can't trigger attacks or resets.
4. The Host header must be a localhost name. This blocks DNS rebinding: a page on
   attacker.example that re-resolves its own name to 127.0.0.1 counts as same-origin for
   the browser (so 2 and 3 don't apply), but its requests still say Host: attacker.example.
"""

import json

from aiohttp import web

from common.auth import load_or_create_token, token_matches

BIND_HOST = "127.0.0.1"

ALLOWED_HOSTNAMES = {"127.0.0.1", "localhost", "[::1]"}

ALLOWED_ORIGINS = {
    "http://127.0.0.1:8080",
    "http://localhost:8080",
}

_token = None   # loaded on the first request (generated on first start)


def cors_headers(request: web.Request) -> dict:
    headers = {
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cache-Control, Authorization",
        "Access-Control-Expose-Headers": "Content-Disposition",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Vary": "Origin",
    }
    origin = request.headers.get("Origin")
    if origin in ALLOWED_ORIGINS:
        headers["Access-Control-Allow-Origin"] = origin
    return headers


def host_allowed(host: str) -> bool:
    hostname = (host or "").rsplit(":", 1)[0] if not (host or "").startswith("[") else (host or "").split("]")[0] + "]"
    return hostname.lower() in ALLOWED_HOSTNAMES


def _bearer(request: web.Request) -> str:
    auth = request.headers.get("Authorization", "")
    return auth[7:].strip() if auth[:7].lower() == "bearer " else ""


def _expected_token() -> str:
    global _token
    if _token is None:
        _token = load_or_create_token()
    return _token


def _error(request, status, message):
    return web.json_response({"status": "error", "message": message}, status=status, headers=cors_headers(request))


@web.middleware
async def cors_and_json_guard(request: web.Request, handler):
    if not host_allowed(request.host):
        return web.json_response({"status": "error", "message": "Forbidden host"}, status=403)

    if request.method == "OPTIONS":
        return web.Response(headers=cors_headers(request))

    if not token_matches(_bearer(request), _expected_token()):
        return _error(request, 401, "Missing or wrong API token (see README: API token)")

    if request.method == "POST" and request.content_type != "application/json":
        return _error(request, 415, "POST requests must use Content-Type: application/json")

    try:
        response = await handler(request)
    except json.JSONDecodeError:
        return _error(request, 400, "Request body is not valid JSON")
    response.headers.update(cors_headers(request))
    return response


async def json_body(request: web.Request) -> dict:
    """The request's JSON object; a non-object body (list, string...) counts as empty."""
    body = await request.json()
    return body if isinstance(body, dict) else {}
