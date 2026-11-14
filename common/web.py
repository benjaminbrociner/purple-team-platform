"""Shared HTTP helpers for the offensive and validation APIs.

Both APIs only listen on 127.0.0.1, but a web page open in your browser can
still send requests to localhost. Three guards stop that:

1. CORS only allows the HUD's own origin (http://127.0.0.1:8080 / localhost:8080),
   so other sites can't read the responses.
2. POST requests must be `Content-Type: application/json`. Browsers can't send that
   header cross-site without a CORS preflight, and the preflight fails for
   origins not on the list, so other sites can't trigger attacks or resets.
3. The Host header must be a localhost name. This blocks DNS rebinding: a page on
   attacker.example that re-resolves its own name to 127.0.0.1 counts as same-origin for
   the browser (so 1 and 2 don't apply), but its requests still say Host: attacker.example.
"""

from aiohttp import web

BIND_HOST = "127.0.0.1"

ALLOWED_HOSTNAMES = {"127.0.0.1", "localhost", "[::1]"}

ALLOWED_ORIGINS = {
    "http://127.0.0.1:8080",
    "http://localhost:8080",
}


def cors_headers(request: web.Request) -> dict:
    headers = {
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cache-Control",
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


@web.middleware
async def cors_and_json_guard(request: web.Request, handler):
    if not host_allowed(request.host):
        return web.json_response({"status": "error", "message": "Forbidden host"}, status=403)

    if request.method == "OPTIONS":
        return web.Response(headers=cors_headers(request))

    if request.method == "POST" and request.content_type != "application/json":
        return web.json_response(
            {"status": "error", "message": "POST requests must use Content-Type: application/json"},
            status=415,
            headers=cors_headers(request),
        )

    response = await handler(request)
    response.headers.update(cors_headers(request))
    return response
