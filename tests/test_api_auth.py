"""The per-install API token (common/auth.py) and the HTTP guard in common/web.py."""

import os
import stat

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import common.web as cw
from common.auth import load_or_create_token, token_matches


def test_token_is_created_once_with_owner_only_permissions(tmp_path):
    path = tmp_path / "cfg" / "api_token"
    first = load_or_create_token(path)
    assert len(first) >= 40
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_or_create_token(path) == first            # stable across restarts


def test_empty_token_file_is_replaced(tmp_path):
    path = tmp_path / "api_token"
    path.write_text("")
    assert load_or_create_token(path)


def test_token_comparison():
    assert token_matches("abc", "abc")
    assert not token_matches("", "")
    assert not token_matches("abd", "abc")


async def _client(monkeypatch):
    monkeypatch.setattr(cw, "_token", "s3cret-token")

    async def hello(request):
        return web.json_response({"ok": True, "body": await cw.json_body(request) if request.can_read_body else None})

    async def preflight(request):
        return web.Response()

    app = web.Application(middlewares=[cw.cors_and_json_guard])
    app.router.add_route("OPTIONS", "/{tail:.*}", preflight)
    app.router.add_get("/api/x", hello)
    app.router.add_post("/api/x", hello)
    client = TestClient(TestServer(app, host="127.0.0.1"))
    await client.start_server()
    return client


AUTH = {"Authorization": "Bearer s3cret-token"}


async def test_requests_without_the_token_are_refused(monkeypatch):
    client = await _client(monkeypatch)
    try:
        assert (await client.get("/api/x")).status == 401
        assert (await client.get("/api/x", headers={"Authorization": "Bearer wrong"})).status == 401
        assert (await client.post("/api/x", json={"technique_id": "T1082"})).status == 401
        assert (await client.get("/api/x", headers=AUTH)).status == 200
    finally:
        await client.close()


async def test_cors_preflight_needs_no_token_and_allows_the_header(monkeypatch):
    client = await _client(monkeypatch)
    try:
        r = await client.options("/api/x", headers={"Origin": "http://127.0.0.1:8080"})
        assert r.status == 200
        assert "Authorization" in r.headers["Access-Control-Allow-Headers"]
        assert r.headers["Access-Control-Allow-Origin"] == "http://127.0.0.1:8080"
        r = await client.options("/api/x", headers={"Origin": "http://evil.example"})
        assert "Access-Control-Allow-Origin" not in r.headers
    finally:
        await client.close()


async def test_bad_or_non_object_json_is_a_client_error(monkeypatch):
    client = await _client(monkeypatch)
    try:
        r = await client.post("/api/x", data="{not json", headers={**AUTH, "Content-Type": "application/json"})
        assert r.status == 400
        r = await client.post("/api/x", json=["a", "list"], headers=AUTH)
        assert r.status == 200 and (await r.json())["body"] == {}
        r = await client.post("/api/x", data="x", headers={**AUTH, "Content-Type": "text/plain"})
        assert r.status == 415
    finally:
        await client.close()


async def test_foreign_host_header_is_refused_even_with_the_token(monkeypatch):
    client = await _client(monkeypatch)
    try:
        assert (await client.get("/api/x", headers={**AUTH, "Host": "attacker.example"})).status == 403
    finally:
        await client.close()


@pytest.mark.parametrize("module", ["offensive.api", "validation.api"])
def test_both_apis_use_the_guard(module):
    import importlib
    app = importlib.import_module(module).app
    assert cw.cors_and_json_guard in app.middlewares


def test_websocket_handshake_needs_the_token(monkeypatch):
    import defensive.server as srv
    monkeypatch.setattr(srv, "api_token", "s3cret-token")

    class Conn:
        def respond(self, status, text):
            return ("refused", int(status))

    class Req:
        def __init__(self, path):
            self.path = path

    assert srv.check_token(Conn(), Req("/")) == ("refused", 401)
    assert srv.check_token(Conn(), Req("/?token=wrong")) == ("refused", 401)
    assert srv.check_token(Conn(), Req("/?token=s3cret-token")) is None
