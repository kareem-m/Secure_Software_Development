import pytest

from app import app


def test_session_key_is_required(client, monkeypatch):
    monkeypatch.setitem(app.config, "SECRET_KEY", None)
    with pytest.raises(RuntimeError, match="Set SECRET_KEY"):
        client.get("/dashboard")


def test_session_cookie_has_secure_defaults(client, post):
    response = post(client, "/login", {"identity": "maya", "password": "MayaPass!2026"})
    cookie = response.headers["Set-Cookie"].split("; ")
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie
