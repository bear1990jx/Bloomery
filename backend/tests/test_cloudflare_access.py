from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlmodel import create_engine

from app import cloudflare_access, db
from app.config import get_settings
from app.main import app

HOST = "cycle.example.com"
ISSUER = "https://team.cloudflareaccess.com"
EMAIL = "owner@example.com"
USERNAME = "owner"
PASSWORD = "test-password"


@pytest.fixture
def access(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    monkeypatch.setattr(db, "_engine", engine)
    settings = get_settings()
    for key, value in (
        ("host", HOST),
        ("issuer", ISSUER),
        ("audience", "cycle-app"),
        ("email", EMAIL),
        ("username", USERNAME),
    ):
        monkeypatch.setattr(settings, f"cloudflare_access_{key}", value)
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = SimpleNamespace(key=signing_key.public_key())
    monkeypatch.setattr(cloudflare_access, "_keys", lambda _: SimpleNamespace(get_signing_key_from_jwt=lambda _: key))

    def signed_headers(private_key=signing_key, **overrides):
        now = datetime.now(UTC)
        claims = {
            "iss": ISSUER,
            "aud": ["cycle-app"],
            "sub": "cloudflare-user",
            "email": EMAIL,
            "iat": now,
            "exp": now + timedelta(minutes=10),
        }
        claims.update(overrides)
        return {cloudflare_access.TOKEN_HEADER: jwt.encode(claims, private_key, algorithm="RS256")}

    with TestClient(app, base_url=f"https://{HOST}") as client:
        response = client.post("http://lan.local/api/auth/register", json={"username": USERNAME, "password": PASSWORD})
        assert response.status_code == 200
        client.cookies.clear()
        yield client, signed_headers
    engine.dispose()


def test_single_sign_on_uses_existing_account_and_requires_access_on_later_requests(access):
    client, signed_headers = access
    headers = signed_headers()
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers=headers).json()["username"] == USERNAME
    assert client.get("/api/cycle/overview", headers=headers).status_code == 200
    assert client.get("/api/cycle/overview").status_code == 401
    assert client.get("/api/cycle/overview", headers=signed_headers(email="other@example.com")).status_code == 401
    assert client.post("/api/auth/logout", headers=headers).json()["redirect"] == "/cdn-cgi/access/logout"
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers=headers).status_code == 200


def test_untrusted_access_credentials_do_not_log_in(access):
    client, signed_headers = access
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for headers in (
        signed_headers(aud=["another-app"]),
        signed_headers(iss="https://other.cloudflareaccess.com"),
        signed_headers(email="other@example.com"),
        signed_headers(exp=datetime.now(UTC) - timedelta(minutes=1)),
        signed_headers(private_key=other_key),
        {"cf-access-authenticated-user-email": EMAIL},
    ):
        response = client.get("/api/auth/me", headers=headers)
        assert response.status_code == (403 if cloudflare_access.TOKEN_HEADER in headers else 401)


def test_sso_is_hostname_scoped_and_local_password_login_still_works(access):
    client, signed_headers = access
    lan_url = "http://192.168.1.2:8420"
    assert client.get(f"{lan_url}/api/auth/me", headers=signed_headers()).status_code == 401
    credentials = {"username": USERNAME, "password": PASSWORD}
    assert client.post("/api/auth/login", json=credentials).status_code == 403
    assert client.post("/api/auth/register", json=credentials).status_code == 403
    assert client.post(f"{lan_url}/api/auth/login", json=credentials).status_code == 200
    assert client.get(f"{lan_url}/api/auth/me").json()["username"] == USERNAME


def test_access_reconnect_returns_to_app_without_caching(access):
    client, _ = access
    response = client.get("/api/auth/reconnect", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert response.headers["cache-control"] == "no-store"
