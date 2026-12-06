"""Optional login for one existing user behind Cloudflare Access."""

import hashlib
import re
from functools import lru_cache

import jwt
from fastapi import Request
from starlette.concurrency import run_in_threadpool

from .config import get_settings

TOKEN_HEADER = "cf-access-jwt-assertion"


def access_required(request: Request) -> bool:
    host = get_settings().cloudflare_access_host
    return bool(host and request.url.hostname == host)


@lru_cache(maxsize=4)
def _keys(issuer: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"{issuer}/cdn-cgi/access/certs", timeout=3)


def _email(token: str, issuer: str, audience: str) -> str | None:
    try:
        key = _keys(issuer).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError:
        return None
    email = claims.get("email")
    return email.casefold() if isinstance(email, str) else None


async def access_username(request: Request) -> str | None:
    settings = get_settings()
    issuer = settings.cloudflare_access_issuer
    token = request.headers.get(TOKEN_HEADER)
    if (
        not token
        or not access_required(request)
        or not settings.cloudflare_access_username
        or not settings.cloudflare_access_audience
        or not settings.cloudflare_access_email
        or not re.fullmatch(r"https://[a-z0-9-]+\.cloudflareaccess\.com", issuer)
    ):
        return None
    fingerprint = hashlib.sha256(token.encode()).hexdigest()
    if fingerprint == request.session.get("cloudflare_access_pin_locked"):
        return None
    email = await run_in_threadpool(_email, token, issuer, settings.cloudflare_access_audience)
    return settings.cloudflare_access_username if email == settings.cloudflare_access_email.casefold() else None


def lock_login(request: Request) -> None:
    request.session.clear()
    if token := request.headers.get(TOKEN_HEADER):
        request.session["cloudflare_access_pin_locked"] = hashlib.sha256(token.encode()).hexdigest()
