import json
import time
from collections import defaultdict, deque

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import object_session
from sqlmodel import func, select

from ..cloudflare_access import TOKEN_HEADER, access_required, access_username, lock_login
from ..config import get_settings
from ..deps import SessionDep, UserDep, current_user, hash_pw, life_stage, verify_pw
from ..i18n import _, use_user, user_lang, user_words
from ..models import Setting, User

router = APIRouter(prefix="/api/auth", tags=["auth"])


class Credentials(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    display_name: str = ""


def registration_open(db) -> bool:
    mode = get_settings().allow_registration.lower()
    if mode == "true":
        return True
    if mode == "false":
        return False
    return db.exec(select(func.count()).select_from(User)).one() == 0


def public_user(u: User) -> dict:
    db = object_session(u)
    extra = (
        {
            "pin_set": bool(db.get(Setting, f"pin:{u.id}")),
            "is_owner": u.id == db.exec(select(func.min(User.id))).one(),
            "lang": user_lang(db, u.id),
            "words": user_words(db, u.id),
            "passkeys": len(json.loads(pk.value)) if (pk := db.get(Setting, f"passkeys:{u.id}")) else 0,
            **life_stage(db, u.id),
        }
        if db
        else {}
    )
    return u.model_dump(exclude={"password_hash"}) | extra


@router.get("/status")
def status(request: Request, db: SessionDep):
    return {"registration_open": registration_open(db), "authenticated": bool(request.session.get("uid"))}


@router.post("/register")
def register(body: Credentials, request: Request, db: SessionDep):
    if access_required(request):
        raise HTTPException(403, "Use Cloudflare Access on this hostname")
    if not registration_open(db):
        raise HTTPException(403, _("Registration is closed"))
    uname = body.username.strip().lower()
    if db.exec(select(User).where(User.username == uname)).first():
        raise HTTPException(409, _("Username taken"))
    u = User(username=uname, password_hash=hash_pw(body.password), display_name=body.display_name or body.username)
    db.add(u)
    db.commit()
    db.refresh(u)
    request.session["uid"] = u.id
    return public_user(u)


# ponytail: in-memory, per process (we run 1 worker); resets on restart, which is fine for brute-force damping
FAILS: dict[str, deque] = defaultdict(deque)
WINDOW, MAX_FAILS = 15 * 60, 10


def _throttled(*keys: str) -> bool:
    now = time.monotonic()
    for k in keys:
        q = FAILS[k]
        while q and now - q[0] > WINDOW:
            q.popleft()
        if len(q) >= MAX_FAILS:
            return True
    return False


@router.post("/login")
def login(body: Credentials, request: Request, db: SessionDep):
    if access_required(request):
        raise HTTPException(403, "Use Cloudflare Access on this hostname")
    uname = body.username.strip().lower()
    # per-IP only: a per-username limit would let strangers lock the owner out of an internet-facing instance
    keys = (f"ip:{request.client.host if request.client else '?'}",)
    if _throttled(*keys):
        raise HTTPException(429, _("Too many failed attempts. Try again in 15 minutes."))
    u = db.exec(select(User).where(User.username == uname)).first()
    if not u or not verify_pw(u.password_hash, body.password):
        for k in keys:
            FAILS[k].append(time.monotonic())
        raise HTTPException(401, _("Invalid username or password"))
    for k in keys:
        FAILS.pop(k, None)
    request.session.clear()
    request.session["uid"] = u.id
    return public_user(u)


@router.post("/logout")
def logout(request: Request):
    access_session = access_required(request) or request.session.get("cloudflare_access")
    request.session.clear()
    if access_session:
        return {"ok": True, "redirect": "/cdn-cgi/access/logout"}
    return {"ok": True}


@router.get("/me")
async def me(request: Request, db: SessionDep):
    if access_required(request):
        username = await access_username(request)
        if not username:
            if request.headers.get(TOKEN_HEADER):
                raise HTTPException(403, "Cloudflare identity could not be verified or is not linked to Bloomery.")
            raise HTTPException(401, "Cloudflare sign-in required.")
        user = db.exec(select(User).where(User.username == username)).first()
        if not user:
            raise HTTPException(403, "The Bloomery account linked to Cloudflare was not found.")
        if request.session.get("uid") != user.id or not request.session.get("cloudflare_access"):
            request.session.clear()
            request.session.update(uid=user.id, cloudflare_access=True)
        use_user(db, user.id)
        return public_user(user)
    return public_user(await current_user(request, db))


@router.get("/reconnect", include_in_schema=False)
def reconnect():
    # A top-level navigation outside the PWA's offline shell can complete an Access redirect.
    return RedirectResponse("/", status_code=303)


class PasswordChange(BaseModel):
    current: str
    new: str = Field(min_length=8, max_length=256)


@router.post("/password")
def change_password(body: PasswordChange, user: UserDep, db: SessionDep):
    if not verify_pw(user.password_hash, body.current):
        raise HTTPException(400, _("Current password is wrong"))
    user.password_hash = hash_pw(body.new)
    db.add(user)
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- app lock PIN
# ponytail: the lock screen is client-side (guards a phone left unlocked); the server verifies the PIN
# and ends the session after PIN_TRIES wrong guesses, so it can't be brute-forced.
PIN_TRIES = 10


class PinIn(BaseModel):
    password: str
    pin: str | None = Field(None, pattern=r"^\d{4}$")  # None = remove


@router.put("/pin")
def set_pin(body: PinIn, user: UserDep, db: SessionDep):
    if not verify_pw(user.password_hash, body.password):
        raise HTTPException(400, _("Password is wrong"))
    key = f"pin:{user.id}"
    if s := db.get(Setting, key):
        db.delete(s)
    if body.pin:
        db.add(Setting(key=key, value=hash_pw(body.pin)))
    db.commit()
    return public_user(user)


class PinCheck(BaseModel):
    pin: str = Field(max_length=16)


@router.post("/pin/verify")
def verify_pin(body: PinCheck, request: Request, user: UserDep, db: SessionDep):
    s = db.get(Setting, f"pin:{user.id}")
    k = f"pin:{user.id}"
    if not s or verify_pw(s.value, body.pin):
        FAILS.pop(k, None)
        return {"ok": True}
    FAILS[k].append(time.monotonic())
    left = PIN_TRIES - len(FAILS[k])
    if left <= 0:
        FAILS.pop(k, None)
        lock_login(request)
        raise HTTPException(401, _("Too many wrong PINs. Log in with your password."))
    raise HTTPException(400, f"Wrong PIN, {left} {'try' if left == 1 else 'tries'} left")
