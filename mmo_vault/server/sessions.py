"""Server-side sessions.

The cookie carries nothing but an unguessable identifier; everything else is
looked up in the database. That is what makes a session revocable - the point
of not using a self-contained token here.

No signature on the cookie: a 256-bit random value that only means something
after a database lookup gains nothing from being signed.
"""

from __future__ import annotations

import datetime as dt

from fastapi import Request, Response
from sqlalchemy.orm import Session as DbSession

from .config import Config
from .models import Session, User, utcnow
from .security import new_session_id

COOKIE_NAME = "mmo_vault_session"

# Which provider signed this browser in last time. Not a credential - it holds
# a provider *name*, nothing that opens anything - and that is why it may live
# far longer than a session: the login page uses it to send the browser
# straight back to that provider instead of asking for a click first.
REMEMBER_COOKIE = "mmo_vault_provider"
REMEMBER_DAYS = 365

# The address of the last successful sign-in, handed to the provider as
# login_hint. With several Google accounts in the browser, Google otherwise
# shows its account chooser every single time. Only in this browser, HttpOnly,
# and only ever sent back to this service.
HINT_COOKIE = "mmo_vault_login_hint"

# How stale `last_seen_at` may become before a request refreshes it.
#
# It used to be written on every authenticated request, which made a write
# transaction out of even a plain read - one fsync that the answer waits for,
# and a row that a concurrent writer can collide with. The value feeds nothing
# but the idle timeout, and that is counted in minutes, so refreshing it once a
# minute is precise enough: a session can be declared idle at most this much
# too early.
LAST_SEEN_RESOLUTION = dt.timedelta(seconds=60)


def create(
    db: DbSession, config: Config, user: User, *, request: Request | None = None
) -> Session:
    session = Session(
        id=new_session_id(),
        user_id=user.id,
        expires_at=utcnow() + dt.timedelta(hours=config.auth.session_hours),
        ip=(request.client.host if request and request.client else ""),
        user_agent=(request.headers.get("user-agent", "")[:255] if request else ""),
    )
    db.add(session)
    return session


def attach_cookie(response: Response, config: Config, session: Session) -> None:
    response.set_cookie(
        COOKIE_NAME,
        session.id,
        httponly=True,
        # Only over HTTPS - except when the service deliberately runs on plain
        # localhost, where a Secure cookie would simply never arrive.
        secure=config.origin.startswith("https://"),
        samesite="lax",
        max_age=config.auth.session_hours * 3600,
        path="/",
    )


def clear_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")


def remember_provider(response: Response, config: Config, provider_name: str) -> None:
    """Remembers which provider to go to next time - see REMEMBER_COOKIE.

    Deliberately left alone by clear_cookie(): signing out ends the session,
    not the preference. The next visit should go straight through again.
    """
    response.set_cookie(
        REMEMBER_COOKIE,
        provider_name,
        httponly=True,
        secure=config.origin.startswith("https://"),
        samesite="lax",
        max_age=REMEMBER_DAYS * 24 * 3600,
        path="/",
    )


def remember_login_hint(response: Response, config: Config, email: str) -> None:
    """Like remember_provider: survives signing out, on purpose."""
    if not email or len(email) > 255:
        return
    response.set_cookie(
        HINT_COOKIE,
        email,
        httponly=True,
        secure=config.origin.startswith("https://"),
        samesite="lax",
        max_age=REMEMBER_DAYS * 24 * 3600,
        path="/",
    )


def forget_login_hint(response: Response) -> None:
    response.delete_cookie(HINT_COOKIE, path="/")


def login_hint(request) -> str | None:
    value = (request.cookies.get(HINT_COOKIE) or "").strip()
    return value if "@" in value and len(value) <= 255 else None


def lookup(db: DbSession, config: Config, session_id: str | None) -> Session | None:
    """Returns a live session, or None. Expired ones are removed on sight."""
    if not session_id:
        return None
    session = db.get(Session, session_id)
    if session is None:
        return None
    now = utcnow()
    idle_limit = dt.timedelta(minutes=config.auth.session_idle_minutes)
    if session.expires_at <= now or (now - session.last_seen_at) > idle_limit:
        db.delete(session)
        return None
    # Only when it has actually gone stale - see LAST_SEEN_RESOLUTION.
    if now - session.last_seen_at >= LAST_SEEN_RESOLUTION:
        session.last_seen_at = now
    return session


def revoke(db: DbSession, session: Session) -> None:
    db.delete(session)


def revoke_all_for(db: DbSession, user_id: int) -> int:
    """Used when an account is disabled or its rights change right now."""
    count = db.query(Session).filter(Session.user_id == user_id).delete()
    return int(count or 0)
