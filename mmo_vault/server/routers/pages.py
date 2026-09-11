"""The pages of the service itself: sign-in and administration.

Rendered on the server with Jinja. No build step, no framework, and a Content
Security Policy as narrow as the one in the vault application.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session as DbSession

from .. import deps, injection, sessions
from ..config import Config
from ..models import Provider, Session, User
from ..routing import UnitOfWork

router = APIRouter(tags=["pages"], route_class=UnitOfWork)
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
):
    providers = list(
        db.query(Provider)
        .filter(Provider.enabled.is_(True))
        .order_by(Provider.is_primary.desc(), Provider.name)
    )
    query = request.query_params

    # Straight to the provider when there is nothing to choose. The service has
    # no way of knowing whether the browser is signed in there - that is the
    # provider's business (SEC-33) - but it does not have to ask for a click to
    # find out: the provider lets an existing sign-in through on its own.
    #
    # Three things keep the page on screen: ?choose (signing out must not sign
    # back in), ?denied and ?error (the callback sent the browser here to read
    # a message, and a loop would hide it).
    if not any(flag in query for flag in ("choose", "denied", "error")):
        target = _provider_to_resume(providers, request.cookies.get(sessions.REMEMBER_COOKIE))
        if target is not None:
            return RedirectResponse(f"/auth/oidc/{target.name}", status_code=303)

    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "providers": providers,
            "origin": config.origin,
            # ?denied=1 comes from a refused callback: the page says so, without
            # saying why. ?error=1 is the provider not completing the sign-in.
            "denied": "denied" in query,
            "error": "error" in query,
            "choose": "choose" in query,
        },
    )


def _provider_to_resume(providers: list[Provider], remembered: str | None) -> Provider | None:
    """The provider to send the browser to without asking, or None.

    The one it used last time, if that still exists and is enabled; otherwise
    the only one there is. With several providers and no memory of a previous
    choice the question is real, and the page asks it.
    """
    for provider in providers:
        if remembered and provider.name == remembered:
            return provider
    if len(providers) == 1:
        return providers[0]
    return None


@router.get("/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    user: User = Depends(deps.require_admin),
    config: Config = Depends(deps.get_config),
):
    return templates.TemplateResponse(
        request, "admin.html", {"user": user, "origin": config.origin}
    )


@router.get("/")
def index(
    session: Session | None = Depends(deps.current_session),
):
    if session is None:
        return RedirectResponse("/login", status_code=303)
    # The application itself, with the two changes from injection.py. Not
    # cached by the browser: it carries the adapter, and a stale copy would
    # point at a session that no longer exists.
    return HTMLResponse(injection.render().html, headers={"Cache-Control": "no-store"})


@router.get("/api/injection", response_class=PlainTextResponse)
def show_injection() -> str:
    """What gets added to the application, in plain text.

    The point of the whole arrangement is that it stays checkable: two string
    replacements, and this is the second one.
    """
    return injection.render().script
