"""Signing in through an identity provider - the only way in.

Three questions, answered in this order and by different parties:

  who is this?          the provider, through a verified claim
  may they come in?     the allowlist, per provider and address
  what may they do?     the admin flag (from the allowlist, every time) and the
                        groups and shares inside the service

An account is created by the first successful sign-in of an allowlisted address
and bound to (provider, subject) from then on. Nothing here is ever created by
hand, and nothing is ever admitted that the allowlist does not name.
"""

from __future__ import annotations

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session as DbSession

from .. import deps, providers, sessions, sync
from ..config import Config
from ..models import Allowlist, AuditLog, Provider, User, utcnow
from ..routing import UnitOfWork

router = APIRouter(prefix="/auth/oidc", tags=["auth"], route_class=UnitOfWork)


def _oauth_client(provider: Provider):
    """One client per request rather than a registry.

    Providers can be added, changed and removed at runtime; a registry built
    once at start-up would quietly keep serving the old settings.
    """
    oauth = OAuth()
    oauth.register(
        name=provider.name,
        client_id=provider.client_id,
        client_secret=provider.client_secret,
        server_metadata_url=provider.issuer.rstrip("/") + "/.well-known/openid-configuration",
        # PKCE on top of the client secret: an intercepted authorization code
        # is useless without the verifier, which never leaves this service
        # (it sits in the signed state cookie next to the state).
        client_kwargs={"scope": provider.scopes, "code_challenge_method": "S256"},
    )
    return oauth.create_client(provider.name)


def _audit(db: DbSession, action: str, target: str, detail: str = "", actor: User | None = None) -> None:
    db.add(AuditLog(actor_id=actor.id if actor else None, action=action, target=target, detail=detail))


def _provider_or_404(db: DbSession, name: str) -> Provider:
    provider = (
        db.query(Provider).filter(Provider.name == name, Provider.enabled.is_(True)).one_or_none()
    )
    if provider is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown provider")
    return provider


# Both endpoints are async: Authlib's Starlette integration returns coroutines,
# and a synchronous endpoint would hand FastAPI the coroutine object to
# serialise instead of a response.
@router.get("/{name}")
async def begin(
    name: str,
    request: Request,
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
):
    provider = _provider_or_404(db, name)
    client = _oauth_client(provider)
    extra = {}
    if "other" in request.query_params:
        # "Use another account": the chooser is exactly what is wanted here.
        extra["prompt"] = "select_account"
    else:
        # The account that signed in last time. Google and Microsoft then skip
        # their account chooser; a provider that does not know the parameter
        # ignores it.
        hint = sessions.login_hint(request)
        if hint:
            extra["login_hint"] = hint
    return await client.authorize_redirect(request, providers.redirect_uri(config, provider), **extra)


@router.get("/{name}/callback")
async def callback(
    name: str,
    request: Request,
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
):
    provider = _provider_or_404(db, name)
    client = _oauth_client(provider)
    try:
        token = await client.authorize_access_token(request)
    except OAuthError as err:
        # The provider did not complete the sign-in: cancelled, state mismatch,
        # misconfiguration. Back to the page, which says so and - because of
        # ?error - does not immediately send the browser off to try again.
        _audit(db, "login_failed", provider.name, str(err)[:255])
        return RedirectResponse(url="/login?error=1", status_code=status.HTTP_303_SEE_OTHER)

    claims = token.get("userinfo") or {}
    user = admit(db, provider, claims)
    if user is None:
        # One message for every reason: not on the list, address unverified,
        # account disabled. Which one is none of the caller's business - and it
        # is a page, not a JSON body: the browser was sent here by a redirect,
        # nobody is reading responses.
        denied = RedirectResponse(url="/login?denied=1", status_code=status.HTTP_303_SEE_OTHER)
        # The remembered address may be exactly the one that is refused (the
        # wrong Google account) - without forgetting it, every retry would
        # pick it again.
        sessions.forget_login_hint(denied)
        return denied

    if sync.supports(provider):
        await sync_groups_on_login(db, provider, user, token.get("access_token") or "")

    # The provider vouched for the sign-in; the service asks for nothing more.
    session = sessions.create(db, config, user, request=request)
    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    sessions.attach_cookie(response, config, session)
    sessions.remember_provider(response, config, provider.name)
    sessions.remember_login_hint(response, config, user.email)
    return response


def admit(db: DbSession, provider: Provider, claims: dict) -> User | None:
    """Decides whether this sign-in results in an account - and which.

    Pure database logic, kept apart from the HTTP dance so it can be tested
    without a provider. Returns the account to sign in, or None.
    """
    subject = (claims.get("sub") or "").strip()
    if not subject:
        _audit(db, "login_denied", provider.name, "token without a subject")
        return None

    email = providers.verified_email(provider, claims)
    entry = None
    if email:
        entry = (
            db.query(Allowlist)
            .filter(Allowlist.provider_id == provider.id, Allowlist.email == email)
            .one_or_none()
        )

    user = (
        db.query(User)
        .filter(User.provider_id == provider.id, User.provider_subject == subject)
        .one_or_none()
    )

    if user is not None:
        if entry is None:
            # Bound once, but no longer on the list: the account stays (with its
            # history) and stops working until an administrator lists it again
            # or deletes it.
            user.is_active = False
            _audit(db, "login_denied", user.name, f"{provider.name}: address no longer allowlisted")
            return None
        # The list is the authority on the role - every time, not just once.
        user.is_admin = entry.is_admin
        user.is_active = True
        user.email = email
        user.name = providers.display_name(claims, user.name)
        user.last_login_at = utcnow()
        _audit(db, "login", user.name, provider.name, actor=user)
        return user

    if entry is None:
        _audit(db, "login_denied", email or "?", f"{provider.name}: not allowlisted")
        return None

    # One allowlist entry, one account. A second identity presenting the same
    # address (a Microsoft guest whose `email` claim nobody verified, a
    # re-created provider account) must not get an account of its own - with
    # the entry's role, and with two accounts the admin list breaks.
    taken = (
        db.query(User)
        .filter(User.provider_id == provider.id, User.email == email)
        .first()
    )
    if taken is not None:
        _audit(db, "login_denied", email,
               f"{provider.name}: address already bound to another account")
        return None

    # First sign-in of an allowlisted address: the account comes into being now
    # and is bound to the subject for good.
    user = User(
        name=providers.display_name(claims, email),
        email=email,
        provider_id=provider.id,
        provider_subject=subject,
        is_admin=entry.is_admin,
        is_active=True,
        last_login_at=utcnow(),
    )
    db.add(user)
    db.flush()
    _audit(db, "account_created", user.name, f"{provider.name}: first sign-in of {email}", actor=user)
    return user


async def sync_groups_on_login(db: DbSession, provider: Provider, user: User, access_token: str,
                               transport=None) -> None:
    """Mirrors the person's provider groups - and swallows failure on purpose.

    A provider that is slow or misconfigured must not turn into a locked door;
    the last known memberships stay, and the audit log says why.
    """
    try:
        if not access_token:
            raise sync.SyncFailed("no access token in the response")
        fetched = await sync.fetch_groups(provider, access_token, user.email, transport=transport)
        count = sync.apply(db, provider, user, fetched)
        _audit(db, "group_sync", user.name, f"{provider.name}: {count} groups", actor=user)
    except sync.SyncFailed as err:
        # Nothing has been written at this point: the fetch is the only thing
        # that can fail, and apply() runs only after it succeeded.
        _audit(db, "group_sync_failed", user.name, f"{provider.name}: {err}", actor=user)
