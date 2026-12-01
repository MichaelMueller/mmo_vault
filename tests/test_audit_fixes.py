"""Regressions from the code audit (December 2026)."""

import pytest

from mmo_vault.server import providers, storage


def test_validate_rejects_whitespace_only():
    with pytest.raises(storage.InvalidVault):
        storage.validate("   \n  \n", 1000)


@pytest.mark.parametrize("first", ["[1]", '"x"', "42"])
def test_validate_rejects_non_object_first_line(first):
    with pytest.raises(storage.InvalidVault):
        storage.validate(first + "\n", 1000)


class _Provider:
    def __init__(self, kind, tenant=None):
        self.kind = kind
        self.tenant = tenant


@pytest.mark.parametrize("value", ["false", "False", False, None, 0])
def test_email_verified_false_like_values_are_refused(value):
    claims = {"email": "a@example.org", "email_verified": value}
    assert providers.verified_email(_Provider(providers.GOOGLE), claims) is None


@pytest.mark.parametrize("value", [True, "true"])
def test_email_verified_true_values_are_accepted(value):
    claims = {"email": "a@example.org", "email_verified": value}
    assert providers.verified_email(_Provider(providers.GOOGLE), claims) == "a@example.org"


def test_microsoft_guest_is_refused():
    tenant = "11111111-2222-3333-4444-555555555555"
    p = _Provider(providers.MICROSOFT, tenant)
    member = {"tid": tenant, "email": "m@corp.example"}
    assert providers.verified_email(p, member) == "m@corp.example"
    assert providers.verified_email(p, {**member, "acct": 1}) is None
    assert providers.verified_email(p, {**member, "idp": "https://sts.windows.net/99999999-0000-0000-0000-000000000000/"}) is None
    assert providers.verified_email(p, {**member, "idp": "live.com"}) is None


# ------------------------------------------------------- names are not keys

from mmo_vault.server import db  # noqa: E402
from mmo_vault.server.models import User  # noqa: E402

from .conftest import HEADERS, allowlist, sign_in  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def _two_max(app):
    """Two different people, both called Max Müller at their provider."""
    clients = []
    for email in ("max1@example.test", "max2@example.test"):
        allowlist(email)
        client = TestClient(app, base_url="https://vault.example.test")
        client.__enter__()
        user = sign_in(client, email, name="Max Müller")
        clients.append((client, user))
    return clients


def test_two_people_with_the_same_name_can_both_sign_in(admin, app):
    (_, first), (_, second) = _two_max(app)
    assert first.id != second.id
    with db.session_scope() as session:
        assert session.query(User).filter(User.name == "Max Müller").count() == 2


def test_shares_go_to_the_account_id_not_the_name(admin, app):
    (c1, first), (c2, second) = _two_max(app)
    vault_id = admin.post("/api/vaults", json={"name": "V"}, headers=HEADERS).json()["id"]
    # The ambiguous name is refused instead of guessed.
    ambiguous = admin.put(f"/api/vaults/{vault_id}/access", headers=HEADERS, json={
        "entries": [{"subject_type": "user", "subject": "Max Müller", "permission": "read"}]})
    assert ambiguous.status_code == 400
    # By id, exactly the intended person gets it.
    ok = admin.put(f"/api/vaults/{vault_id}/access", headers=HEADERS, json={
        "entries": [{"subject_type": "user", "subject": str(second.id), "permission": "read"}]})
    assert ok.status_code == 200, ok.text
    assert ok.json()[0]["label"] == "Max Müller <max2@example.test>"
    listed = admin.get(f"/api/vaults/{vault_id}/access").json()
    assert listed == [{"subject_type": "user", "subject": str(second.id),
                       "label": "Max Müller <max2@example.test>", "permission": "read"}]
    perms = {c: next((v["permission"] for v in c.get("/api/vaults").json() if v["id"] == vault_id), None)
             for c in (c1, c2)}
    assert perms[c1] is None and perms[c2] == "read"


def test_group_members_by_id(admin, app):
    (_, first), (_, second) = _two_max(app)
    group = admin.post("/api/groups", json={"name": "team"}, headers=HEADERS).json()
    updated = admin.patch(f"/api/groups/{group['id']}", headers=HEADERS,
                          json={"members": [str(first.id)]})
    assert updated.status_code == 200, updated.text
    assert updated.json()["member_ids"] == [first.id]


# ------------------------------------------- file and rows stay in agreement

import json as _json  # noqa: E402

from sqlalchemy.orm import Session as _Session  # noqa: E402

from mmo_vault.server import storage as _storage  # noqa: E402

_V1 = "\n".join([
    _json.dumps({"type": "header", "format": "mmo-vault-v2", "salt": "AAAA", "iterations": 600000}),
    _json.dumps({"type": "text", "iv": "AAAA", "data": "ONE"}),
])
_V2 = _V1.replace("ONE", "TWO")


def test_a_failed_commit_takes_the_file_back(admin, monkeypatch):
    from .conftest import ADMIN_EMAIL
    with db.session_scope() as session:
        me = {"id": session.query(User).filter(User.email == ADMIN_EMAIL).one().id}
    vault_id = admin.post("/api/vaults", json={"name": "V"}, headers=HEADERS).json()["id"]
    admin.put(f"/api/vaults/{vault_id}/access", headers=HEADERS, json={
        "entries": [{"subject_type": "user", "subject": str(me["id"]), "permission": "readwrite"}]})
    token = admin.post(f"/api/vaults/{vault_id}/lock", headers=HEADERS).json()["token"]

    def put(text, etag):
        return admin.put(f"/api/vaults/{vault_id}/content", content=text,
                         headers={**HEADERS, "If-Match": f'"{etag}"', "X-Vault-Lock": token})

    first = put(_V1, "")
    assert first.status_code == 200, first.text
    etag = first.json()["etag"]
    generations_before = sorted(p.name for p in _storage.history_dir(vault_id).iterdir())

    real_commit = _Session.commit
    calls = {"n": 0}

    def failing_commit(self):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("database is locked")
        return real_commit(self)

    monkeypatch.setattr(_Session, "commit", failing_commit)
    with pytest.raises(RuntimeError):
        put(_V2, etag)
    monkeypatch.setattr(_Session, "commit", real_commit)

    # The file is the old one again, no orphaned generation file ...
    assert _storage.read(vault_id) == _V1
    assert sorted(p.name for p in _storage.history_dir(vault_id).iterdir()) == generations_before
    # ... and the writer's retry with its ETag goes through instead of
    # meeting its own failed write as "changed elsewhere".
    retry = put(_V2, etag)
    assert retry.status_code == 200, retry.text


# ------------------------------------------------- more than one worker

import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402


def test_the_write_lock_holds_across_processes(data_dir):
    """A second process has to wait while the first holds the write lock -
    the in-process asyncio lock alone would let it straight through."""
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import time,sys; from mmo_vault.server import storage; "
         "l = storage.ProcessLock(); l.acquire(); print('held', flush=True); "
         "time.sleep(1.0); l.release()"],
        stdout=subprocess.PIPE, text=True,
    )
    assert holder.stdout.readline().strip() == "held"
    started = time.monotonic()
    lock = _storage.ProcessLock()
    lock.acquire()
    waited = time.monotonic() - started
    lock.release()
    holder.wait(timeout=10)
    assert waited > 0.5


# ------------------------------------------------------------ hardening


def test_the_beacon_takes_the_token_from_the_body(admin):
    from .conftest import ADMIN_EMAIL
    with db.session_scope() as session:
        me = session.query(User).filter(User.email == ADMIN_EMAIL).one().id
    vault_id = admin.post("/api/vaults", json={"name": "V"}, headers=HEADERS).json()["id"]
    admin.put(f"/api/vaults/{vault_id}/access", headers=HEADERS, json={"entries": [
        {"subject_type": "user", "subject": str(me), "permission": "readwrite"}]})
    token = admin.post(f"/api/vaults/{vault_id}/lock", headers=HEADERS).json()["token"]
    result = admin.post(f"/api/vaults/{vault_id}/lock/release-beacon", content=token,
                        headers={"Content-Type": "text/plain"})
    assert result.json()["released"] is True


def test_hsts_only_over_https(app):
    with TestClient(app, base_url="https://vault.example.test") as secure:
        assert "max-age" in secure.get("/login?choose=1").headers.get("strict-transport-security", "")
    with TestClient(app, base_url="http://localhost") as plain:
        assert "strict-transport-security" not in plain.get("/login?choose=1").headers
        proxied = plain.get("/login?choose=1", headers={"X-Forwarded-Proto": "https"})
        assert "strict-transport-security" in proxied.headers


def test_the_oauth_client_uses_pkce(configured):
    from mmo_vault.server.routers.oidc import _oauth_client
    from .conftest import provider as _provider
    with db.session_scope() as session:
        client = _oauth_client(_provider(session))
    assert client.client_kwargs.get("code_challenge_method") == "S256"


# --------------------------------------------- no account chooser every time

from urllib.parse import parse_qs, urlsplit  # noqa: E402

from authlib.integrations.starlette_client import StarletteOAuth2App  # noqa: E402

from mmo_vault.server import sessions as _sessions  # noqa: E402


@pytest.fixture
def fake_metadata(monkeypatch):
    async def load(self):
        return {"authorization_endpoint": "https://idp.example.test/auth",
                "token_endpoint": "https://idp.example.test/token",
                "issuer": "https://idp.example.test"}
    monkeypatch.setattr(StarletteOAuth2App, "load_server_metadata", load)


def _begin(client, query=""):
    from .conftest import provider as _provider
    with db.session_scope() as session:
        name = _provider(session).name
    response = client.get(f"/auth/oidc/{name}{query}", follow_redirects=False)
    assert response.status_code in (302, 303, 307), response.text
    return parse_qs(urlsplit(response.headers["location"]).query)


def test_the_last_address_goes_along_as_login_hint(app, fake_metadata):
    with TestClient(app, base_url="https://vault.example.test") as client:
        assert "login_hint" not in _begin(client)          # nothing remembered yet
        client.cookies.set(_sessions.HINT_COOKIE, "ich@example.test")
        params = _begin(client)
        assert params["login_hint"] == ["ich@example.test"]
        assert params["code_challenge_method"] == ["S256"]
        assert "prompt" not in params
        # "Another account" asks for the chooser and drops the hint.
        other = _begin(client, "?other=1")
        assert other["prompt"] == ["select_account"]
        assert "login_hint" not in other


def test_a_refused_sign_in_forgets_the_hint():
    from starlette.responses import Response
    response = Response()
    _sessions.forget_login_hint(response)
    assert _sessions.HINT_COOKIE in response.headers["set-cookie"]
    assert "Max-Age=0" in response.headers["set-cookie"] or "expires=" in response.headers["set-cookie"].lower()


def test_the_login_page_offers_another_account(anonymous):
    assert "?other=1" in anonymous.get("/login?choose=1").text
    assert "?other=1" in anonymous.get("/login?denied=1").text
