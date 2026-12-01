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
