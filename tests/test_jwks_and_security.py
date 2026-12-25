"""Cryptographic & JWKS Security Tests: RS256/ES256, Key Rotation, Multi-IdP, & Attack Defenses."""

from __future__ import annotations

import jwt
import pytest

from aegis_zt import (
    AuthenticationError,
    AuthorizationError,
    InMemoryRevocationStore,
    IssuerConfig,
    LocalSecurityTokenService,
    SigningKeyPair,
    TokenRevokedError,
    ZeroTrustVerifier,
)


def test_multi_idp_auth0_and_entra_federation_verification() -> None:
    auth0 = LocalSecurityTokenService("https://tenant.auth0.com/", "https://api.platform.internal")
    entra = LocalSecurityTokenService(
        "https://login.microsoftonline.com/corp-tid/v2.0",
        "api://platform-internal",
        initial_key=SigningKeyPair.generate_ec(),
    )

    verifier = ZeroTrustVerifier(
        issuers=[
            IssuerConfig(issuer=auth0.issuer, allowed_audiences=(auth0.default_audience,)),
            IssuerConfig(issuer=entra.issuer, allowed_audiences=(entra.default_audience,)),
        ]
    )
    verifier.bind_local_jwks_provider(auth0.issuer, auth0.jwks)
    verifier.bind_local_jwks_provider(entra.issuer, entra.jwks)

    t_auth0 = auth0.issue_token(
        subject="auth0|alice",
        scopes=["datasets:read"],
        permissions=["datasets:export"],
        tenant_id="org-001",
    )
    t_entra = entra.issue_token(
        subject="entra|bob-oid",
        scopes=["datasets:read"],
        extra_claims={"tid": "entra-tenant-99"},
    )

    p1 = verifier.verify_token(t_auth0, required_scopes=["datasets:read"], required_permissions=["datasets:export"])
    p2 = verifier.verify_token(t_entra, required_scopes=["datasets:read"])

    assert p1.sub == "auth0|alice"
    assert p1.tenant_id == "org-001"
    assert p2.sub == "entra|bob-oid"


def test_jwks_seamless_key_rotation_on_kid_miss() -> None:
    idp = LocalSecurityTokenService("https://tenant.auth0.com/", "https://api.platform.internal")
    verifier = ZeroTrustVerifier(issuers=[IssuerConfig(issuer=idp.issuer, allowed_audiences=(idp.default_audience,))])
    verifier.bind_local_jwks_provider(idp.issuer, idp.jwks)

    token_before = idp.issue_token(subject="auth0|user1", scopes=["read"])
    assert verifier.verify_token(token_before).sub == "auth0|user1"

    # Rotate signing key on IdP; verifier encounters new `kid` and transparently refreshes JWKS
    old_kid = idp.active_key.kid
    new_key = idp.rotate_signing_key(retain_previous=True)
    assert new_key.kid != old_kid

    token_after = idp.issue_token(subject="auth0|user2", scopes=["read"])
    assert verifier.verify_token(token_after).sub == "auth0|user2"
    # Previous token remains valid during overlap window
    assert verifier.verify_token(token_before).sub == "auth0|user1"

    # Once old key is retired from IdP and cache refreshed, old key tokens fail
    idp.retire_key(old_kid)
    verifier.jwks_cache.register_static_jwks(idp.issuer, idp.jwks())
    with pytest.raises(AuthenticationError):
        verifier.verify_token(token_before)


def test_rejects_alg_none_and_hs256_confusion_attacks() -> None:
    idp = LocalSecurityTokenService("https://tenant.auth0.com/", "https://api.platform.internal")
    verifier = ZeroTrustVerifier(issuers=[IssuerConfig(issuer=idp.issuer, allowed_audiences=(idp.default_audience,))])
    verifier.bind_local_jwks_provider(idp.issuer, idp.jwks)

    # 1. Symmetric algorithm config is forbidden at startup
    with pytest.raises(ValueError, match="forbids symmetric/none"):
        ZeroTrustVerifier(
            issuers=[
                IssuerConfig(
                    issuer=idp.issuer,
                    allowed_audiences=(idp.default_audience,),
                    allowed_algorithms=("HS256",),
                )
            ]
        )

    # 2. Forged HS256 JWT attempting key-confusion attack is rejected prior to decode
    forged_hs256 = jwt.encode(
        {"iss": idp.issuer, "sub": "attacker", "aud": idp.default_audience, "exp": 9999999999, "iat": 1},
        "shared-secret",
        algorithm="HS256",
        headers={"kid": idp.active_key.kid},
    )
    with pytest.raises(AuthenticationError, match="disallowed JWT algorithm"):
        verifier.verify_token(forged_hs256)

    # 3. Forged alg=none unsigned token is rejected
    forged_none = jwt.encode(
        {"iss": idp.issuer, "sub": "attacker", "aud": idp.default_audience, "exp": 9999999999, "iat": 1},
        "",
        algorithm="none",
        headers={"kid": idp.active_key.kid},
    )
    with pytest.raises(AuthenticationError, match="disallowed JWT algorithm"):
        verifier.verify_token(forged_none)


def test_rejects_wrong_audience_expired_token_missing_scopes_and_revoked_jti() -> None:
    rev_store = InMemoryRevocationStore()
    idp = LocalSecurityTokenService("https://tenant.auth0.com/", "https://api.platform.internal")
    verifier = ZeroTrustVerifier(
        issuers=[IssuerConfig(issuer=idp.issuer, allowed_audiences=(idp.default_audience,))],
        revocation_store=rev_store,
    )
    verifier.bind_local_jwks_provider(idp.issuer, idp.jwks)

    wrong_aud = idp.issue_token(subject="u1", audience="https://other.api")
    with pytest.raises(AuthenticationError, match="audience"):
        verifier.verify_token(wrong_aud)

    expired = idp.issue_token(subject="u1", ttl_seconds=600, now_ts=1_700_000_000)
    with pytest.raises(AuthenticationError, match="expired"):
        verifier.verify_token(expired, now_ts=1_700_001_000)

    valid = idp.issue_token(subject="u1", scopes=["datasets:read"], permissions=["p:read"])
    with pytest.raises(AuthorizationError, match="Missing required OAuth2 scopes"):
        verifier.verify_token(valid, required_scopes=["datasets:read", "warehouse:write"])

    claims = verifier.verify_token(valid)
    rev_store.revoke_jti(claims.jti, reason="compromised_session")
    with pytest.raises(TokenRevokedError, match="compromised_session"):
        verifier.verify_token(valid)
