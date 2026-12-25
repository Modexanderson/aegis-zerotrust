"""Multi-Issuer JWKS Resolver & Zero Trust JWT Verifier (Auth0, Entra ID, Internal STS)."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import jwt
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from aegis_zt.crypto import compute_jwk_thumbprint
from aegis_zt.models import (
    ActorClaim,
    AuthenticationError,
    AuthorizationError,
    ConfirmationClaim,
    DeviceAttestationError,
    IssuerConfig,
    PrincipalClaims,
    TokenRevokedError,
    TokenType,
)
from aegis_zt.revocation import RevocationStore

_ASYMMETRIC_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"})

JWKSLoader = Callable[[str], dict[str, Any]]


class JWKSCache:
    """Thread-safe JWKS cache with TTL and cooldown-guarded `kid`-miss rotation refresh.

    Prevents JWKS endpoint stampedes during key rotation or attacker-forged random `kid` floods.
    """

    def __init__(
        self,
        *,
        ttl_seconds: int = 300,
        min_refresh_interval_seconds: float = 5.0,
        loader: JWKSLoader | None = None,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._min_refresh_interval = min_refresh_interval_seconds
        self._loader = loader or self._default_http_loader
        self._lock = threading.RLock()
        self._entries: dict[str, tuple[float, float, dict[str, Any]]] = {}
        # issuer -> (expires_at_monotonic, last_refresh_monotonic, {kid: public_key})

    @staticmethod
    def _default_http_loader(jwks_uri: str) -> dict[str, Any]:
        with httpx.Client(timeout=3.0) as client:
            resp = client.get(jwks_uri)
            resp.raise_for_status()
            return resp.json()

    @staticmethod
    def _parse_jwks(jwks_doc: dict[str, Any]) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        for jwk_item in jwks_doc.get("keys", []):
            kid = jwk_item.get("kid")
            kty = jwk_item.get("kty")
            if not kid or not kty:
                continue
            raw_json = json.dumps(jwk_item)
            if kty == "RSA":
                parsed[kid] = RSAAlgorithm.from_jwk(raw_json)
            elif kty == "EC":
                parsed[kid] = ECAlgorithm.from_jwk(raw_json)
        return parsed

    def register_static_jwks(self, issuer: str, jwks_doc: dict[str, Any]) -> None:
        now = time.monotonic()
        with self._lock:
            self._entries[issuer] = (now + self._ttl_seconds, now, self._parse_jwks(jwks_doc))

    def resolve_key(
        self,
        *,
        issuer: str,
        kid: str,
        jwks_uri: str | None = None,
        dynamic_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> Any:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(issuer)
            if entry is not None:
                expires_at, _, key_map = entry
                if now < expires_at and kid in key_map:
                    return key_map[kid]

            # Cache expired or `kid` miss (potential IdP key rotation). Check anti-DoS cooldown:
            if entry is not None:
                _, last_refresh, key_map = entry
                if (now - last_refresh) < self._min_refresh_interval and dynamic_provider is None:
                    if kid in key_map:
                        return key_map[kid]
                    raise AuthenticationError(f"Signing key {kid!r} not found in cached JWKS for {issuer}")

            if dynamic_provider is not None:
                jwks_doc = dynamic_provider()
            elif jwks_uri:
                jwks_doc = self._loader(jwks_uri)
            else:
                raise AuthenticationError(f"No JWKS source configured for issuer {issuer!r}")

            key_map = self._parse_jwks(jwks_doc)
            self._entries[issuer] = (now + self._ttl_seconds, now, key_map)
            if kid not in key_map:
                raise AuthenticationError(f"Unknown signing key kid={kid!r} for issuer {issuer!r}")
            return key_map[kid]


class ZeroTrustVerifier:
    """Central multi-issuer JWT verification, revocation check, and authorization policy engine."""

    def __init__(
        self,
        issuers: list[IssuerConfig],
        *,
        jwks_cache: JWKSCache | None = None,
        revocation_store: RevocationStore | None = None,
        max_actor_depth: int = 3,
    ) -> None:
        for cfg in issuers:
            disallowed = set(cfg.allowed_algorithms) - _ASYMMETRIC_ALGORITHMS
            if disallowed:
                raise ValueError(f"Zero Trust policy forbids symmetric/none JWT algorithms: {sorted(disallowed)}")
        self._issuers: dict[str, IssuerConfig] = {cfg.issuer: cfg for cfg in issuers}
        self._dynamic_jwks: dict[str, Callable[[], dict[str, Any]]] = {}
        self.jwks_cache = jwks_cache or JWKSCache()
        self.revocation_store = revocation_store
        self.max_actor_depth = max_actor_depth

    def bind_local_jwks_provider(self, issuer: str, provider: Callable[[], dict[str, Any]]) -> None:
        self._dynamic_jwks[issuer] = provider

    def verify_token(
        self,
        token: str,
        *,
        required_scopes: set[str] | list[str] | None = None,
        required_permissions: set[str] | list[str] | None = None,
        expected_jwk_for_pop: dict[str, Any] | None = None,
        allow_delegated: bool = True,
        now_ts: int | None = None,
    ) -> PrincipalClaims:
        if not token or token.count(".") != 2:
            raise AuthenticationError("Malformed bearer token")

        try:
            unverified_header = jwt.get_unverified_header(token)
            unverified_claims = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"Unable to parse JWT envelope: {exc}") from exc

        alg = unverified_header.get("alg", "")
        kid = unverified_header.get("kid", "")
        iss = unverified_claims.get("iss", "")

        if alg not in _ASYMMETRIC_ALGORITHMS:
            raise AuthenticationError(f"Rejected disallowed JWT algorithm: {alg!r}")
        if not kid:
            raise AuthenticationError("JWT header missing required 'kid' key identifier")

        issuer_cfg = self._issuers.get(iss)
        if issuer_cfg is None:
            raise AuthenticationError(f"Untrusted token issuer: {iss!r}")
        if alg not in issuer_cfg.allowed_algorithms:
            raise AuthenticationError(f"Algorithm {alg!r} not permitted for issuer {iss!r}")

        pub_key = self.jwks_cache.resolve_key(
            issuer=iss,
            kid=kid,
            jwks_uri=issuer_cfg.jwks_uri,
            dynamic_provider=self._dynamic_jwks.get(iss),
        )

        decode_options: dict[str, Any] = {
            "require": ["exp", "iat", "iss", "sub", "aud"],
            "verify_signature": True,
            "verify_exp": now_ts is None,
            "verify_nbf": now_ts is None,
            "verify_aud": True,
            "verify_iss": True,
        }

        try:
            verified = jwt.decode(
                token,
                pub_key,
                algorithms=list(issuer_cfg.allowed_algorithms),
                audience=list(issuer_cfg.allowed_audiences),
                issuer=issuer_cfg.issuer,
                leeway=issuer_cfg.clock_skew_seconds,
                options=decode_options,
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("Access token has expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError("Token audience rejected by resource server") from exc
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"Cryptographic JWT validation failed: {exc}") from exc

        if now_ts is not None:
            if now_ts >= int(verified["exp"]) + issuer_cfg.clock_skew_seconds:
                raise AuthenticationError("Access token has expired")
            nbf = verified.get("nbf")
            if nbf is not None and now_ts + issuer_cfg.clock_skew_seconds < int(nbf):
                raise AuthenticationError("Access token is not yet valid (nbf)")

        principal = self._normalize_claims(verified, issuer_cfg)

        # Enforce delegation constraints
        if principal.is_delegated and not allow_delegated:
            raise AuthorizationError("Delegated job/actor tokens are not permitted on this endpoint")
        if principal.act and principal.act.chain_depth() > self.max_actor_depth:
            raise AuthorizationError(
                f"Delegation actor chain depth {principal.act.chain_depth()} exceeds max {self.max_actor_depth}"
            )

        # Enforce Proof-of-Possession / JWK thumbprint confirmation (`cnf.jkt`) when bound
        if principal.cnf and principal.cnf.jkt:
            if expected_jwk_for_pop is None:
                raise DeviceAttestationError("Proof-of-possession bound token missing presented device JWK")
            presented_jkt = compute_jwk_thumbprint(expected_jwk_for_pop)
            if presented_jkt != principal.cnf.jkt:
                raise DeviceAttestationError("Presented device proof key does not match token cnf.jkt binding")

        # Real-time Zero Trust revocation plane check (jti, grant_id, and subject revocation)
        if self.revocation_store is not None:
            reason = self.revocation_store.check_revoked(
                jti=principal.jti,
                subject=principal.sub,
                issued_at=principal.iat,
                grant_id=principal.grant_id,
            )
            if reason is not None:
                raise TokenRevokedError(f"Principal token revoked: {reason}")

        # Enforce fine-grained scopes and RBAC permissions
        if required_scopes and not principal.has_scopes(required_scopes):
            missing = sorted(set(required_scopes) - set(principal.scopes))
            raise AuthorizationError(f"Missing required OAuth2 scopes: {missing}")

        if required_permissions and not principal.has_permissions(required_permissions):
            missing = sorted(set(required_permissions) - set(principal.permissions))
            raise AuthorizationError(f"Missing required RBAC permissions: {missing}")

        return principal

    @staticmethod
    def _normalize_claims(claims: dict[str, Any], cfg: IssuerConfig) -> PrincipalClaims:
        raw_aud = claims["aud"]
        aud_list = [raw_aud] if isinstance(raw_aud, str) else list(raw_aud)

        scope_str = claims.get("scope", "") or claims.get("scp", "")
        if isinstance(scope_str, list):
            scopes = frozenset(str(s) for s in scope_str if s)
        else:
            scopes = frozenset(s for s in str(scope_str).split() if s)

        raw_perms = claims.get(cfg.permissions_claim) or claims.get("roles") or []
        permissions = frozenset(str(p) for p in raw_perms) if isinstance(raw_perms, list) else frozenset()

        raw_roles = claims.get(cfg.roles_claim) or []
        roles = frozenset(str(r) for r in raw_roles) if isinstance(raw_roles, list) else frozenset()

        raw_token_type = claims.get("https://aegis.zt/token_type")
        if raw_token_type in {t.value for t in TokenType}:
            token_type = TokenType(raw_token_type)
        elif claims.get("act") is not None:
            token_type = TokenType.DELEGATED_JOB
        elif claims.get("gty") == "client-credentials" or str(claims["sub"]).endswith("@clients"):
            token_type = TokenType.M2M_CLIENT
        else:
            token_type = TokenType.USER_ACCESS

        act_claim = ActorClaim.model_validate(claims["act"]) if isinstance(claims.get("act"), dict) else None
        cnf_claim = ConfirmationClaim.model_validate(claims["cnf"]) if isinstance(claims.get("cnf"), dict) else None

        tenant_id = (
            claims.get(cfg.tenant_claim)
            or claims.get("tid")  # Microsoft Entra ID tenant claim compatibility
            or claims.get("org_id")  # Auth0 Organizations claim compatibility
        )

        return PrincipalClaims(
            iss=str(claims["iss"]),
            sub=str(claims["sub"]),
            aud=aud_list,
            exp=int(claims["exp"]),
            iat=int(claims["iat"]),
            nbf=int(claims["nbf"]) if claims.get("nbf") is not None else None,
            jti=str(claims.get("jti") or f"synthetic-{claims['sub']}-{claims['iat']}"),
            azp=claims.get("azp"),
            client_id=claims.get("client_id") or claims.get("azp"),
            tenant_id=str(tenant_id) if tenant_id else None,
            token_type=token_type,
            scopes=scopes,
            permissions=permissions,
            roles=roles,
            act=act_claim,
            cnf=cnf_claim,
            grant_id=claims.get("grant_id"),
            device_id=claims.get("device_id"),
            raw_claims=claims,
        )
