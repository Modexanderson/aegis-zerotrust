# Phase 1 — Zero Trust Architecture, JWT Contract & Migration Specification

## 1. Security Objectives & Design Invariants

1. **Never Trust Network Location:** Every North-South (client-to-gateway) and East-West (service-to-service, worker-to-service) call carries cryptographically verifiable identity (`RS256` / `ES256` JWT) enforced alongside Kubernetes default-deny `NetworkPolicy`.
2. **Short-Lived Credentials Only:** Interactive access tokens expire in **10 minutes (`600s`)**; M2M and delegated background job stage tokens expire in **5 minutes (`300s`)**. No static AWS keys exist inside EKS pods (enforced via **AWS IAM Roles for Service Accounts — IRSA**).
3. **Monotonic Scope Attenuation:** Every downstream delegation hop (`User -> ExecutionGrant -> Worker Stage JWT`) enforces `scopes_child ⊆ scopes_parent`. Privilege escalation across asynchronous queues is structurally impossible.
4. **Tamper-Evident Auditability (CQRS + Event Sourcing):** Every grant creation, token exchange, device key rotation, and revocation appends an immutable SHA-256 hash-chained `SecurityEvent` to DynamoDB and updates in-memory/materialized read projections.

---

## 2. Standardized JWT Claims Contract

All resource servers normalize Auth0, federated Microsoft Entra ID, and Internal STS tokens into `PrincipalClaims`:

```json
{
  "iss": "https://sts.zerotrust.internal/",
  "sub": "auth0|user-elena-772",
  "aud": ["https://api.platform.internal"],
  "iat": 1760014400,
  "nbf": 1760014400,
  "exp": 1760014700,
  "jti": "8a8f7c54-2b7a-4b4e-9d1f-19e2e20c4c10",
  "azp": "client-eks-worker-pool",
  "scope": "datasets:read warehouse:write",
  "permissions": ["datasets:export"],
  "https://aegis.zt/tenant_id": "org-enterprise-ca",
  "https://aegis.zt/roles": ["data_engineer"],
  "https://aegis.zt/token_type": "delegated_job",
  "grant_id": "grant-9f12c480a71b4e10",
  "act": {
    "sub": "client-eks-worker-pool@clients",
    "client_id": "client-eks-worker-pool"
  }
}
```

For **unattended devices**, tokens additionally carry an RFC 7800 confirmation claim binding the token to the device's asymmetric hardware key:

```json
{
  "sub": "device:edge-sensor-ca-042",
  "https://aegis.zt/token_type": "device_attested",
  "device_id": "edge-sensor-ca-042",
  "cnf": {
    "jkt": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
  }
}
```

---

## 3. Phased Strangler-Fig Migration Roadmap (Zero Downtime)

| Phase | Mode Flag | Traffic & Verification Behavior | Rollback & Exit Criteria |
|---|---|---|---|
| **Phase A — Shadow Audit** | `SHADOW_AUDIT` | FastAPI & Flask services deploy `aegis_zt` middleware, resolve Auth0 JWKS, measure `X-Auth-Latency-Ms`, and emit `shadow_warn` events on missing/invalid tokens **without blocking legacy traffic**. | Zero user impact. Exit when `shadow_warn < 0.01%` across all active routes for 7 days. |
| **Phase B — Dual Accept** | `DUAL_ACCEPT` | API Gateway upgrades external cookies/API keys into JWTs; internal services accept **either** a verified Zero Trust JWT **or** a gateway-signed transitional `X-Legacy-Gateway-Token` while background workers migrate to RFC 8693 `ExecutionGrant` exchange. | Instant toggle back to `SHADOW_AUDIT` via env/ConfigMap. Exit when legacy shim traffic hits `0`. |
| **Phase C — Strict Zero Trust** | `STRICT_ZERO_TRUST` | Legacy header shims disabled; EKS default-deny `NetworkPolicy` enforced; all M2M edges restricted to `M2MServiceAuthorizer` allowlist; unattended devices require `cnf.jkt` key proof. | Full Zero Trust posture achieved with `<0.5ms` p99 in-process verification overhead. |
