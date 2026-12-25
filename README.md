# aegis-zerotrust

**Enterprise Zero Trust Security Architecture & Python SDK for Distributed Microservices** — Auth0 + Microsoft Entra ID OIDC verification, **RFC 8693 Delegated Token Exchange** for long-running (20h+) background jobs, M2M & Proof-of-Possession unattended device identity, SHA-256 hash-chained **CQRS/Event-Sourcing** audit ledger, FastAPI & Flask middleware, and **Auth0 + AWS EKS Terraform** modules.

[![CI & Security Validation](https://github.com/Modexanderson/aegis-zerotrust/actions/workflows/ci.yml/badge.svg)](https://github.com/Modexanderson/aegis-zerotrust/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Terraform 1.6+](https://img.shields.io/badge/terraform-Auth0%20%2B%20AWS%20EKS-7B42BC.svg)](./terraform)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)

---

## Why `aegis-zerotrust` Exists

Retrofitting Zero Trust onto an existing high-throughput distributed microservices platform (FastAPI + legacy Flask services, asynchronous workers, unattended field devices, Redis, RabbitMQ, DynamoDB) fails when teams rely on naive long-lived bearer JWTs or brittle perimeter assumptions.

`aegis-zerotrust` provides both a **production-ready reusable Python security library (`aegis_zt`)** and a **complete reference architecture (`services/`, `terraform/`, `deploy/k8s/`)** solving five hard distributed-identity problems:

1. **20-Hour Background Jobs vs. 10-Minute User Access Tokens (RFC 8693 Delegation):**
   Users authenticate with short-lived (10-minute) Auth0/Entra JWTs. Workers **never** cache or extend user tokens. Instead, job submission mints an immutable, strictly scope-attenuated `ExecutionGrant`. At each checkpoint over a 20-hour run, the worker authenticates with its M2M workload identity and performs **RFC 8693 Token Exchange** for a 5-minute Stage JWT carrying `sub = user` and `act = {"sub": worker}` — re-evaluating revocation and live permissions at every stage.
2. **Sub-Millisecond Multi-IdP Verification & Anti-Stampede JWKS Rotation:**
   Simultaneously validates Auth0, Microsoft Entra ID (enterprise federation), and Internal STS `RS256`/`ES256` tokens while hard-blocking `alg: none` and `HS256` key-confusion attacks.
3. **Unattended Edge/IoT Device Attestation & Zero-Downtime Key Rotation:**
   Binds short-lived device tokens to hardware asymmetric keys via **RFC 7800 / RFC 7638 `cnf.jkt` JWK SHA-256 thumbprints** with overlapping rotation grace windows.
4. **Real-Time Revocation Plane (Redis + RabbitMQ Fan-Out) & CQRS Security Ledger:**
   Revoking a user's role or grant mid-job updates Redis (`<1ms` pipelined check) and broadcasts a `RevocationSignal` across RabbitMQ to halt in-flight workers, while recording every command in a **SHA-256 hash-chained Event Store** projected into live CQRS read models.
5. **Zero-Downtime Phased Migration (`SHADOW_AUDIT` -> `DUAL_ACCEPT` -> `STRICT_ZERO_TRUST`):**
   Drop-in guards for **both FastAPI and Flask** (`X-Auth-Latency-Ms` instrumented) let legacy services adopt Zero Trust incrementally without breaking existing consumers.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Clients["External & Edge Callers"]
        SPA["Web / Mobile Apps<br/>(OIDC PKCE, 10m JWT)"]
        Entra["Enterprise SSO<br/>(Microsoft Entra ID Federation)"]
        Device["Unattended Devices<br/>(ECDSA Key + cnf.jkt PoP)"]
    end

    subgraph IdP["Identity & Token Plane"]
        Auth0["Auth0 Tenant<br/>(RS256 JWKS, RBAC, Actions)"]
        STS["Internal Zero Trust STS<br/>(RFC 8693 Token Exchange)"]
    end

    subgraph EKS["AWS EKS Cluster (Default-Deny NetworkPolicy + IRSA)"]
        GW["FastAPI Gateway & APIs<br/>(FastAPIZeroTrust)"]
        Legacy["Legacy Billing Service<br/>(FlaskZeroTrust Dual-Accept)"]
        Worker["20h Async Batch Worker<br/>(M2M Workload Identity)"]
    end

    subgraph State["Revocation & CQRS Event Plane"]
        Redis[("Redis Revocation Plane<br/>(jti / grant / subject)")]
        RMQ[["RabbitMQ Fanout Exchange<br/>(aegis.security.revocations)"]]
        DDB[("DynamoDB Event Store<br/>(SHA-256 Hash-Chained CQRS)")]
    end

    Entra -->|"OIDC Federation"| Auth0
    SPA -->|"10m Bearer JWT"| GW
    Device -->|"Bearer + X-Device-Public-JWK"| GW
    GW -->|"1. Create Attenuated ExecutionGrant"| STS
    Worker -->|"2. M2M Token + Grant ID"| STS
    STS -->|"3. 5m Stage JWT - sub=user, act=worker"| Worker
    Worker -->|"4. Stage JWT"| GW
    Worker -->|"4. Stage JWT"| Legacy
    GW <-->|"Pipelined Check under 1ms"| Redis
    STS <-->|"Check and Append Events"| DDB
    STS -->|"Publish RevocationSignal"| RMQ
    RMQ -->|"Immediate Mid-Job Abort"| Worker
```

### Solving the 20-Hour Background Job vs. 10-Minute JWT Problem

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant API as FastAPI Job API
    participant STS as Zero Trust STS & Grant Engine
    participant Redis as Redis / RabbitMQ Revocation
    participant Worker as EKS Async Worker (M2M)
    participant Data as Downstream Microservice

    User->>API: POST /v1/jobs/grants (10m User JWT: jobs:submit, datasets:read, billing:admin)
    API->>STS: Verify RS256 JWT + Attenuate Scopes (strip billing:admin)
    STS-->>API: ExecutionGrant (ttl=20h, scopes=[datasets:read], worker=worker-pool)
    Note over User: t + 10m: Original User JWT EXPIRES (never stored)

    loop Every Stage / Checkpoint across 20 Hours
        Worker->>STS: POST /v1/sts/token-exchange (5m Worker M2M JWT + grant_id)
        STS->>Redis: Check grant_id & user subject revocation + live permissions
        alt Principal & Grant Active
            STS-->>Worker: 5m Stage JWT (sub=user, act={sub: worker}, scopes=[datasets:read])
            Worker->>Data: GET /v1/datasets/lake-2026 (Stage JWT)
            Data->>Redis: Verify RS256 + cnf/act + revocation (<1ms)
            Data-->>Worker: 200 OK
        else User Permission Revoked at Hour 10
            Redis-->>Worker: RabbitMQ Fanout Abort Signal
            STS-->>Worker: 401 token_revoked (Stage Mint Denied — Job Halted Safely)
        end
    end
```

---

## API Consumer & Authentication Matrix

| Consumer Type | Protocol / Flow | Token TTL | Binding & Least-Privilege Mechanism | Revocation Strategy |
|---|---|---|---|---|
| **Interactive Web / Mobile Users** | Auth0 OIDC Auth Code + PKCE (federated with Entra ID) | **10 min** (`600s`) | Audience-scoped `RS256` JWT + rotating refresh tokens | Subject cutoff timestamp in Redis + session termination |
| **Service-to-Service (M2M)** | OAuth 2.0 `client_credentials` + `M2MServiceAuthorizer` | **5 min** (`300s`) | Explicit `(caller_client_id -> target_service, scope)` allow-graph | Client grant revocation + `jti` blocklist |
| **Long-Running Jobs (20h+)** | **RFC 8693 Token Exchange** + `ExecutionGrant` | **5 min** per stage | Strict scope attenuation (`grant ⊆ user`), `act` claim attribution | Grant ID + Subject cascade revocation + RabbitMQ worker kill-switch |
| **Unattended Edge / IoT Devices** | Attested Device Token (`cnf.jkt` Proof-of-Possession) | **10 min** (`600s`) | RFC 7638 SHA-256 JWK thumbprint bound to hardware ECDSA key | Device registry revocation + overlapping key-rotation grace window |
| **EKS Pod -> AWS Infra** | AWS EKS **IRSA** (`AssumeRoleWithWebIdentity`) | **15–60 min** | Kubernetes `ServiceAccount` OIDC condition; zero static AWS keys | IAM role policy update |

---

## Quickstart & CLI Demonstration

### Installation

```bash
git clone https://github.com/Modexanderson/aegis-zerotrust.git
cd aegis-zerotrust
pip install -e ".[dev]"
```

### 1. Run the 20-Hour Background Job & Mid-Flight Revocation Simulation

```bash
aegis-zt simulate-20h-job
```

Simulates an Auth0 user (`10m` JWT holding `billing:admin`) submitting a `20h` analytical pipeline:
- Automatically strips `billing:admin` via scope attenuation when creating the `ExecutionGrant`.
- Advances through Hours `1`, `4`, and `7` after the user's `10m` JWT has expired by exchanging the worker's M2M token for `5m` RFC 8693 Stage JWTs (`act={"sub": "client-eks-worker-pool@clients"}`).
- Simulates an enterprise offboarding / permission revocation at **Hour 10**, proving that **Hour 12** stage exchange is blocked (`token_revoked`), fan-out signals fire, and the **SHA-256 CQRS event ledger** passes cryptographic integrity verification.

### 2. Run Cryptographic & Policy Latency Benchmarks

```bash
aegis-zt benchmark --iterations 2000
```

Measured single-core Python 3.11 latency (2048-bit `RS256`, cached JWKS, revocation check, RBAC, and SHA-256 event hashing):

| Operation | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |
|---|---:|---:|---:|---:|
| **RS256 JWT Verify + Cached JWKS + Revocation + RBAC** | `0.107` | `0.186` | `0.236` | `0.111` |
| **RFC 8693 Stage Token Exchange + RS256 Sign + CQRS Hash** | `0.779` | `1.018` | `1.436` | `0.780` |

---

## Reusable Python Integration (FastAPI & Flask)

### FastAPI Microservice (`FastAPIZeroTrust`)

```python
from fastapi import Depends, FastAPI
from aegis_zt import IssuerConfig, MigrationMode, PrincipalClaims, ZeroTrustVerifier
from aegis_zt.fastapi_ext import FastAPIZeroTrust

verifier = ZeroTrustVerifier(
    issuers=[
        IssuerConfig(
            issuer="https://enterprise-zt.ca.auth0.com/",
            jwks_uri="https://enterprise-zt.ca.auth0.com/.well-known/jwks.json",
            allowed_audiences=("https://api.platform.internal",),
        ),
    ]
)
zt = FastAPIZeroTrust(verifier, migration_mode=MigrationMode.STRICT_ZERO_TRUST)

app = FastAPI()

@app.get("/v1/datasets/{dataset_id}")
async def get_dataset(
    dataset_id: str,
    principal: PrincipalClaims = Depends(
        zt.require_principal(scopes=["datasets:read"], allow_delegated=True)
    ),
):
    return {
        "dataset_id": dataset_id,
        "user": principal.sub,
        "worker_actor": principal.act.sub if principal.act else None,
    }
```

### Legacy Flask Microservice (`FlaskZeroTrust` Phased Migration)

```python
from flask import Flask, g, jsonify
from aegis_zt import MigrationMode
from aegis_zt.flask_ext import FlaskZeroTrust

app = Flask(__name__)
zt = FlaskZeroTrust(
    verifier,
    app=app,
    migration_mode=MigrationMode.DUAL_ACCEPT,  # Phase 2 Strangler-Fig dual compatibility
    legacy_gateway_secret="transitional-hmac-bridge",
)

@app.post("/legacy/warehouse/commit")
@zt.require_auth(scopes=["warehouse:write"], allow_delegated=True)
def commit_batch():
    return jsonify({"subject": g.principal.sub, "grant_id": g.principal.grant_id})
```

---

## Repository Structure

```text
aegis-zerotrust/
├── src/aegis_zt/
│   ├── models.py          # Normalized JWT claims contract, RFC 8693 act, RFC 7800 cnf, ExecutionGrant
│   ├── crypto.py          # RSA/ECDSA key management, RFC 7638 JWK thumbprints, Local STS Authority
│   ├── jwks.py            # Multi-IdP JWKS cache (anti-stampede rotation) + RS256/ES256 verifier
│   ├── delegation.py      # 20h job ExecutionGrant coordinator & RFC 8693 stage token exchange
│   ├── m2m.py             # Unattended device PoP attestation, overlapping key rotation, M2M graph
│   ├── revocation.py      # Sub-ms Redis pipelined revocation store & RabbitMQ fan-out event bus
│   ├── cqrs.py            # SHA-256 hash-chained SecurityEventStore & real-time CQRS read models
│   ├── fastapi_ext.py     # Reusable FastAPI Zero Trust guard + X-Auth-Latency-Ms telemetry
│   ├── flask_ext.py       # Reusable Flask Zero Trust decorator for legacy microservice migration
│   └── cli.py             # `aegis-zt` 20h job simulator & p50/p95/p99 latency benchmarker
├── services/              # Reference distributed FastAPI Gateway + migrated Legacy Flask service
├── terraform/             # Modular IaC for Auth0 (OIDC, M2M, Entra WAAD, Actions) & AWS EKS (IRSA, KMS, DynamoDB)
├── deploy/k8s/            # EKS default-deny NetworkPolicies, IRSA ServiceAccount, hardened Deployment
├── docs/                  # Complete Phase 1 Zero Trust Architecture & Phased Migration Specification
└── tests/                 # End-to-end cryptographic, delegation, revocation, CQRS, & FastAPI/Flask tests
```

See [docs/PHASE1_ARCHITECTURE_SPEC.md](./docs/PHASE1_ARCHITECTURE_SPEC.md) for the complete JWT contract specification, Auth0/Terraform rollout blueprint, and 3-phase zero-downtime migration roadmap.

## License

MIT © [Mordecai Shekwogaza](https://github.com/Modexanderson)
