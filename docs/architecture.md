# Architecture

## Design goals

Public Secure Auth Lab is intentionally a modular monolith. One deployable FastAPI service owns the authentication protocol and one relational database owns session state. That keeps the security properties visible without introducing distributed-system complexity that would obscure the example.

The main goals are:

- short-lived and narrowly validated access tokens;
- revocable, rotating refresh sessions;
- no raw password, refresh, CSRF, verification, or reset secret in the database;
- single-use state transitions that remain safe under concurrent requests;
- explicit differences between development and production posture; and
- tests that describe security behavior, including failure cases.

## Components

```mermaid
flowchart TB
    subgraph Client["Client trust boundary"]
        UI["Browser / API client"]
        MEM["Access token and CSRF secret in client memory"]
        COOKIE["HttpOnly refresh cookie"]
        UI --- MEM
        UI --- COOKIE
    end

    subgraph Service["Application trust boundary"]
        ROUTES["FastAPI routes and validation"]
        AUTH["Authentication/session service"]
        CRYPTO["Argon2id, CSPRNG, SHA-256, JWT validation"]
        CONFIG["Fail-closed production configuration"]
        LIMIT["Login failure limiter"]
        ROUTES --> AUTH
        AUTH --> CRYPTO
        CONFIG --> ROUTES
        LIMIT --> ROUTES
    end

    subgraph Data["Data trust boundary"]
        USERS["users"]
        SESSIONS["refresh_sessions"]
        OTT["one_time_tokens"]
    end

    UI -->|"HTTPS JSON + Authorization header"| ROUTES
    COOKIE -->|"Cookie on /auth only"| ROUTES
    AUTH --> USERS
    AUTH --> SESSIONS
    AUTH --> OTT
```

## Credential types

| Credential | Representation | Lifetime | Storage |
|---|---|---:|---|
| Password | User-selected secret | Until changed | Argon2id hash in `users` |
| Access token | Signed JWT | 15 minutes by default | Client memory; not persisted server-side |
| Refresh token | CSPRNG opaque value | 30 days by default, single use | HttpOnly cookie; SHA-256 digest in `refresh_sessions` |
| Refresh CSRF secret | Independent CSPRNG opaque value | Same as its refresh record | Client-readable state; SHA-256 digest in `refresh_sessions` |
| Verification token | CSPRNG opaque value | 24 hours by default, single use | Delivered out of band; digest in `one_time_tokens` |
| Reset token | CSPRNG opaque value | 30 minutes by default, single use | Delivered out of band; digest in `one_time_tokens` |

SHA-256 is used only for high-entropy random tokens, not for passwords. It enables deterministic lookup without retaining the bearer secret. Passwords require a slow, memory-hard algorithm and therefore use Argon2id.

## Refresh-session state machine

```mermaid
stateDiagram-v2
    [*] --> Active: successful login
    Active --> Consumed: valid refresh + CSRF
    Consumed --> Active: replacement in same family
    Active --> Revoked: logout
    Active --> Revoked: password reset / account disabled
    Consumed --> FamilyRevoked: consumed token replayed
    Active --> Expired: TTL reached
    FamilyRevoked --> [*]
    Revoked --> [*]
    Expired --> [*]
```

Rotation first claims the active record with a conditional database update. Only one concurrent request can change a record whose `revoked_at` remains null. A later request carrying the same token sees a consumed record and triggers revocation of every still-active replacement in that family.

## Request boundaries

Pydantic schemas validate all external input. Route functions handle HTTP concerns; service functions own token and session transitions; SQLAlchemy models describe persistent state; cryptographic helpers remain in a small core module. This separation makes security-sensitive behavior testable without hiding it behind a large framework abstraction.

## Deployment shape

The local Compose stack provides FastAPI plus PostgreSQL. A serious deployment would place the API behind a TLS-terminating load balancer or reverse proxy and would add:

- a managed PostgreSQL service with encrypted backups;
- a secrets manager and key-rotation procedure;
- Redis or gateway-enforced distributed limits;
- transactional email for verification and recovery;
- centralized structured logs, metrics, and security alerts;
- scheduled cleanup for expired sessions and one-time tokens; and
- software-composition analysis and image scanning.

The production settings validator prevents several unsafe local conveniences from being carried into that environment.
