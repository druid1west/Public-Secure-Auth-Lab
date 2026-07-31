# Public Secure Auth Lab

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.116%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![CI](https://github.com/druid1west/Public-Secure-Auth-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/druid1west/Public-Secure-Auth-Lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> A small, security-focused authentication backend that shows the engineering decisions behind login—not just a collection of endpoints.

Public Secure Auth Lab is a portfolio reference implementation built with FastAPI, SQLAlchemy, Alembic, and PostgreSQL. It demonstrates registration, verified email ownership, short-lived access tokens, server-tracked refresh sessions, refresh-token rotation and reuse detection, CSRF protection, logout revocation, and password recovery.

The project deliberately stays narrow. There is no unrelated product code, user interface, payment system, or copied production application. The aim is to make the authentication design easy to inspect, run, test, and discuss.

## Why this project exists

Authentication demos often stop after issuing a JWT. Real systems have to answer harder questions:

- Where is the long-lived credential stored?
- What happens if a refresh token is stolen and replayed?
- Can logout actually invalidate the session?
- How is a cookie-authenticated refresh request protected from CSRF?
- Are verification and reset tokens useful after a database leak?
- Does production refuse to start with unsafe development settings?

This lab turns those questions into code and tests. It is intended to demonstrate backend engineering and security reasoning for senior network, infrastructure, NOC, data-centre, and platform-focused roles with application responsibilities.

## Security model at a glance

```mermaid
flowchart LR
    C["Browser or API client"]
    A["FastAPI authentication service"]
    P["PostgreSQL"]

    C -->|"Bearer access token · 15 min"| A
    C -->|"HttpOnly refresh cookie + CSRF header"| A
    A -->|"Argon2id password verification"| A
    A -->|"Hashed refresh, CSRF, and one-time tokens"| P
    A -->|"Rotate refresh token on every use"| C
    P -->|"Session family and revocation state"| A
```

The access token is a short-lived signed JWT sent in the `Authorization` header. The longer-lived refresh credential is an opaque, high-entropy token held in an HttpOnly cookie and represented only by its SHA-256 digest in the database. Refresh requests also require a separate CSRF secret supplied in a header.

Every successful refresh consumes the old record and creates a replacement in the same session family. Reuse of an already-consumed refresh token revokes the remaining family. Password changes revoke every active refresh session for the user.

## Included controls

| Area | Implementation |
|---|---|
| Password storage | Argon2id through `pwdlib`; transparent rehash support |
| Login enumeration | Same outward error and a dummy password verification for unknown users |
| Brute-force resistance | Per-process failure limiter keyed by a digest of email and client address |
| Email ownership | Expiring, single-use verification token; only a token digest is stored |
| Access authorization | Signed JWT with `sub`, role, type, unique ID, issued/not-before/expiry, issuer, and audience claims |
| Refresh sessions | Opaque random token, HttpOnly cookie, database-backed revocation, rotation on every use |
| Replay response | Atomic consume operation and refresh-family revocation when reuse is detected |
| CSRF | Independent double-submit-style secret bound to the server-side refresh record |
| Password recovery | Non-enumerating request response, expiring single-use token, and global session revocation |
| Browser hardening | No-store auth responses, HSTS in production, CSP, frame denial, MIME sniffing protection, and referrer policy |
| Configuration safety | Production refuses development secrets, insecure cookies, exposed test tokens, or automatic schema creation |
| Database lifecycle | Versioned Alembic migration plus foreign keys and targeted indexes |

See [Threat model](docs/threat-model.md) for the trust boundaries, mitigations, and intentional limitations.

## Authentication flows

### Registration and verification

1. `POST /auth/register` validates the address and password, hashes the password, and creates an unverified account.
2. A cryptographically random verification token is returned only when the explicit development flag is enabled. A deployed service would deliver it through an email provider.
3. `POST /auth/verify-email` atomically consumes that token.
4. Login is denied until verification succeeds.

### Login and refresh rotation

1. `POST /auth/login` verifies the password and account state.
2. The API returns a 15-minute access token and CSRF token; it also sets the opaque refresh token as an HttpOnly cookie.
3. `POST /auth/refresh` requires the cookie and matching `X-CSRF-Token` header.
4. The current refresh record is atomically revoked and replaced.
5. Presenting the consumed token again is treated as probable theft: the active session family is revoked.

### Logout and password reset

- `POST /auth/logout` validates the CSRF secret, revokes the refresh family, and clears the cookie.
- Password-reset requests always return the same public response whether an account exists or not.
- A successful password change consumes the reset token and revokes every active session for that user.

## API surface

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness check |
| `POST` | `/auth/register` | Create an unverified account |
| `POST` | `/auth/verify-email` | Consume an email-verification token |
| `POST` | `/auth/login` | Start a refresh session and issue an access token |
| `POST` | `/auth/refresh` | Rotate the refresh credential and issue a new access token |
| `POST` | `/auth/logout` | Revoke the current refresh family |
| `GET` | `/auth/me` | Return the authenticated user |
| `POST` | `/auth/password-reset/request` | Create a reset token without revealing account existence |
| `POST` | `/auth/password-reset/confirm` | Change the password and revoke sessions |

Interactive OpenAPI documentation is available at `http://localhost:8000/docs` while the service is running.

## Quick start with Docker

Docker Compose starts PostgreSQL, applies the Alembic migration, and starts the API:

```bash
docker compose up --build
```

Then open `http://localhost:8000/docs` or check the service:

```bash
curl http://localhost:8000/healthz
```

The Compose configuration is intentionally for local demonstration. Its credentials and development-token output are not deployment settings.

## Run locally

Python 3.12 or newer and a PostgreSQL instance are recommended.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
cp .env.example .env
alembic upgrade head
uvicorn app.main:app --reload
```

Replace `JWT_SECRET` in `.env` with a random value of at least 32 characters. For example:

```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Never commit `.env`, a local database, virtual environment, credentials, or generated secrets. This repository intentionally carries no `.gitignore`, so check `git status` carefully before every commit or configure a personal global Git ignore.

## Try the complete flow

Development-token exposure must be enabled for these local examples. JSON output is abbreviated for readability.

```bash
# 1. Register and copy development_verification_token from the response
curl -s http://localhost:8000/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"engineer@example.com","password":"Correct-Horse-Battery-47!"}'

# 2. Verify the email
curl -s http://localhost:8000/auth/verify-email \
  -H 'Content-Type: application/json' \
  -d '{"token":"PASTE_VERIFICATION_TOKEN"}'

# 3. Login; save the HttpOnly refresh cookie and copy access_token/csrf_token
curl -s -c cookies.txt http://localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"engineer@example.com","password":"Correct-Horse-Battery-47!"}'

# 4. Call a protected endpoint
curl -s http://localhost:8000/auth/me \
  -H 'Authorization: Bearer PASTE_ACCESS_TOKEN'

# 5. Rotate the refresh token
curl -s -b cookies.txt -c cookies.txt http://localhost:8000/auth/refresh \
  -X POST -H 'X-CSRF-Token: PASTE_CSRF_TOKEN'
```

`cookies.txt` is a local credential file. Delete it when finished and do not commit it.

## Tests and quality checks

```bash
ruff format --check .
ruff check .
pytest --cov=app --cov-report=term-missing
```

The test suite covers the happy path and important failure contracts, including:

- verification required before login;
- authenticated profile access;
- refresh rotation and logout;
- replay of a consumed refresh token and family revocation;
- duplicate registration behavior;
- login throttling;
- one-time password-reset consumption;
- reset-driven session revocation;
- non-enumerating reset requests;
- security response headers; and
- refusal of unsafe production configuration.

GitHub Actions runs formatting, lint, and branch-aware test coverage on pushes and pull requests.

## Repository map

```text
app/
├── api/                 HTTP routes and request dependencies
├── core/                configuration and cryptographic helpers
├── db/                  engine, session, and declarative base
├── models/              users, refresh sessions, and one-time tokens
├── schemas/             validated request and response contracts
└── services/            session lifecycle and rate limiting
alembic/                 versioned database migration
docs/                    architecture and threat-model notes
tests/                   end-to-end security-contract tests
compose.yaml             local API and PostgreSQL stack
Dockerfile               minimal Python service image
```

## Engineering boundaries

This is a reference lab, not a claim that authentication is ever “finished.” Before a public deployment, add an external email provider, distributed rate limiting, centralized secrets management, HTTPS at the edge, monitoring and alerting, data-retention jobs, dependency scanning, and an independent security review.

The in-memory login limiter is intentionally simple and does not coordinate across workers or hosts. A production deployment should enforce distributed limits in Redis and/or at the API gateway. The API also assumes a trusted reverse proxy is configured correctly; do not accept arbitrary forwarded client-address headers.

More detail is in [Architecture](docs/architecture.md), [Threat model](docs/threat-model.md), and [Security policy](SECURITY.md).

## AI-assisted development

AI tools helped accelerate scaffolding, documentation, test-case generation, and review. The design remains deliberately inspectable: security claims are tied to source code and executable tests rather than being accepted from generated output. See [AI-assisted development notes](AI_ASSISTED_DEVELOPMENT.md).

## Node.js companion implementation

[Public Secure Auth Lab Node](https://github.com/druid1west/Public-Secure-Auth-Lab-Node) implements the same protocol and threat model with TypeScript, Express, PostgreSQL, Zod, JOSE, Vitest, and Supertest. The pair demonstrates that rotation, replay detection, one-time-token handling, cookie behavior, and negative security tests are architectural decisions rather than framework-specific tricks.

## License

Created by **Derek Nicholas Paris** as a public engineering portfolio project.

This project is available under the [MIT License](LICENSE). It may be used, copied, modified, and distributed subject to the license terms and preservation of the copyright and permission notice.
