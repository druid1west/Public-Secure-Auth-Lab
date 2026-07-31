# Threat model

## Scope

This threat model covers credential handling and session lifecycle in the reference API. It assumes the application host, dependency supply chain, CI environment, database administration, TLS termination, DNS, email provider, client device, and browser are operational dependencies—not automatically trusted or solved by application code.

## Assets

- password verifiers and account state;
- signing secrets and issued access tokens;
- refresh sessions and CSRF secrets;
- email-verification and password-reset capabilities;
- user identifiers and email addresses; and
- the integrity and availability of authentication decisions.

## Trust boundaries

1. The public network between client and TLS edge.
2. The boundary between reverse proxy and application.
3. The application process and its runtime configuration.
4. The database connection and stored records.
5. The out-of-band email delivery path.
6. The user's browser, device, and local extensions.

## Threats and controls

| Threat | Current control | Residual risk / next control |
|---|---|---|
| Password database theft | Argon2id hashes with per-password salts | Weak user passwords can still be guessed; add breached-password screening and tune cost periodically |
| User enumeration during login | Generic login error and dummy hash verification | Timing can vary elsewhere; monitor and test the entire deployment path |
| User enumeration during reset | Identical status and response body | Email-side effects can leak; rate-limit and normalize delivery behavior |
| Online password guessing | Failure window and generic errors | Limiter is per process; use Redis/gateway limits, progressive delays, and alerts |
| Access-token theft | Short expiry, strict issuer/audience/type validation | JWTs are bearer credentials until expiry; use TLS, safe client storage, CSP, and consider proof-of-possession for higher assurance |
| Refresh-token database theft | Only SHA-256 digests of high-entropy tokens are stored | An attacker controlling the live DB can alter session state; database access remains highly privileged |
| Refresh-token replay | One-time rotation and family revocation on reuse | The legitimate user is also logged out; alert and require reauthentication |
| CSRF against refresh/logout | SameSite cookie plus independent CSRF header verified against server state | Misconfigured CORS or XSS can undermine the design; keep origins exact and audit browser integration |
| XSS stealing access/CSRF values | HttpOnly protects the refresh value; CSP header reduces exposure | Access and CSRF values are client-readable; eliminate injection sinks and deploy a frontend-specific CSP |
| Stolen verification/reset token | High entropy, expiry, digest-only storage, atomic single use | Email account compromise remains out of scope; notify users of sensitive changes |
| Session persistence after logout | Server-side refresh-family revocation | Previously issued access JWT remains valid for its short lifetime |
| Session persistence after password reset | All refresh sessions are revoked | Existing access JWTs remain valid until expiry; use a token-version check if immediate access invalidation is required |
| Unsafe production defaults | Startup validation rejects known dev posture | Operators can still provide a weak but long-looking secret; source from managed random secret storage |
| Host-header and clickjacking attacks | Trusted hosts and frame-denial headers | Proxy configuration must preserve/validate host information correctly |
| Sensitive response caching | `Cache-Control: no-store` on issued-token responses | Intermediate infrastructure must honor headers and avoid payload logging |
| Dependency or build compromise | Pinned compatible ranges, lint, tests, CI | Add lockfiles, provenance, Dependabot/Renovate, SCA, SBOM, and image signing |

## Intentional limitations

The project does not currently implement MFA, passkeys/WebAuthn, OAuth/OIDC federation, account lockout workflows, email delivery, device management, administrator endpoints, audit-log export, token signing-key rotation, distributed rate limiting, compromised-password screening, or bot detection.

Those omissions are visible design boundaries, not assertions that the controls are unnecessary. Which ones belong in a deployment depends on the protected data, users, regulation, abuse profile, and recovery requirements.

## Security invariants exercised by tests

- An unverified user cannot log in.
- A protected route rejects an invalid or absent access token.
- A refresh requires both cookie and matching CSRF value.
- A refresh token is consumed once.
- Replaying a consumed refresh token revokes its active family.
- Logout makes the refresh family unusable.
- A password-reset token is single use.
- A password change revokes existing refresh sessions.
- Reset request output does not reveal account existence.
- Production configuration rejects known unsafe development options.

## Review checklist before deployment

- [ ] Set `APP_ENV=production` and satisfy every fail-closed configuration check.
- [ ] Generate and store the JWT secret in a managed secret service.
- [ ] Put the service behind correctly configured HTTPS and validate proxy headers.
- [ ] Restrict allowed origins and hosts to exact production values.
- [ ] Connect a trusted transactional-email service; never expose development tokens.
- [ ] Move rate limits to a shared enforcement layer and add abuse alerting.
- [ ] Define retention and cleanup for sessions and one-time-token records.
- [ ] Keep authentication payloads, cookies, tokens, and passwords out of logs.
- [ ] Run dependency, container, and dynamic security scans.
- [ ] Conduct an independent design/code review and exercise recovery procedures.
