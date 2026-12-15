# ADR-0006: Hybrid Local (Argon2id + TOTP MFA) & OIDC PKCE Authentication with Layered RBAC

- **Status**: Accepted
- **Date**: 2026-11-25

## Context
Security teams adopting a VMS range from small teams needing turnkey local accounts with mandatory MFA to enterprises requiring SSO via Okta/Keycloak/Entra ID, plus CI/CD automation needing least-privilege API keys. The browser SPA and mobile clients must be protected against XSS token theft, CSRF, session fixation, and privilege escalation.

## Decision
Implement a **pluggable hybrid authentication and layered RBAC architecture**:
1. **Local Auth (`AUTH_PROVIDER=local`)**: Passwords hashed with **Argon2id** (`argon2-cffi`); brute-force lockout after 5 failed attempts (`15m` lockout); mandatory **TOTP MFA** (`pyotp`) with encrypted secrets and hashed single-use recovery codes; single-use hashed onboarding invite links.
2. **Enterprise OIDC (`AUTH_PROVIDER=oidc`)**: Authorization Code Flow with **PKCE (`S256`)**, cryptographic state nonce, JWKS signature verification, and strict redirect URI allowlisting (supporting HTTPS web origins and mobile deep links).
3. **Session & CSRF Hardening**:
   - Short-lived **15-minute JWT access tokens** held in memory (never `localStorage`).
   - Rotating **7-day `HttpOnly; Secure; SameSite=Lax` refresh cookies** scoped strictly to `/api/v1/auth` with token-family reuse detection (replaying a rotated token revokes the entire session family).
   - Double-submit **CSRF cookie + `X-CSRF-Token` header** + `X-Requested-With` validation on cookie-authenticated mutations.
4. **Scoped Automation API Keys**: Prefixed (`kvk_...`), shown once on creation, stored strictly as SHA-256 hashes with explicit scopes (`findings:read`, `reports:read`, etc.), expiry, revocation, and `last_used_at` tracking.
5. **Layered RBAC & 4-Eyes Enforcement**: Five roles (`tenant_admin`, `analyst`, `remediator`, `auditor`, `executive`) scoped across Tenant -> Domain -> Group hierarchy, plus database-enforced **4-eyes approval** (`approved_by_user_id <> requested_by_user_id`) for risk acceptance and false-positive exceptions.

## Consequences
- **Positive**: Meets OWASP ASVS L2 authentication/session controls out of the box; zero external IdP dependency required on day one while remaining SSO-ready; protects against token theft, replay, and self-approved risk waivers.
- **Negative**: Rotating `SECRET_KEY` requires coordinated MFA secret re-encryption (automated via `backend/scripts/rotate_secrets.py`).
