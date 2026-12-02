# Credenza

[![CI Status](https://github.com/informatics-isi-edu/credenza/actions/workflows/credenza.yaml/badge.svg)](https://github.com/informatics-isi-edu/credenza/actions)
[![Coverage Status](https://coveralls.io/repos/github/informatics-isi-edu/credenza/badge.svg)](https://coveralls.io/github/informatics-isi-edu/credenza)
[![License](https://img.shields.io/pypi/l/bdbag.svg)](http://www.apache.org/licenses/LICENSE-2.0)

### OIDC Relying Party and Narrow OAuth 2.1 Authorization Server

**Credenza** is a RESTful web service that functions as both an OIDC Relying Party (RP) and a narrow OAuth 2.1
Authorization Server (AS). It handles OAuth2/OIDC login/logout/device flows to upstream OIDC Identity Providers (IdPs)
and caches OIDC userinfo, identity claims, and tokens in a persistent session storage layer. It then issues opaque,
audience-bound access tokens for protected resource servers — validated via RFC 7662 token introspection.

Credenza also supports **machine-to-machine (M2M) authentication** via the OAuth 2.0 `client_credentials` grant.
Clients prove identity via configured adapters (e.g., AWS STS presigned GetCallerIdentity, client secret), and receive
opaque bearer tokens bound to configured scopes and resource audiences.

#### Features:

- Supports multiple OIDC Identity Providers via configuration profiles (Keycloak, Okta, Cognito, Globus, etc.)
- Persistent session storage with lifecycle management and session encryption
- All OAuth2/OIDC flows use the Python `authlib` module with PKCE enabled whenever applicable
- **OAuth 2.1 Authorization Server** capabilities:
  - RFC 8414 Authorization Server Metadata discovery
  - RFC 7662 Token Introspection with per-client resource gating
  - RFC 8693 Token Exchange with default-deny exchange policy
  - RFC 7009 Token Revocation
  - Authorization Code + PKCE flow for registered clients
  - Client Credentials grant for M2M / service authentication
  - RFC 8628 Device Authorization Grant (fully spec-compliant)
- **Client authentication** via extensible adapter interface:
  - `client_secret` (HTTP Basic or form post)
  - `aws_presigned` (AWS STS presigned GetCallerIdentity — no shared secrets)
  - Custom adapters (mTLS, workload identity, etc.) via `@register_adapter`
- Unified client registry with per-client grant type, scope, resource, and lifetime policy
- Opaque bearer tokens backed by server-side sessions (instantly revocable, auditable)
- Secure background token refresh for device sessions
- Audit logging
- Prometheus metrics

### Why Credenza?

Modern applications delegate authentication to external identity providers, but identity providers solve authentication
and token issuance — they do not automatically solve the internal identity-management problem inside a deployment.
Backends still need normalized principals, policy-aware token disclosure, consistent session state across browser,
device, and service workflows, downstream credential brokerage, and centralized revocation and audit.

Credenza addresses this as a **deployment-local broker**: a first-party service that translates upstream identity
artifacts into a stable, policy-aware internal abstraction that backends can consume uniformly, regardless of how the
identity was established.

Key properties:

- **Opaque, server-side tokens** — Credenza issues opaque access tokens backed by server-side sessions, not
  self-contained JWTs. Sessions can be revoked instantly. Token contents can differ by the resource server calling
  introspect, enabling controlled per-caller disclosure without distributing that policy across services.
- **Unified session model** — browser (Authorization Code + PKCE), device (RFC 8628), and M2M service identities
  (client credentials) are all represented through one internal session model. Device sessions perform background
  upstream token refresh; no other grant type holds or uses long-lived upstream credentials.
- **Token exchange for downstream brokerage** — RFC 8693 token exchange allows services to obtain audience-scoped
  derived tokens for downstream APIs under explicit, default-deny policy. Services do not need to implement delegation
  logic themselves.
- **Per-client introspection gating** — resource servers retrieve only the session claims they are authorized to see,
  enforced at the broker rather than distributed across applications.

As recent security analyses have highlighted, modernization without coherent identity and session oversight can create
more surface area for compromise — not less. Credenza provides a governed, auditable control plane for identity and
token lifecycle across the deployment.

#### Further Reading

* #### [Deployment-Local Identity and Session Brokerage](docs/whitepaper.md) — whitepaper describing the architectural pattern Credenza implements
* #### [Application identity modernization poses significant risks](https://www.helpnetsecurity.com/2025/05/27/application-identity-modernization-risks/) – Help Net Security
* #### [Session Management in Microservices](https://www.geeksforgeeks.org/system-design/session-management-in-microservices) – GeeksforGeeks

### Authentication Flows

* #### [User Auth (OIDC)](docs/user_auth_oidc.md) Documentation
* #### [Client Auth (M2M)](docs/client_auth.md) Documentation
* #### [Authentication Flow Diagrams](docs/credenza-flow.md)

### Further Documentation

* #### [Configuration Reference](docs/configuration.md) — `credenza.env`, `oidc_idp_profiles.json`, and `client_registry.json`
* #### [OAuth & OIDC Profile](docs/credenza-oauth-profile.md) — supported RFCs, grant types, and token characteristics
* #### [Security Model](docs/security_model.md) — threat model, trust boundaries, and operational assumptions
* #### [ADR-0001: Narrow OAuth AS Profile](docs/ADR-0001-narrow-oauth-profile.md) — **Accepted, implemented.** Architecture decision record for AS functionality
* #### [ADR-0002: Delegation Consent](docs/ADR-0002-delegation-consent.md) — **Accepted, implemented.** Optional consent UI and delegation transparency
* #### [ADR-0003: mTLS Client Authentication](docs/ADR-0003-mtls-client-auth.md) — **Proposed.** RFC 8705 mutual TLS adapter
* #### [ADR-0004: private_key_jwt Client Authentication](docs/ADR-0004-private-key-jwt-client-auth.md) — **Proposed (blue-sky).** RFC 7523 asymmetric JWT adapter
* #### [ADR-0005: NIH-RAS Integration](docs/ADR-0005-nih-ras-integration.md) — **In progress:** RAS login realms and federated identity mapping are implemented; GA4GH Passport/Visa verification is not started. NIH RAS IDP support and GA4GH Passport/Visa session augmentation for controlled-access biomedical data
* #### [ADR-0006: Dependent Token Vending](docs/ADR-0006-dependent-token-vending.md) — **Proposed.** Secure client retrieval of upstream auxiliary tokens (e.g., Globus dependent tokens) via token exchange
* #### [ADR-0007: Refreshable Derived Sessions](docs/ADR-0007-refreshable-derived-sessions.md) — **Proposed.** Opt-in refresh tokens for derived sessions with three-tier wall-clock cap; enables long-running API workloads at delegated intermediaries (e.g., MCP servers acting on behalf of authenticated users)
* #### [ADR-0008: Cross-Credenza Federation](docs/ADR-0008-cross-credenza-token-exchange.md) — **Proposed.** Peer introspection fallback for split deployments where tokens issued by one Credenza instance must be validated by another
* #### [ADR-0009: DERIVA Session Modernization](docs/ADR-0009-deriva-session-modernization.md) — **Tabled.** Retiring `ENABLE_LEGACY_API` axis by axis, migrating DERIVA consumers off the webauthn2-compatible session contract without a coordinated flag day
* #### [ADR-0010: M2M Client Credential Provisioning CLI](docs/ADR-0010-credenza-manage-cli.md) — **Accepted, implemented.** `credenza-manage` CLI that manages client registry entries (secret hashing included), mints `client_credentials` tokens into deriva-py credential files for standalone and CI test workflows, sets up robot daemons that renew their own tokens, and lists and ends live sessions (a client's, a person's, or named ones) from the server host
* #### [ADR-0011: Step-Up Role Assumption](docs/ADR-0011-step-up-role-assumption.md) — **Proposed.** Time-boxed assumption of privileged catalog roles after a fresh IdP re-authentication, instead of standing grants
* #### [ADR-0012: Configurable Session Attributes in the Audit Log](docs/ADR-0012-configurable-audit-attributes.md) — **Accepted, implemented.** Per-realm selectors that write a session's role and permission principals to the audit log

### Project Status

This project is being actively developed and should be considered Alpha quality. It is a functional prototype but is
also subject to change at any point without notice.
