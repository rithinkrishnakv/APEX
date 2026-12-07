# Changelog

## [3.0.0] — 2026-12-07

V3: tenant isolation rules.

- Tenant identity modeled from session metadata (`identity.tenant_id`); cross-tenant resource replay across every pair of sessions with different declared tenants, read-only GET only
- Tenant-evidence analysis of responses (tenant field values, foreign values, matched sessions, confidence) and deterministic `TENANT_ISOLATION` classification — confirmation requires reproducible access plus tenant fields naming a foreign tenant
- Negative rules: same-tenant sessions, sessions without tenant metadata, denied actors, and responses naming only the actor's own tenant never flag; enforcement errors naming the other tenant are not mistaken for leaks
- Fixture API, examples, and sessions extended with tenant-scoped user listings (vulnerable + tenant-enforced) and per-tenant known resources

## [2.0.0] — 2026-12-06

V2: BFLA and role-boundary tests.

- Function-level endpoint discovery from OpenAPI privilege signals (path segments, tags, operation text, declared security scopes)
- Role × endpoint expectation matrix built from session identity metadata, configured privileged roles, and declared scopes
- Cross-session function replay against a privileged baseline with normalized response comparison; BFLA confirmation requires reproducible access and a baseline-equivalent body
- Role-boundary findings when response ownership evidence names a session other than the actor outside the boundary
- Fixture API, examples, and sessions extended with member/admin roles and three admin function routes (unchecked, role-enforced, admin-owned export)

## [1.0.0] — 2026-08-23

Initial public release of APEX.

- Deterministic cross-session BOLA testing
- OpenAPI 3.x JSON surface discovery
- Ownership-aware finding classification
- Redacted evidence generation
- SQLite finding persistence