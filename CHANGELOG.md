# Changelog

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