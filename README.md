<p align="center">
  <img src="./assets/Apex-banner.png" alt="APEX — Authorization Pentesting Explorer" width="100%">
</p>

<p align="center">
  <a href="https://github.com/rithinkrishnakv/APEX/actions/workflows/tests.yml"><img src="https://github.com/rithinkrishnakv/APEX/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
</p>

# APEX

APEX is a lightweight, deterministic API authorization research engine for **authorized** testing. V1 actively replays a resource request made under Session A with Session B's credentials, then evaluates the response with ownership evidence, repeatability, and sanitized artifacts. V2 adds function-level (BFLA) and role-boundary testing: privileged operations discovered from the specification are replayed across every configured role session and judged against a role expectation matrix built from session identity metadata. V3 adds tenant-isolation rules: resources are replayed across sessions of different declared tenants and judged on the tenant fields the response carries.

It is designed to investigate BOLA/IDOR-style cross-user object access and broken function-level authorization. It is not an AI product, a proxy, or a vulnerability scanner for targets you do not control or have explicit permission to test.

## What V1 does

- Parses OpenAPI 3.x **JSON** specifications, including paths, parameters, request/response schemas, and operation security declarations.
- Loads two authenticated session definitions without logging their credentials.
- Identifies read-only identifier-bearing endpoints and researcher-provided resource identifiers.
- Replays requests across sessions with conservative path mutation and exact mutation records.
- Normalizes timestamps, trace/request IDs, nonces, and configured ignored fields before deterministic response comparison.
- Requires ownership evidence before reporting `CONFIRMED`; otherwise cross-session access is `UNPROVEN`.
- Stores scan metadata/findings in SQLite and creates redacted evidence directories with reproduction commands.

## What V2 adds

- Discovers function-level endpoints — operations such as administration, export, and moderation — from deterministic specification evidence: privileged path segments, tags, operation text, and declared security scopes.
- Builds a role × endpoint expectation matrix from session identity metadata (`identity.role`), configured privileged roles, and the operation's declared security scopes. An expectation is an input to an experiment; it is never inferred from an observed response or status code.
- Replays each function across all configured sessions: a privileged session establishes the baseline response, and every session outside the boundary must fail to reproduce it.
- Reports `BFLA` only when an outside-boundary session reproducibly invokes the function and receives the baseline's normalized response. Without a privileged baseline session, the same evidence caps at `LIKELY`.
- Reports `ROLE_BOUNDARY` when a response's ownership evidence names a different session than the actor while the actor sits outside the function's role boundary — including functions whose per-role representations differ too much for a body comparison.
- Records the role expectation, its basis, and the discovery signals in each function finding's evidence metadata.

## What V3 adds

- Models tenant identity from session metadata (`identity.tenant_id`); the tenant boundary is an input to an experiment, never inferred from an observed response or status code.
- Replays each known resource across every session whose declared tenant differs from the resource owner's tenant — in both directions, for every tenant pair — using only read-only `GET` requests.
- Reports `TENANT_ISOLATION` only when the actor's response carries tenant fields naming a foreign tenant (the owner's tenant, or another tenant's), with high confidence requiring the foreign value to match a configured session's declared tenant. A per-tenant representation that differs from the owner's still confirms: the leak lives in the tenant fields, not in body equality.
- Cross-tenant access to an identical representation that carries no tenant fields is `UNPROVEN`, and a response naming only the actor's own tenant is the boundary working — never a finding. Tenant evidence is read only from successful responses, so an enforcement error naming the other tenant is not mistaken for a leak.
- Records the owner/actor tenants and the full tenant evidence (observed values, foreign values, matched sessions, confidence) in each tenant finding's evidence metadata. One access can violate two properties at once — object ownership and tenant isolation — so a cross-tenant access may produce both a `BOLA` and a `TENANT_ISOLATION` finding, each with its own evidence.

APEX still does not automate state-changing methods, tenant workflow testing, browser traffic capture, or YAML parsing. These are deliberate future extension points, not claimed capabilities.

## Safety

Use APEX only on APIs you own or are explicitly authorized to assess. The default safety policy permits only `GET`, `HEAD`, and `OPTIONS`, enforces a same-host two-session model, disables redirect following, retains TLS verification, limits responses to 1 MiB, rate limits at 5 requests/second, and caps scans at 500 requests. Secrets are redacted from logs, JSON metadata, HTTP artifacts, and generated curl examples.

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/rithinkrishnakv/APEX.git
cd apex
python -m venv .venv
# PowerShell
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quick start with the local test API

Terminal 1:

```bash
python tests/fixtures/vulnerable_api/app.py
```

Terminal 2:

```bash
apex scan --spec examples/openapi.json --session examples/session-a.json --session examples/session-b.json --session examples/session-admin.json
```

The supplied sessions contain only fixture tokens. The expected result:

- **2 BOLA** — `/api/orders/{order_id}` and `/api/tenants/{tenant_id}/users`, session-b reading session-a's resources
- **4 TENANT_ISOLATION** — order 1 read by session-b, order 2 read by sessions a and admin, and the red tenant user list read by session-b
- **2 BFLA** — `/api/admin/users` invoked by both member sessions
- **2 ROLE_BOUNDARY** — `/api/admin/export` read by both member sessions
- **No findings** for `/api/secure/orders/{order_id}`, `/api/secure/tenants/{tenant_id}/users`, or the role-enforced `/api/admin/reports`

For CI or tooling use JSON output:

```bash
apex scan --spec examples/openapi.json --session examples/session-a.json --session examples/session-b.json --session examples/session-admin.json --format json
```

A scan exits with `1` if it produces a confirmed finding, `0` if it does not, and `2` for input/configuration errors. That allows a deliberate CI policy around confirmed regressions.

## Session format

```json
{
  "name": "session-a",
  "base_url": "https://api.authorized.example",
  "headers": {"Authorization": "Bearer YOUR_TOKEN"},
  "cookies": {"optional_session": "YOUR_COOKIE"},
  "identity": {"label": "Alice", "user_id": "123", "tenant_id": "tenant-a", "role": "member"},
  "known_resources": {"order": ["1837"]}
}
```

Keep real session files outside source control. `known_resources` are researcher-supplied IDs known to belong to the first session; they are essential ownership context when the API does not expose owner fields. `identity.role` drives the V2 role-boundary matrix: sessions whose role is a configured privileged role (default `admin`, `administrator`, `superuser`, `root`, `operator`, `manager`, `system`) or matches a declared security scope are expected to invoke privileged functions; any other declared role is expected to be denied, and a session with no role metadata has no expectation and can never produce a confirmed function finding. `identity.tenant_id` drives the V3 tenant-isolation pass: resources are replayed across every pair of sessions with different declared tenants, and a session with no tenant metadata never produces a tenant finding.

## Commands

```text
apex scan      Run read-only cross-session tests.
apex test      Alias for scan.
apex discover  List deterministic OpenAPI surface candidates.
apex findings  List persisted scan findings from SQLite.
apex evidence  Print a finding's metadata artifact.
```

Scan tuning options: `--rate-limit`, `--max-requests`, `--timeout`, `--concurrency` (reserved for the V1 sequential scheduler), `--repeats`, `--output-dir`, and `--database`.

## Finding states

| State | Meaning |
| --- | --- |
| `CONFIRMED` | Session A accessed its object, Session B could reproducibly access it, and high-confidence ownership evidence ties the object to A. For function tests: a session outside the role boundary reproducibly invoked the function and received the privileged baseline response (BFLA), or reproducibly received data whose ownership evidence names another session (ROLE_BOUNDARY). For tenant tests: a session in another tenant reproducibly received data whose tenant fields name a foreign tenant (TENANT_ISOLATION). |
| `LIKELY` | Cross-session access and ownership evidence exist, but not every replay succeeded. |
| `UNPROVEN` | Cross-session access exists but the engine cannot reliably establish object ownership. |
| `FALSE_POSITIVE` | The experiment did not establish accessible unauthorized data; such results are not emitted as scan findings. |

## Evidence

Each emitted finding is saved below `evidence/FINDING-0001/` (or `--output-dir`) with:

```text
metadata.json
request-original.txt
request-test.txt
response-original.txt
response-test.txt
reproduction.md
```

All rendered headers, cookie values, bearer tokens, common token-like JSON fields, and generated curl credentials are redacted. Evidence filenames are derived through a path-safe sanitizer.

Example — `metadata.json` from the fixture quick-start run above (trimmed):

```json
{
  "finding_id": "FINDING-0001",
  "type": "BOLA",
  "state": "CONFIRMED",
  "endpoint": "/api/orders/{order_id}",
  "method": "GET",
  "owner_session": "session-a",
  "test_session": "session-b",
  "ownership": {
    "confidence": "high",
    "owner_field": "user_id",
    "owner_value": "alice",
    "matches_session": "session-a"
  },
  "reproduction_success": 3,
  "reproduction_total": 3,
  "sensitive_fields": ["email", "order_total"],
  "reason": "cross-session access was reproducible and ownership is established"
}
```

## Architecture

```text
OpenAPI JSON + Sessions
          ↓
surface + function discovery → known/observed resources → read-only request replay
          ↓
response normalization + differential comparison + ownership/role/tenant analysis
          ↓
deterministic BOLA/BFLA/role-boundary/tenant-isolation classification → SQLite + redacted evidence
```

The modules under `src/apex/verification`, `properties`, `mutation`, and `findings` form the intended extension seams for workflow tests and additional protocols.

## Test and quality checks

```bash
pytest -q
ruff check src tests
mypy src
```

The integration tests start the local Flask API and prove that the vulnerable endpoint is detected, the ownership-enforced endpoint is not emitted, dynamic response fields normalize, evidence redaction works, and the V2 function tests confirm BFLA on the unchecked admin function, confirm the role-boundary leak on the admin-owned export, and emit nothing for the role-enforced function. The V3 tenant tests confirm cross-tenant leaks on the order and tenant-user routes in both directions, emit nothing for the tenant-enforced routes, and never flag same-tenant sessions or sessions without tenant metadata.

## Limitations

APEX uses explicit session identity metadata and available API owner fields as evidence; it does not infer authorization intent from status codes alone. It currently tests GET endpoints with OpenAPI path parameters and conservative known-resource matching, plus read-only function-level endpoints identified by specification privilege signals. Role expectations come only from researcher-supplied identity metadata, configured privileged roles, and declared security scopes — never from observed responses. Tenant boundaries come only from researcher-supplied `tenant_id` metadata, and a tenant finding requires tenant fields in the response naming a foreign tenant — a resource whose representation carries no tenant fields can show cross-tenant access but never confirms as a tenant leak. It does not send destructive or state-changing requests. Treat results as research evidence for responsible validation and reporting, not as proof without reviewing the artifacts and program scope.

## Roadmap

- V2: BFLA and role-boundary tests — **done** (2.0.0)
- V3: tenant isolation rules — **done** (3.0.0)
- V4: safe workflow/state mutation
- V5: authorization invariants
- V6: cross-finding attack-chain composition
- V7: additional API protocols
- V8 (proposed): BOPLA / mass-assignment (property-level authorization) tests
- V9 (proposed): token & session confusion checks (cross-session token replay, audience/issuer mismatch evidence)
- V10 (proposed): authorization regression diffing across runs (evidence baselines)
