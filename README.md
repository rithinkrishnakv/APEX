<p align="center">
  <img src="./assets/Apex-banner.png" alt="APEX — Authorization Pentesting Explorer" width="100%">
</p>

# APEX

APEX is a lightweight, deterministic API authorization research engine for **authorized** testing. V1 actively replays a resource request made under Session A with Session B's credentials, then evaluates the response with ownership evidence, repeatability, and sanitized artifacts. V2 adds function-level (BFLA) and role-boundary testing: privileged operations discovered from the specification are replayed across every configured role session and judged against a role expectation matrix built from session identity metadata.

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

The supplied sessions contain only fixture tokens. The expected result is one confirmed BOLA finding for `/api/orders/{order_id}`, confirmed BFLA findings for `/api/admin/users` (both member sessions), confirmed role-boundary findings for `/api/admin/export` (both member sessions), and no findings for `/api/secure/orders/{order_id}` or the role-enforced `/api/admin/reports`.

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

Keep real session files outside source control. `known_resources` are researcher-supplied IDs known to belong to the first session; they are essential ownership context when the API does not expose owner fields. `identity.role` drives the V2 role-boundary matrix: sessions whose role is a configured privileged role (default `admin`, `administrator`, `superuser`, `root`, `operator`, `manager`, `system`) or matches a declared security scope are expected to invoke privileged functions; any other declared role is expected to be denied, and a session with no role metadata has no expectation and can never produce a confirmed function finding.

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
| `CONFIRMED` | Session A accessed its object, Session B could reproducibly access it, and high-confidence ownership evidence ties the object to A. For function tests: a session outside the role boundary reproducibly invoked the function and received the privileged baseline response (BFLA), or reproducibly received data whose ownership evidence names another session (ROLE_BOUNDARY). |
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

## Architecture

```text
OpenAPI JSON + Sessions
          ↓
surface + function discovery → known/observed resources → read-only request replay
          ↓
response normalization + differential comparison + ownership/role analysis
          ↓
deterministic BOLA/BFLA/role-boundary classification → SQLite + redacted evidence
```

The modules under `src/apex/verification`, `properties`, `mutation`, and `findings` form the intended extension seams for tenant checks, workflow tests, and additional protocols.

## Test and quality checks

```bash
pytest -q
ruff check src tests
mypy src
```

The integration tests start the local Flask API and prove that the vulnerable endpoint is detected, the ownership-enforced endpoint is not emitted, dynamic response fields normalize, evidence redaction works, and the V2 function tests confirm BFLA on the unchecked admin function, confirm the role-boundary leak on the admin-owned export, and emit nothing for the role-enforced function.

## Limitations

APEX uses explicit session identity metadata and available API owner fields as evidence; it does not infer authorization intent from status codes alone. It currently tests GET endpoints with OpenAPI path parameters and conservative known-resource matching, plus read-only function-level endpoints identified by specification privilege signals. Role expectations come only from researcher-supplied identity metadata, configured privileged roles, and declared security scopes — never from observed responses. It does not send destructive or state-changing requests. Treat results as research evidence for responsible validation and reporting, not as proof without reviewing the artifacts and program scope.

## Roadmap

- V2: BFLA and role-boundary tests — **done** (2.0.0)
- V3: tenant isolation rules
- V4: safe workflow/state mutation
- V5: authorization invariants
- V6: cross-finding attack-chain composition
- V7: additional API protocols
- V8 (proposed): BOPLA / mass-assignment (property-level authorization) tests
- V9 (proposed): token & session confusion checks (cross-session token replay, audience/issuer mismatch evidence)
- V10 (proposed): authorization regression diffing across runs (evidence baselines)
