<p align="center">
  <img src="./assets/Apex-banner.png" alt="APEX — Authorization Pentesting Explorer" width="100%">
</p>

# APEX

APEX is a lightweight, deterministic API authorization research engine for **authorized** testing. V1 actively replays a resource request made under Session A with Session B's credentials, then evaluates the response with ownership evidence, repeatability, and sanitized artifacts.

It is designed to investigate BOLA/IDOR-style cross-user object access. It is not an AI product, a proxy, or a vulnerability scanner for targets you do not control or have explicit permission to test.

## What V1 does

- Parses OpenAPI 3.x **JSON** specifications, including paths, parameters, request/response schemas, and operation security declarations.
- Loads two authenticated session definitions without logging their credentials.
- Identifies read-only identifier-bearing endpoints and researcher-provided resource identifiers.
- Replays requests across sessions with conservative path mutation and exact mutation records.
- Normalizes timestamps, trace/request IDs, nonces, and configured ignored fields before deterministic response comparison.
- Requires ownership evidence before reporting `CONFIRMED`; otherwise cross-session access is `UNPROVEN`.
- Stores scan metadata/findings in SQLite and creates redacted evidence directories with reproduction commands.

V1 intentionally does not automate state-changing methods, BFLA, tenant workflow testing, browser traffic capture, or YAML parsing. These are deliberate future extension points, not claimed capabilities.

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
apex scan --spec examples/openapi.json --session examples/session-a.json --session examples/session-b.json
```

The supplied sessions contain only fixture tokens. The expected result is one confirmed finding for `/api/orders/{order_id}` and no finding for `/api/secure/orders/{order_id}`.

For CI or tooling use JSON output:

```bash
apex scan --spec examples/openapi.json --session examples/session-a.json --session examples/session-b.json --format json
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

Keep real session files outside source control. `known_resources` are researcher-supplied IDs known to belong to the first session; they are essential ownership context when the API does not expose owner fields.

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
| `CONFIRMED` | Session A accessed its object, Session B could reproducibly access it, and high-confidence ownership evidence ties the object to A. |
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
OpenAPI JSON + Session A/B
          ↓
surface discovery → known/observed resources → read-only request replay
          ↓
response normalization + differential comparison + ownership analysis
          ↓
deterministic BOLA classification → SQLite + redacted evidence
```

The modules under `src/apex/verification`, `properties`, `mutation`, and `findings` form the intended extension seams for BFLA, tenant checks, workflow tests, and additional protocols.

## Test and quality checks

```bash
pytest -q
ruff check src tests
mypy src
```

The integration test starts the local Flask API and proves that the vulnerable endpoint is detected, the ownership-enforced endpoint is not emitted, dynamic response fields normalize, and evidence redaction works.

## Limitations

APEX uses explicit session identity metadata and available API owner fields as evidence; it does not infer authorization intent from status codes alone. It currently tests GET endpoints with OpenAPI path parameters and conservative known-resource matching. It does not send destructive or state-changing requests. Treat results as research evidence for responsible validation and reporting, not as proof without reviewing the artifacts and program scope.

## Roadmap

- V2: BFLA and role-boundary tests
- V3: tenant isolation rules
- V4: safe workflow/state mutation
- V5: authorization invariants
- V6: cross-finding attack-chain composition
- V7: additional API protocols
