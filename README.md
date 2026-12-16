<p align="center">
  <img src="./assets/Apex-banner.png" alt="APEX — Authorization Pentesting Explorer" width="100%">
</p>

<p align="center">
  <a href="https://github.com/rithinkrishnakv/APEX/actions/workflows/tests.yml"><img src="https://github.com/rithinkrishnakv/APEX/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
</p>

# APEX

APEX is a lightweight, deterministic API authorization research engine for **authorized** testing. It replays requests across authenticated sessions — Session A's resource with Session B's credentials, a privileged function with a member's credentials, one tenant's data with another tenant's session — and judges the responses on ownership evidence, repeatability, and sanitized artifacts, never on status codes alone.

It investigates broken object-level authorization (BOLA/IDOR), broken function-level authorization (BFLA), role-boundary and tenant-isolation failures, and unsafe workflow state transitions. It is not an AI product, a proxy, or a scanner for targets you do not control or have explicit permission to test.

## Capabilities

- **REST / OpenAPI** — parses OpenAPI 3.x JSON, discovers identifier-bearing and privileged-function endpoints from specification evidence, and replays them across every configured session pair.
- **GraphQL** — inventories a surface by introspection (live or from a saved file) and replays read-only object-access query fields across sessions under the same ownership-evidence rules. Mutations and subscriptions are inventoried and **never sent**.
- **gRPC** — inventories reflection/descriptor artifacts into the same operation model for manual follow-up. Discovery only: APEX bundles no gRPC transport and never invokes methods.
- **Workflow mutation (opt-in)** — guarded create → verify → transition → cleanup cycles, only on resources the scan itself created, with verified cleanup. Off by default; `--mutation-dry-run` plans without sending.
- **Authorization invariants** — declarative rules (owner-only access, role ceilings, tenant containment) evaluated over collected findings, with a per-rule `VIOLATED` / `INCONCLUSIVE` / `HOLDS` verdict.
- **BOPLA / mass assignment (opt-in, with `--enable-mutation`)** — protected properties (identity, role, tenant, verification, money) that are `readOnly`, absent from the write schema, or session-derived are submitted on self-created resources only; confirmation requires the owner's verification read to show the value applied, and every resource is deleted and verified gone. Credential-like fields in representations are reported as exposure evidence, never confirmed from presence alone.
- **Token & session confusion (opt-in `--enable-token-checks`)** — supplied sessions only, read-only identity probes: expired or issuer/audience-mismatched tokens as supplied, mixed own header/cookie credentials, and an unauthenticated control. Tokens are never forged, modified, or signed; findings record fingerprints and unverified claims, never credential values.
- **Authorization regression diffing** — `--baseline-out` writes a deterministic, secret-free evidence baseline (fingerprints exclude created-resource ids and evidence paths); `--baseline` diffs a scan against it (new / resolved / worsened / improved), `--fail-on-regression` gates CI, and `apex diff old.json new.json` compares baselines or scan JSON offline.
- **Attack chains** — findings composed into one-actor escalation chains under declarative patterns, with reasoned combined severity. Research evidence for human validation, not proof of a single exploit path.

## Safety model

Use APEX only on APIs you own or are explicitly authorized to assess.

- Read-only by default: only `GET`, `HEAD`, and `OPTIONS`; state-changing requests require the explicit `--enable-mutation` opt-in and touch only self-created resources.
- Same-host session model, no redirect following, TLS verification retained, 1 MiB response cap, 5 requests/second, 1000-request scan cap.
- Expectations (role boundaries, tenant boundaries, ownership) come only from researcher-supplied session metadata and specification evidence — never inferred from an observed response.
- A finding is `CONFIRMED` only with reproducible cross-session access **and** high-confidence ownership evidence; otherwise it is `LIKELY` or `UNPROVEN`. Denials are never reported as findings.
- Secrets are redacted from logs, JSON metadata, HTTP artifacts, and generated curl reproductions. Evidence is stored per finding with request/response artifacts and a reproduction guide; scan metadata and findings persist in SQLite.

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/rithinkrishnakv/APEX.git
cd APEX
python -m venv .venv
# PowerShell
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quick start

Run the bundled vulnerable test API, then scan it with the example sessions (fixture tokens only):

```bash
# Terminal 1
python tests/fixtures/vulnerable_api/app.py

# Terminal 2
apex scan --spec examples/openapi.json \
  --session examples/session-a.json \
  --session examples/session-b.json \
  --session examples/session-admin.json
```

Expected: 2 `BOLA`, 4 `TENANT_ISOLATION`, 2 `BFLA`, and 2 `ROLE_BOUNDARY` findings, an invariant report with three rules `VIOLATED`, and 6 composed attack chains — and no findings on the ownership-enforced `/api/secure/...` routes. Add `--enable-mutation` for the workflow pass (12 `WORKFLOW_MUTATION` and 4 `BOPLA` findings, every created resource verified deleted) or `--graphql-path /graphql` for the GraphQL surface (4 additional `BOLA` findings; the enforced `secureOrder` field correctly reads as a denial).

### Terminal UI

On a terminal, APEX shows its logo banner, a plain-language verdict
first ("10 confirmed authorization findings — act on these first"),
an aligned scan-summary card, and a findings table
(state · type · endpoint · owner → actor) with a "why" and evidence
path per finding. Pipes and CI keep the exact plain output.

<p align="center">
  <img src="./assets/cli.png" alt="APEX CLI — logo banner, scan summary card, findings table" width="100%">
</p>

Display flags on every command: `--plain` (no banner/cards/colour),
`--json` (alias of `--format json`), `--no-color` (or `NO_COLOR=1`),
`--color always|never`, `--no-banner`. The scan spinner writes to
stderr only, and only on a real terminal.

For CI, `--format json` emits machine-readable output and `--format sarif` emits SARIF 2.1.0 for code-scanning ingestion; a scan exits `1` on a confirmed finding, `0` otherwise, and `2` on input/configuration errors. See [docs/ENTERPRISE.md](./docs/ENTERPRISE.md) for the safety contract, CI gating, and evidence handling.

## Session format

```json
{
  "name": "session-a",
  "base_url": "https://api.authorized.example",
  "headers": {"Authorization": "Bearer YOUR_TOKEN"},
  "identity": {"label": "Alice", "user_id": "123", "tenant_id": "tenant-a", "role": "member"},
  "known_resources": {"order": ["1837"]}
}
```

`identity.role` and `identity.tenant_id` drive the role-boundary and tenant-isolation passes; `known_resources` supplies ownership context when the API does not expose owner fields. Keep real session files outside source control.

## Commands

```text
apex scan      Run cross-session authorization tests.
apex test      Alias for scan.
apex discover  List deterministic OpenAPI surface candidates.
apex findings  List persisted scan findings from SQLite.
apex evidence  Print a finding's metadata artifact.
apex diff      Diff two baselines / scan JSON files (exit 1 on regression).
```

Key scan options: `--baseline` / `--baseline-out` / `--fail-on-regression`, `--trust-env`, `--enable-mutation` / `--mutation-dry-run`, `--graphql-path`, `--graphql-introspection-file`, `--grpc-descriptor-file`, `--enable-token-checks`, `--invariants-file` / `--no-invariants`, `--chains-file` / `--no-chains`, `--format json`, `--rate-limit`, `--max-requests`, `--output-dir`, `--database`.

## Architecture

```text
OpenAPI JSON + sessions ──► surface/function discovery ──► cross-session replay
GraphQL introspection ────► operation inventory ────────► read-only query replay
gRPC descriptor artifact ─► operation inventory (discovery only)

replay ──► normalization + differential comparison + ownership/role/tenant analysis
       ──► deterministic classification ──► SQLite + redacted evidence
       ──► invariant evaluation ──► attack-chain composition
```

## Development

```bash
pytest -q
ruff check src tests
mypy src
```

Integration tests run against the local fixture API and prove both directions: vulnerable endpoints are detected, ownership-enforced endpoints emit nothing, denials (including GraphQL's HTTP 200 + null field + errors shape) are never read as access, and evidence redaction works.

## Roadmap

| Version | Theme | Status |
| --- | --- | --- |
| V1 | Cross-session BOLA replay with ownership evidence | Done |
| V2 | BFLA and role-boundary tests | Done (2.0.0) |
| V3 | Tenant isolation rules | Done (3.0.0) |
| V4 | Safe workflow/state mutation | Done (4.0.0) |
| V5 | Authorization invariants | Done (5.0.0) |
| V6 | Cross-finding attack-chain composition | Done (6.0.0) |
| V7 | Additional API protocols (GraphQL, gRPC inventory) | Done (7.0.0) |
| V8 | BOPLA / mass-assignment tests | Done (8.0.0) |
| V9 | Token & session confusion checks | Done (9.0.0) |
| V10 | Authorization regression diffing across runs | Done (10.0.0) |

Per-version detail lives in [CHANGELOG.md](./CHANGELOG.md).

## Future directions

Not promised or scheduled: additional evidence models only where they can stay deterministic and conservative (for example richer GraphQL object graphs), and packaging distribution if adoption warrants it. APEX will not add credential attacks, token forging, or destructive automation.

## Limitations

APEX tests what its evidence model can attribute: resources without owner or tenant fields in their representation can show cross-session access but never confirm. GraphQL coverage is read-only object-access query fields addressed by known resources; gRPC is discovery only. Treat results as research evidence for responsible validation and reporting, not as proof without reviewing the artifacts and program scope.

## License

[MIT](./LICENSE). Contributions welcome — see [CONTRIBUTING.md](./CONTRIBUTING.md). To report a vulnerability in APEX itself, see [SECURITY.md](./SECURITY.md).
