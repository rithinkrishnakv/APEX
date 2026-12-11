<p align="center">
  <img src="./assets/Apex-banner.png" alt="APEX — Authorization Pentesting Explorer" width="100%">
</p>

<p align="center">
  <a href="https://github.com/rithinkrishnakv/APEX/actions/workflows/tests.yml"><img src="https://github.com/rithinkrishnakv/APEX/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
</p>

# APEX

APEX is a lightweight, deterministic API authorization research engine for **authorized** testing. V1 actively replays a resource request made under Session A with Session B's credentials, then evaluates the response with ownership evidence, repeatability, and sanitized artifacts. V2 adds function-level (BFLA) and role-boundary testing: privileged operations discovered from the specification are replayed across every configured role session and judged against a role expectation matrix built from session identity metadata. V3 adds tenant-isolation rules: resources are replayed across sessions of different declared tenants and judged on the tenant fields the response carries. V4 adds safe workflow/state-mutation testing: guarded, reversible create → verify → transition → cleanup cycles on resources the scan itself creates, so authorization checks cover state transitions without ever touching resources the researcher did not create. V5 adds a declarative authorization-invariant engine: reusable rules (owner-only access, role ceilings, tenant containment) evaluated across all the evidence the earlier modules collected, with a clear per-rule violation report. V6 adds cross-finding attack-chain composition: individual findings are linked into chains wherever a declarative pattern's evidence conditions hold — tenant enumeration feeding object access, privileged-function use feeding object access, read access against a victim feeding write access against the same victim — with combined severity reasoning, presented as research evidence for human validation, not proof of a single exploit path. V7 adds additional API protocols: GraphQL surfaces are discovered by introspection and their read-only object-access query fields are replayed across sessions under the same ownership-evidence rules as REST BOLA, while gRPC surfaces are discovered from reflection/descriptor artifacts into the same operation inventory for manual follow-up.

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

## What V4 adds

- Plans create → verify → transition → cleanup workflow cycles from the specification **before any request is sent**: a collection `POST` is paired with the single-resource `GET` on the same path and the `PATCH`/`PUT`/`DELETE` endpoints on that resource. `--mutation-dry-run` reports the plans and sends no state-changing request at all.
- Mutation testing is **off by default** and requires the explicit `--enable-mutation` opt-in. State-changing requests are sent only against resources the scan itself created in the same run, and only after the owner's verification read establishes the created resource belongs to the owner session.
- Create payloads use only `required` schema fields with synthetic values and never carry identity/ownership fields (`user_id`, `tenant_id`, `role`, …): ownership must come from the authenticated session, never from a client-supplied claim. Each transition changes exactly one scalar field, with the replacement value derived from the field's schema and its observed current value (an enum moves to a different member, a string becomes a synthetic marker, a number increments, a boolean flips).
- Reports `WORKFLOW_MUTATION` only when a session other than the owner reproducibly applies a transition **and the owner's verification read afterwards confirms the state actually changed**. A `2xx` that leaves the resource unchanged is `UNPROVEN`; a denied actor is not a finding.
- Every created resource is cleaned up by the owner afterwards and the deletion is verified with a read; a resource whose cleanup cannot be verified is reported as a leftover, never silently dropped. A `DELETE` cleanup endpoint is required for a plan to exist at all — a workflow APEX cannot clean up is never executed — and cleanup `DELETE`s are gated on the run's own created-resource registry, so a known resource can never be deleted.
- Records the planned workflow, the transition and its before/after state, the state-change evidence, and the cleanup outcome in each workflow finding's evidence metadata.

## What V5 adds

- Evaluates declarative authorization invariants over the findings every earlier module collected — no new requests, no reclassification. The four built-in rules are `owner-only-read` (violated by `BOLA`), `role-ceiling` (violated by `BFLA` and `ROLE_BOUNDARY`), `tenant-containment` (violated by `TENANT_ISOLATION`), and `owner-only-write` (violated by `WORKFLOW_MUTATION`).
- Reports one verdict per rule: `VIOLATED` when a finding of a covered type meets the rule's minimum state (default `LIKELY`), `INCONCLUSIVE` when the only matching findings sit below it (the access was observed but the evidence cannot attribute it), and `HOLDS` when no finding of a covered type was produced. A rule the scan never exercised says so explicitly instead of claiming safety it did not test.
- Each violation names the exact finding, endpoint, owner, and actor behind it, with a human-readable summary. A violation whose underlying finding shared no sensitive fields carries a content-sensitivity note — a privileged function that returns identical non-sensitive content to every caller can confirm as `BFLA` under body equivalence, and the report flags that for human review instead of presenting it as a confirmed leak of privileged data.
- Rules are data, not code: `--invariants-file rules.json` loads a researcher-supplied JSON array of rule objects (`name`, `description`, `finding_types`, optional `minimum_state`) evaluated in place of the built-in set, and `--no-invariants` skips the evaluation entirely. The report is included in JSON scan output and persisted per rule in SQLite alongside the findings.

## What V6 adds

- Composes the findings a scan already collected into attack chains under declarative patterns — pure analysis, no new requests, no reclassification, no new findings. The three built-in patterns are `tenant-enumeration-to-object-access` (a `TENANT_ISOLATION` finding whose tenant evidence names a foreign tenant, followed by a `BOLA` against an object owned by a session of that tenant), `function-enumeration-to-object-access` (a `BFLA` or `ROLE_BOUNDARY` finding, followed by a `BOLA` by the same actor), and `read-to-write-same-victim` (a `BOLA` followed by a `WORKFLOW_MUTATION` against the same victim owner).
- Every chain is one actor's story: all steps share the same actor session, each consecutive pair satisfies the pattern's declared evidence link (tenant exposure, function enumeration, or same victim owner), and a finding takes at most one step in a chain. `UNPROVEN` findings never link — evidence that cannot attribute an access cannot support a composed claim either.
- Combined severity is reasoned from the steps, not asserted: a chain of `CONFIRMED` steps under a privilege-escalating pattern is `HIGH`, a chain with any `LIKELY` step drops to `MEDIUM`, and a non-escalating pattern caps at `MEDIUM`. The severity reason names the step states and the boundary crossed.
- Every chain carries the same caveat in its record and in the text output: the composition is research evidence, not proof — the link is a hypothesis for human validation against the step evidence, and APEX does not claim the steps were executed as a single exploit. Each step names its finding, endpoint, owner, and actor, and points at that finding's evidence directory.
- Patterns are data, not code: `--chains-file patterns.json` loads a researcher-supplied JSON array of pattern objects (`name`, `description`, `sequence`, `links`, optional `minimum_state`, `escalates_privilege`) composed instead of the built-in set, and `--no-chains` skips the composition entirely. The report is included in JSON scan output and persisted per chain in SQLite alongside the findings.

## What V7 adds

- Inventories a GraphQL surface from introspection — live against the target (`--graphql-path /graphql`) or from a researcher-supplied introspection JSON file (`--graphql-introspection-file`) when the target disables introspection. Every root operation is inventoried with its kind, arguments, return type, and privileged-name signals; a surface whose introspection yields no schema is reported as **not examined**, never as empty or safe.
- Executes exactly one operation shape: a **query** field taking exactly one required ID-like argument, addressed with a researcher-supplied known resource (`order(id:)`, `secureOrder(orderId:)`), with a selection set built deterministically from the schema's scalar fields (fields with required arguments are skipped; APEX never invents argument values). Each testable field is replayed for every ordered owner/actor session pair, mirroring the tenant pass's both-directions rule.
- Judges access on the returned `data` payload and ownership evidence, never on the HTTP status alone: a denied GraphQL field commonly answers HTTP 200 with `data: {field: null}` and an `errors` array, and that is the boundary working. Confirmation requires reproducible actor access to the owner's representation plus high-confidence ownership evidence — the V1 BOLA standard — and the finding reuses the `BOLA` type with protocol evidence attached, so the V5 invariant and V6 chain passes judge it alongside REST findings.
- **Mutations and subscriptions are inventoried and never sent.** A GraphQL mutation is state-changing by definition, whatever its name suggests; the safety governor gates on the operation kind, not the HTTP POST transport. The GraphQL endpoint is always a path on the sessions' own target host, never a URL a schema or file could redirect elsewhere.
- Inventories a gRPC surface from a reflection/descriptor artifact (`--grpc-descriptor-file`: a `FileDescriptorSet` or `FileDescriptorProto` in JSON form, or a reflection `list_services` response) into the same operation model — method kinds (unary/streaming), input/output types, ID-like input fields, privileged-name signals. APEX bundles no gRPC transport, so methods are **discovery only**, marked as such per operation for manual follow-up; V7 does not invoke them and does not claim gRPC authorization coverage.
- The protocol report (inventories, per-operation testability notes, experiment count) is included in text and JSON scan output and persisted per surface in SQLite. Evidence for a GraphQL finding carries the query document, and the generated curl reproduction now includes the redacted request body so the experiment can actually be replayed.

APEX still does not automate destructive requests against resources it did not create, tenant workflow testing, browser traffic capture, or YAML parsing. These are deliberate future extension points, not claimed capabilities.

## Safety

Use APEX only on APIs you own or are explicitly authorized to assess. The default safety policy permits only `GET`, `HEAD`, and `OPTIONS`, enforces a same-host two-session model, disables redirect following, retains TLS verification, limits responses to 1 MiB, rate limits at 5 requests/second, and caps scans at 500 requests. State-changing requests are disabled by default and require the explicit `--enable-mutation` opt-in; when enabled they run only against resources the scan itself created, with owner-verified ownership before any transition and verified cleanup afterwards. GraphQL testing is opt-in by naming the endpoint path, sends only read-only query operations (mutations and subscriptions are inventoried, never sent), and gRPC descriptor inventory sends no requests at all. Secrets are redacted from logs, JSON metadata, HTTP artifacts, and generated curl examples.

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

With mutation testing explicitly enabled, the same scan also runs the V4 workflow pass:

```bash
apex scan --spec examples/openapi.json --session examples/session-a.json --session examples/session-b.json --session examples/session-admin.json --enable-mutation
```

- **12 WORKFLOW_MUTATION** — `PATCH` and `DELETE` on `/api/notes/{note_id}` applied by every session other than the note's creator (6 ordered session pairs × 2 transitions), all `CONFIRMED`, every created note verified deleted afterwards
- **No findings** for `/api/secure/notes/{note_id}` — the ownership-enforced transitions deny every non-owner, and the owner still cleans each note up
- `--mutation-dry-run` (with `--enable-mutation`) prints the two planned cycles — `[note] POST /api/notes -> GET /api/notes/{note_id} -> PATCH … (status) -> DELETE … -> DELETE … (cleanup)` and its `/api/secure/notes` twin — and sends no state-changing request

Every scan also ends with the V5 invariant report, evaluated over the findings above:

```text
[+] Authorization invariants:
    [VIOLATED] owner-only-read: 2 violation(s) — FINDING-0001, FINDING-0002
    [VIOLATED] role-ceiling: 4 violation(s) — FINDING-0007, FINDING-0008, FINDING-0009, FINDING-0010
    [VIOLATED] tenant-containment: 4 violation(s) — FINDING-0003, FINDING-0004, FINDING-0005, FINDING-0006
    [VIOLATED] owner-only-write: 12 violation(s) — FINDING-0011 … FINDING-0022
```

Without `--enable-mutation` the same scan reports `owner-only-write` as `HOLDS` (no workflow findings were produced, so the rule was not exercised) while the other three rules still report `VIOLATED`. A scan of only the enforced routes reports all four rules as `HOLDS`.

Every scan also ends with the V6 chain report, composed over the same findings:

```text
[+] Attack chains:
    [HIGH] tenant-enumeration-to-object-access: CHAIN-0001 (FINDING-0006 -> FINDING-0001)
    [HIGH] tenant-enumeration-to-object-access: CHAIN-0002 (FINDING-0006 -> FINDING-0002)
    [HIGH] function-enumeration-to-object-access: CHAIN-0003 (FINDING-0008 -> FINDING-0001)
    [HIGH] function-enumeration-to-object-access: CHAIN-0004 (FINDING-0008 -> FINDING-0002)
    [HIGH] function-enumeration-to-object-access: CHAIN-0005 (FINDING-0010 -> FINDING-0001)
    [HIGH] function-enumeration-to-object-access: CHAIN-0006 (FINDING-0010 -> FINDING-0002)
    [HIGH] read-to-write-same-victim: CHAIN-0007 (FINDING-0001 -> FINDING-0011)
    [HIGH] read-to-write-same-victim: CHAIN-0008 (FINDING-0001 -> FINDING-0012)
    [HIGH] read-to-write-same-victim: CHAIN-0009 (FINDING-0002 -> FINDING-0011)
    [HIGH] read-to-write-same-victim: CHAIN-0010 (FINDING-0002 -> FINDING-0012)
```

All ten chains are `HIGH` — every step is `CONFIRMED` and every pattern crosses a privilege boundary. Without `--enable-mutation` the same scan composes the first six chains only (no workflow findings exist for the read-to-write pattern); a scan of only the enforced routes composes none.

The fixture API also serves a GraphQL surface; adding `--graphql-path /graphql` to the same scan inventories it by introspection and replays its object-access query fields:

```text
[+] Protocol surfaces:
    graphql surface from live introspection: 5 operation(s), 2 testable
      [graphql] query order(id: ID!) -> Order (testable)
      [graphql] query secureOrder(id: ID!) -> Order (testable)
      [graphql] query adminUsers() -> [User] (inventory only)
      [graphql] mutation deleteOrder(id: ID!) -> Boolean (inventory only)
      [graphql] subscription orderUpdated(id: ID!) -> Order (inventory only)
    8 cross-session protocol experiment(s) run
```

- **4 additional BOLA findings** on `/graphql#order` — order 1 read by session-b and session-admin, order 2 read by session-a and session-admin, all `CONFIRMED`
- **No findings** for `secureOrder` — it enforces ownership and denies the GraphQL way (HTTP 200, `data: {secureOrder: null}`, an `errors` array), which APEX correctly reads as a denial, not a leak
- `deleteOrder` and `orderUpdated` are inventoried and **never sent**; `adminUsers` takes no resource argument, so it is inventoried with its privileged-name signal and not executed
- `--graphql-introspection-file examples/graphql-introspection.json` produces the same result without live introspection, and `--grpc-descriptor-file examples/grpc-descriptor.json` inventories the example `OrderService` (3 methods, discovery only, zero requests)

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

Scan tuning options: `--rate-limit`, `--max-requests`, `--timeout`, `--concurrency` (reserved for the V1 sequential scheduler), `--repeats`, `--output-dir`, and `--database`. Mutation testing is opt-in: `--enable-mutation` turns on the V4 workflow pass, and `--mutation-dry-run` plans the cycles without sending any state-changing request. Invariant evaluation is on by default: `--no-invariants` skips it, and `--invariants-file` loads a researcher-supplied JSON rule set in place of the built-in rules. Chain composition is on by default: `--no-chains` skips it, and `--chains-file` loads a researcher-supplied JSON pattern set in place of the built-in patterns. Protocol surfaces are opt-in: `--graphql-path` names the GraphQL endpoint to introspect and test, `--graphql-introspection-file` supplies a saved introspection result instead, and `--grpc-descriptor-file` inventories a gRPC reflection/descriptor artifact without invoking any method.

## Finding states

| State | Meaning |
| --- | --- |
| `CONFIRMED` | Session A accessed its object, Session B could reproducibly access it, and high-confidence ownership evidence ties the object to A. For function tests: a session outside the role boundary reproducibly invoked the function and received the privileged baseline response (BFLA), or reproducibly received data whose ownership evidence names another session (ROLE_BOUNDARY). For tenant tests: a session in another tenant reproducibly received data whose tenant fields name a foreign tenant (TENANT_ISOLATION). For workflow tests: a session other than the owner reproducibly applied a state transition to the owner's self-created resource and the owner's verification read confirms the state changed (WORKFLOW_MUTATION). For GraphQL tests: a session other than the owner reproducibly received the field's `data` payload for the owner's known resource, with ownership evidence tying it to the owner (BOLA with protocol evidence). |
| `LIKELY` | Cross-session access and ownership evidence exist, but not every replay succeeded. |
| `UNPROVEN` | Cross-session access exists but the engine cannot reliably establish object ownership. |
| `FALSE_POSITIVE` | The experiment did not establish accessible unauthorized data; such results are not emitted as scan findings. |

## Invariant reports

An invariant report is a second-layer judgement over a scan's findings, not a finding itself: it says which declared authorization expectations the collected evidence violates. Each rule reports one status:

| Status | Meaning |
| --- | --- |
| `VIOLATED` | At least one finding of a covered type meets the rule's minimum state (`LIKELY` by default). Each violation names the finding, endpoint, owner, and actor. |
| `INCONCLUSIVE` | The only matching findings sit below the minimum state — cross-session access was observed, but the evidence cannot attribute it (for example an `UNPROVEN` finding whose ownership is not established). |
| `HOLDS` | No finding of a covered type was produced. When the scan produced no matching findings at all, the report notes the rule was not exercised rather than claiming it was proven safe. |

A violation whose underlying finding shared no sensitive fields carries a content-sensitivity note: review what was actually exposed (or, for a state transition, what actually changed) before treating it as a confirmed authorization failure.

## Attack chains

An attack-chain report is a second-layer composition over a scan's findings, not a finding itself: it says which independently collected findings link into a plausible escalation path for one actor. Each chain records its pattern, its steps in order (each step naming its finding, endpoint, owner, actor, and evidence directory), the evidence link between consecutive steps, and a combined severity with its reasoning:

| Severity | Meaning |
| --- | --- |
| `HIGH` | Every step is `CONFIRMED` and the pattern crosses a privilege boundary (tenant enumeration to object access, privileged-function use to object access, read to write against the same victim). |
| `MEDIUM` | At least one step is `LIKELY` rather than `CONFIRMED`, or the pattern does not cross a privilege boundary. |
| `LOW` | A non-escalating pattern whose weakest step is `LIKELY`. |

A chain never reclassifies its steps and never claims the steps were executed as one exploit: the link is a hypothesis for human validation against the step evidence, stated as a caveat on every chain. `UNPROVEN` findings never link, and a scan whose findings satisfy no pattern reports that explicitly instead of claiming no escalation is possible.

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
          ↓
declarative invariant evaluation over all collected findings → per-rule violation report
          ↓
declarative attack-chain composition over all collected findings → per-chain severity report
          ↑
GraphQL introspection → operation inventory → read-only query replay (same sessions/evidence)
gRPC reflection/descriptor artifact → operation inventory (discovery only, never invoked)
```

The modules under `src/apex/verification`, `properties`, `mutation`, `findings`, and `protocols` form the intended extension seams for workflow tests and additional protocols.

## Test and quality checks

```bash
pytest -q
ruff check src tests
mypy src
```

The integration tests start the local Flask API and prove that the vulnerable endpoint is detected, the ownership-enforced endpoint is not emitted, dynamic response fields normalize, evidence redaction works, and the V2 function tests confirm BFLA on the unchecked admin function, confirm the role-boundary leak on the admin-owned export, and emit nothing for the role-enforced function. The V3 tenant tests confirm cross-tenant leaks on the order and tenant-user routes in both directions, emit nothing for the tenant-enforced routes, and never flag same-tenant sessions or sessions without tenant metadata. The V4 workflow tests confirm `PATCH` and `DELETE` transitions on the vulnerable note route for every ordered session pair, emit nothing for the ownership-enforced note route, prove the dry run plans without sending state-changing requests, prove the pass stays off by default, and prove every created note is cleaned up with no leftovers. The V5 invariant tests prove each finding type violates exactly its rule, that `UNPROVEN` evidence leaves a rule `INCONCLUSIVE` rather than violated, that a rule with no matching findings reports `HOLDS` with a not-exercised note, that the content-sensitivity gate flags violations sharing no sensitive fields, that custom rule files replace the built-in set, and that a full fixture scan violates all four rules with the documented counts while a secure-only scan holds them all. The V6 chain tests prove each built-in pattern links exactly its intended steps (tenant enumeration to object access, privileged-function use to object access, read to write against the same victim), that steps must share one actor and the declared link evidence, that `UNPROVEN` and `FALSE_POSITIVE` findings never link, that the severity reasoning drops a `LIKELY` chain to `MEDIUM` and caps a non-escalating pattern at `MEDIUM`, that custom pattern files replace the built-in set, and that a full fixture scan composes ten `HIGH` chains with the documented step pairs while a secure-only scan composes none. The V7 protocol tests prove only object-access query fields are testable (mutations, subscriptions, multi-argument and non-object fields are inventoried with their reasons), that a GraphQL denial shape (HTTP 200, null field, errors) is never read as access, that the fixture scan confirms the vulnerable `order` field in both directions and emits nothing for the enforced `secureOrder`, that the mutation is never sent and fixture state is untouched, that disabled introspection is reported as an unexamined surface, and that a gRPC descriptor inventories its methods with zero requests made.

## Limitations

APEX uses explicit session identity metadata and available API owner fields as evidence; it does not infer authorization intent from status codes alone. It currently tests GET endpoints with OpenAPI path parameters and conservative known-resource matching, plus read-only function-level endpoints identified by specification privilege signals. Role expectations come only from researcher-supplied identity metadata, configured privileged roles, and declared security scopes — never from observed responses. Tenant boundaries come only from researcher-supplied `tenant_id` metadata, and a tenant finding requires tenant fields in the response naming a foreign tenant — a resource whose representation carries no tenant fields can show cross-tenant access but never confirms as a tenant leak. Workflow mutation is opt-in (`--enable-mutation`) and only ever touches resources the scan created itself: a plan needs a `DELETE` cleanup endpoint, a create step whose ownership the owner session verifies, and a transition field whose replacement value can be derived safely — a cycle that cannot be verified or cleaned up is abandoned, never forced. Invariant rules are researcher-declared expectations evaluated over the findings a scan already collected: they send no requests, reclassify no finding, and a rule whose covered finding types never appear is reported as not exercised, not as proven safe. Chain patterns are researcher-declared compositions over the same findings: they send no requests, reclassify no finding, and create no new finding — a chain is a hypothesis for human validation against the step evidence, and a scan whose findings satisfy no pattern reports that explicitly rather than claiming no escalation is possible. GraphQL testing covers read-only object-access query fields addressed by known resources only: mutations and subscriptions are never sent, fields needing invented argument values are not tested, and a schema that cannot be introspected (and is not supplied as a file) leaves the surface unexamined rather than proven safe. gRPC support is discovery only — descriptor/reflection artifacts are inventoried, methods are never invoked, and no gRPC authorization coverage is claimed. It does not send destructive or state-changing requests against resources it did not create. Treat results as research evidence for responsible validation and reporting, not as proof without reviewing the artifacts and program scope.

## Roadmap

- V2: BFLA and role-boundary tests — **done** (2.0.0)
- V3: tenant isolation rules — **done** (3.0.0)
- V4: safe workflow/state mutation — **done** (4.0.0)
- V5: authorization invariants — **done** (5.0.0)
- V6: cross-finding attack-chain composition — **done** (6.0.0)
- V7: additional API protocols — **done** (7.0.0)
- V8 (proposed): BOPLA / mass-assignment (property-level authorization) tests
- V9 (proposed): token & session confusion checks (cross-session token replay, audience/issuer mismatch evidence)
- V10 (proposed): authorization regression diffing across runs (evidence baselines)
