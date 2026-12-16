# Changelog

## [10.2.0] — 2026-12-16

CLI redesign (PwnPal-style, APEX's own logo), readability first.

- Half-block truecolor banner generated offline from the APEX hexagon
  emblem (`assets/apex-logo.png`); zero new dependencies, pure ANSI
- Verdict-first scan report: plain-language summary card with aligned
  counts and state meanings, findings table
  (state · type · endpoint · owner → actor), "why" + evidence per
  finding, section cards for invariants/chains/token/protocol/diff
- `discover`/`findings`/`diff`/`evidence` get the same cards/tables
- Display flags on every command: `--plain`, `--json`,
  `--no-color`/`NO_COLOR`, `--color always|never`, `--no-banner`;
  spinner on stderr, TTY only
- Non-TTY, `--plain`, JSON and SARIF output are byte-for-byte the
  previous formats; scan behaviour and exit codes unchanged
- Friendly errors with hints; examples in `apex --help`

## [10.1.0] — 2026-12-16

Enterprise hardening pass.

- False-positive controls: config/session validation fails fast (ranges, log level, credential-free base URLs, unique session names, same-host enforcement for all sessions); `--mutation-dry-run` now plans without `--enable-mutation`
- HTTP safety: environment proxies ignored by default (`--trust-env` to opt in), streaming response-size cap, retries only for idempotent methods on transport errors/429/503 with capped Retry-After and budget accounting; state-changing requests never retried
- Redaction: credential query parameters and URL userinfo, JWTs, and key=value secrets redacted; evidence extras redacted, curl reproductions shell-quoted, per-artifact SHA-256 `manifest.json` with schema version
- Storage: schema-versioned migrations; findings primary key `(scan_id, finding_id)` so later scans never overwrite earlier findings; `apex findings --scan-id`
- Machine-readable outputs: `--format sarif` (SARIF 2.1.0), `apex --version`, documented exit codes (0/1/2)
- Packaging/CI: `py.typed`, project URLs, MANIFEST, Production/Stable classifier, Python 3.10–3.12 CI matrix with least-privilege permissions and sdist/wheel build check, enterprise deployment guide

## [10.0.0] — 2026-12-16

V10: authorization regression diffing across runs.

- Deterministic evidence baselines: finding fingerprints over type/method/endpoint/resource-kind/sessions/property-or-transition detail, excluding volatile created-resource ids, evidence paths, and timestamps; no secrets, target recorded as host only
- `apex scan --baseline-out file` writes a baseline, `--baseline file` diffs the scan against a previous baseline (new / resolved / worsened / improved / unchanged), `--fail-on-regression` exits 1 on new CONFIRMED/LIKELY or worsened findings for CI gating
- `apex diff old.json new.json` compares baselines or scan `--format json` summaries offline (text or JSON, exit 1 on regression, 2 on input errors)
- Scan results carry `scan_id`; regression diff included in JSON scan output

## [9.0.0] — 2026-12-16

V9: token & session confusion checks.

- Opt-in (`--enable-token-checks`), supplied sessions only, read-only GET identity probes; APEX never forges, modifies, signs, or brute-forces tokens
- Credential inventory per session (mechanisms, header/cookie names, SHA-256 fingerprint, unverified JWT iss/aud/exp/subject) — credential values never enter findings, reports, or evidence
- Experiments: unauthenticated control, expired token as supplied, issuer/audience mismatch against researcher-declared `identity.expected_issuer`/`expected_audience`, subject mismatch, and mixed own header/cookie credentials (credential-precedence ambiguity)
- Confirmation only against a declared expectation with reproducible identity resolution; mixed-credential precedence is `LIKELY` evidence for human judgement
- Token report in text/JSON output and SQLite; fixture profile routes (cookie-overrides-header + unchecked JWT vs enforced header-only exp/aud)

## [8.0.0] — 2026-12-16

V8: BOPLA / mass-assignment (property-level authorization).

- Deterministic candidate planning from schema evidence: protected fields (identity, role, tenant, verification, money) that are `readOnly`, absent from the request schema but present in the response, or session-derived; plainly writable non-protected fields are never candidates
- Active tests share the `--enable-mutation` opt-in and run only on self-created resources with a cleanup endpoint: baseline create + owner verification, create-with-property and PATCH experiments, confirmation from the owner's verification read (a 2xx that ignores the field is the boundary working, not a finding), verified deletion of every created resource
- Identity/tenant submitted values come from another configured session's declared identity; role values are a privileged role the owner does not hold — no invented identifiers
- Credential-like properties in representations reported as exposure evidence (`LIKELY` at most, never confirmed from presence alone)
- `BOPLA` finding type with property evidence, counted in the owner-only-write invariant; fixture notes gain vulnerable (mass-assigning) vs enforced property handling

## [7.0.0] — 2026-12-11

V7: additional API protocols.

- GraphQL surface discovery by introspection — live (`--graphql-path`) or from a researcher-supplied introspection JSON file (`--graphql-introspection-file`) when the target disables introspection; every root operation inventoried with kind, arguments, return type, and privileged-name signals, and a schema-less introspection result reported as an unexamined surface, never as safe
- Read-only object-access query replay: query fields taking exactly one required ID-like argument are replayed across every ordered owner/actor session pair with known resources and a schema-derived selection set, judged on the returned `data` payload plus ownership evidence — an HTTP 200 with a null field and errors is a denial, not a leak — and reported as `BOLA` with protocol evidence, so invariants and chains judge them alongside REST findings
- Mutations and subscriptions are inventoried and never sent; the safety governor gates GraphQL on operation kind, not the HTTP POST transport, and the endpoint is always a path on the target host
- gRPC reflection/descriptor discovery (`--grpc-descriptor-file`): `FileDescriptorSet`/`FileDescriptorProto` JSON and reflection service lists inventoried into the same operation model (method kinds, input/output types, ID-like input fields, privileged signals) — discovery only, since APEX bundles no gRPC transport; methods are never invoked and no gRPC authorization coverage is claimed
- Protocol report in text/JSON scan output and persisted per surface in SQLite; evidence curl reproductions now include the redacted request body
- Fixture API and examples extended with a GraphQL surface (vulnerable + ownership-enforced object queries, a mutation that must never be sent) and example introspection/descriptor files

## [6.0.0] — 2026-12-10

V6: cross-finding attack-chain composition.

- Declarative chain composer: links the findings a scan already collected into attack chains under researcher-declared patterns — pure analysis, no new requests, no reclassification, no new findings
- Three built-in patterns — `tenant-enumeration-to-object-access`, `function-enumeration-to-object-access`, `read-to-write-same-victim` — each requiring one actor across all steps, a finding in at most one step, and the declared evidence link between consecutive steps (tenant exposure, function enumeration, same victim owner); `UNPROVEN` findings never link
- Combined severity reasoning: all-`CONFIRMED` steps under a privilege-escalating pattern are `HIGH`, any `LIKELY` step drops to `MEDIUM`, non-escalating patterns cap at `MEDIUM` — with the reasoning named on every chain
- Every chain carries the research-evidence caveat: the link is a hypothesis for human validation against the step evidence, not proof the steps were executed as one exploit; each step names its finding, endpoint, owner, actor, and evidence directory
- Patterns are data: `--chains-file` loads a researcher-supplied JSON pattern set in place of the built-ins, `--no-chains` skips composition; the report is in JSON scan output and persisted per chain in SQLite
- Fixture quick-start extended with the expected chain report (10 `HIGH` chains on the full mutation scan, 6 without mutation, none on the enforced routes)

## [5.0.0] — 2026-12-09

V5: authorization invariants.

- Declarative invariant engine: reusable rules (owner-only-read, role-ceiling, tenant-containment, owner-only-write) evaluated over all findings the BOLA, BFLA, role-boundary, tenant-isolation, and workflow passes collected — pure analysis, no new requests, no reclassification
- Per-rule verdicts — VIOLATED, INCONCLUSIVE (only below-minimum-state evidence, e.g. UNPROVEN), HOLDS — with a rule the scan never exercised reported as not exercised, not as proven safe; each violation names the finding, endpoint, owner, and actor
- Content-sensitivity gate: violations whose underlying finding shared no sensitive fields carry a note to review what was actually exposed (or changed) before treating the violation as a confirmed authorization failure
- Rules are data: `--invariants-file` loads a researcher-supplied JSON rule set in place of the built-ins, `--no-invariants` skips evaluation; the report is in JSON scan output and persisted per rule in SQLite
- Fixture quick-start extended with the expected invariant report (all four rules VIOLATED on the vulnerable routes; owner-only-write HOLDS without `--enable-mutation`)

## [4.0.0] — 2026-12-08

V4: safe workflow/state mutation.

- Workflow planning from the spec (dry-run first): collection POST paired with single-resource GET and PATCH/PUT/DELETE transitions on the same resource path; `--mutation-dry-run` reports plans with no state-changing requests
- Opt-in mutation testing (`--enable-mutation`, off by default): create → verify → transition → cleanup cycles only on resources the scan itself created, with owner-verified ownership before any transition and verified deletion afterwards; leftovers reported, never silently dropped
- Safe payload construction: create bodies use only required fields with synthetic values and never carry identity/ownership fields; each transition changes one scalar field with a value derived from its schema and observed state
- Deterministic `WORKFLOW_MUTATION` classification — confirmation requires reproducible actor success plus the owner's verification read confirming the state changed; a 2xx with no state change is UNPROVEN
- Fixture API, examples, and sessions extended with a notes resource (vulnerable + ownership-enforced variants) for the workflow pass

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