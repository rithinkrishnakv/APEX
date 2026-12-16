# APEX enterprise deployment guide

## Safety contract
- Authorized targets only. Read-only by default; mutation/BOPLA require
  `--enable-mutation` and touch only self-created, cleanup-verified
  resources. Token checks require `--enable-token-checks`, use supplied
  sessions only, and never forge or modify tokens.
- Same-host sessions, host allowlist (fail-closed), TLS verification on,
  no redirect following, 5 req/s and 1000-request defaults, response cap.
- Environment proxies are ignored unless `--trust-env` is passed.
- Retries: idempotent methods only, on transport errors or 429/503,
  capped Retry-After, counted against the request budget.
  State-changing requests are never retried.

## CI gating
```bash
apex scan --spec openapi.json --session a.json --session b.json \
  --baseline baseline.json --fail-on-regression --format sarif > apex.sarif
```
Exit codes: `0` no confirmed finding / no regression, `1` confirmed
finding or regression (with `--fail-on-regression`), `2` input or
configuration error. Commit `baseline.json` (secret-free fingerprints)
and review diffs like snapshot tests.

## Evidence handling
Evidence directories carry `manifest.json` (SHA-256 per artifact),
redacted requests/responses, and a reproduction script with credentials
redacted. Session files and evidence stay out of source control; review
before sharing. SQLite stores scan metadata, findings (per-scan,
migration-versioned), invariant/chain/protocol/token reports.

## Configuration validation
Out-of-range rate/timeout/repeats/concurrency/log-level and credential-
bearing base URLs fail fast with exit code 2. `concurrency` is fixed at
1 by design: determinism over speed.

## Limitations
APEX confirms only what its evidence model can attribute (explicit
identity/owner/tenant/role evidence). gRPC is inventory-only. Results
are research evidence for responsible validation, not proof.
