# Contributing to APEX

Contributions must preserve APEX's core properties: deterministic behavior, evidence-backed findings, conservative safety defaults, and no secret leakage.

1. Create a virtual environment and install `.[dev]`.
2. Add focused tests for every behavior change, including redaction and safety cases where relevant.
3. Run `pytest -q`, `ruff check src tests`, and `mypy src`.
4. Do not add telemetry, cloud dependencies, AI features, or state-changing automation without a documented, reviewed need.
5. Do not submit real credentials, target data, or evidence from systems without permission.

Please use the issue templates and keep pull requests narrowly scoped.
