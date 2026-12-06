# Local intentionally vulnerable API

This Flask application exists solely for APEX tests and demonstrations. It has one deliberately vulnerable cross-user order route and one ownership-enforced route, plus three function-level routes used by the V2 tests: an admin user listing with no role check (BFLA), an admin report function that enforces the admin role, and an admin-owned export that any authenticated session receives (role boundary). The fixture sessions are `token-a` (alice, member), `token-b` (bob, member), and `token-admin` (carol, admin). Never expose it to an untrusted network.

Run with `python app.py`, then use the example sessions and specification from the repository root.
