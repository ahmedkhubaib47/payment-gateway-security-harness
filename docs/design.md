# P0+P1 Automated Test Harness — Design

Covers all 29 P0, 17 P1, and 5 P2 cases (51 total) in
`test-matrix.md`. The gateway itself is not built
yet, so the harness is
black-box and stack-agnostic: it is validated today against reference
fakes, and plugs into the real sandbox API through one adapter when that
API exists. Python 3 stdlib only — no paid services, no dependencies.

## Architecture: three layers

```
scenarios.py / scenarios_p1.py / scenarios_p2.py   51 attack scenarios (one per ID) + oracles
     |  call only the adapter interface, never HTTP directly
adapter.py     GatewayAdapter protocol
     |-- FakeGateway (fake.py)     in-memory reference target
     |-- HttpAdapter               real sandbox gateway, REST, config-driven paths
invariants.py  ledger/state oracle checked after EVERY scenario
runner.py      isolation (fresh reset per test), report (console/JSON/MD),
               exit code = release gate
```

A scenario passes only if **both** hold:
1. The attack is blocked/neutralized (response + resulting state), and
2. Ledger invariants hold: debits = credits per currency, captured ≤
   authorized, refunded ≤ captured, one idempotency key → ≤1 payment,
   no negative balances. A 403 that still moved money fails.

Oracles accept either valid secure design (reject a tampered amount *or*
ignore it and charge the server-side order total), so the harness tests
security outcomes, not one implementation choice.

## Self-validation (why the harness can be trusted)

- `fake-secure`: reference gateway with all protections on → **51/51 pass** (29 P0 + 17 P1 + 5 P2).
- `fake-vulnerable`: same gateway with protections off (client-trusted
  amounts, no ownership checks, no idempotency, unverified webhooks,
  unscoped keys, check-then-act races, stored PAN/CVV, unchained audit log…) → **0/51 pass, exit 1**. A harness
  that passes a vulnerable target is testing nothing; this one is proven
  to catch the exploits it claims to test.
- `tests/test_harness.py`: 8 unit tests locking in the above, the safety
  guard, and invariant detection.

## Fixtures (seeded per test, isolated namespace)

Two merchants (A/B), two customers, saved-card tokens bound per
customer+merchant, scoped keys (full / read-only / publishable / revoked),
one single-use coupon, funded sandbox balances, known OTP + login,
webhook signing secret. Cross-tenant tests are runnable on demand because
the "other merchant" always exists.

## Concurrency tests

Barrier-synchronized threads fire simultaneously (10 parallel full refunds,
10 parallel same-idempotency-key authorizes, concurrent coupon redemption).
Oracle: exactly one winner + invariants. Race tests are the flaky-prone
part: run once per PR, repeated (e.g. 20×) in the nightly sweep; a single
extra winner is a real finding, not flake, because the oracle is exact.

## Safety guardrails (in code, not just policy)

- HttpAdapter refuses non-local/non-sandbox hosts (only localhost,
  127.0.0.1, `*.test`, `*.local`, `*.sandbox`) and any `sk_live`/`rk_live`
  key. Own sandbox build + test cards only.
- SSRF test registers a metadata/private webhook URL with the gateway and
  asserts rejection — the harness itself never requests that URL.
- Evidence output carries statuses and amounts only; no PAN, no secrets.

## What the gateway must provide (build these in from day one)

Build these in from the start — retrofitting them later
is where security testability usually dies:

1. **Sandbox-only seed/reset endpoint** (`POST /sandbox/reset`) creating
   the fixtures above under a namespace; disabled outside sandbox.
2. **Sandbox-only oracle endpoint** (`GET /sandbox/snapshot`): payments,
   orders, ledger entries, balances. Without ledger visibility, tests can
   only check status codes, and money bugs hide behind 200s.
3. **Deterministic processor stub** with fault modes, at minimum
   `timeout_after_charge` (charge recorded, response lost) — PG-STATE-05
   is untestable against a well-behaved processor.
4. **Webhook signing** HMAC-SHA256 over `timestamp.payload`, 5-minute
   tolerance, event-ID deduplication (the harness signs/forges/replays).
5. **Idempotency-Key required** on authorize/capture/refund/payout, with
   payload-fingerprint conflict detection (PG-IDEM-01/02/04).
6. **Integer minor units** for money everywhere; floats/strings rejected.
7. **Scoped API keys** (full/read/publishable) with immediate revocation.
8. **Payout-account change** requires re-authentication + cooling-off hold.

Proposed REST shape is the default path map in `adapter.py`
(`HttpAdapter.DEFAULT_PATHS`); if the gateway chooses different routes,
only `config.json` paths change — scenarios do not.

## CI / release gate

- Per PR: `--suite p0` against the sandbox build. Exit 1 blocks merge.
- Nightly / pre-release: `--suite all` (P0+P1) + race tests repeated.
  P1 failure blocks release; accepted-risk needs a written maintainer note.
- Reports: `--json` for tooling/finding tracker, `--md` for humans.
  Finding record = test ID + severity + evidence lines from the report.

## Coverage map

| Group | IDs | Count |
|---|---|---|
| Amount/order integrity | PG-AMT-01…05 | 5 |
| Ownership/IDOR | PG-IDOR-01…04 | 4 |
| State machine/races/timeout | PG-STATE-01…05 | 5 |
| Idempotency/replay | PG-IDEM-01…04 | 4 |
| Webhooks/redirect/SSRF | PG-WHK-01…06 | 6 |
| Auth/keys/sessions | PG-AUTH-01…05 | 5 |
| Fraud/abuse (card testing, velocity/KYC, 3DS forgery, double recovery) | PG-FRD-01…04 | 4 |
| API (injection, XSS, CSRF/CORS, export abuse, error leakage) | PG-API-01…05 | 5 |
| Client (bundle secrets, open redirect) | PG-CLT-01…02 | 2 |
| Data (PAN/CVV storage, PII exposure) | PG-DATA-01…02 | 2 |
| Audit/admin | PG-LOG-01, PG-ADMIN-01 | 2 |
| Infra (headers, dependency hygiene) | PG-INFRA-01…02 | 2 |
| Resilience (outage/reconciliation, duplicate settlement, clock skew/expiry, rounding, load burst) | PG-RES-01…05 | 5 |
| **Total** | | **51** |

## Known limits (honest)

- HttpAdapter is untested against a real gateway — none exists yet. Its
  request shape follows the proposed API above; first integration task is
  reconciling paths/payloads, then re-running the vulnerable-fake check
  equivalents against the sandbox.
- CLT-01 scans the client bundle the adapter exposes; against the real
  app this must be the built mobile/web bundle artifact, not a served
  config. AUTH-01 covers served config.
- INFRA-02 is manifest hygiene (lockfile, exact pins, scanner configured),
  not CVE matching — pip-audit/npm audit in CI must back it up.
- INFRA-01 checks security headers/debug leakage, not the TLS handshake;
  add a TLS scan (testssl.sh) once a sandbox HTTPS endpoint exists.
- DATA-01 scans the oracle snapshot + app logs for PAN/CVV; it proves
  non-persistence only where the oracle can see. Real DB/log inspection
  joins at integration.
- Timing side-channels (signature comparison) remain untested — not faked.
- RES-05 is a burst-shape check against the reference fake (shedding,
  error shape, money-endpoint survival), not a load test. A real gateway
  needs a staging load run with production-like limits before any
  capacity claim.
- P2 needs fault-injection surface in the sandbox: processor outage
  toggle, clock offset, reconciliation report, settlement run/import.
  Without it, RES-01/02/03 cannot run against a real build.
