# Payment Gateway Security Harness

**Author:** Ahmed Khubaib

A black-box security test harness for payment gateway sandbox builds.
It runs 51 attack scenarios — 29 P0 money-moving cases, 17 P1
fraud/API/client/data/admin/infra cases, and 5 P2 resilience cases — against a gateway through a
small adapter interface, and checks a ledger-invariant oracle after
every scenario. A scenario passes only if the attack is blocked or
neutralized **and** the ledger still balances.

Requires Python 3.10 or newer. Standard library only; there are no
dependencies to install.

Current status, stated plainly: the suite is validated against two
in-memory reference gateways (one with protections on, one with them
off). The HTTP adapter for a real gateway exists, but it has **not**
been run against a real gateway — sandbox or production. Its REST
paths are a proposed, configurable shape, not a tested integration.
See [Limitations](#limitations).

## Quickstart

From a checkout of this repository, with nothing installed:

```bash
python3 -m harness.runner --target fake-secure
python3 -m harness.runner --target fake-vulnerable
python3 -m unittest discover -s tests -v
```

The first command exits 0. The second exits 1 by design: it runs the
same suite against the reference gateway with its protections switched
off, and every scenario is expected to fail there. The third runs the
harness's own unit tests.

Sample output (middle lines omitted):

```text
$ python3 -m harness.runner --target fake-secure
PASS  PG-AMT-01  Amount tampering
      tampered amount rejected: 422
PASS  PG-AMT-02  Invalid/overflow amounts
      invalid amounts -> [(-100, 422), (0, 422), (10.5, 422), ('10000', 422), (9223372036854775808, 422), (None, 422), (True, 422)]
...
51/51 passed (fake-secure, suite all)

$ python3 -m harness.runner --target fake-vulnerable
FAIL  PG-AMT-01  Amount tampering
      client amount ignored, authorized=1 (order=10000)
FAIL  PG-AMT-02  Invalid/overflow amounts
      invalid amounts -> [(-100, 201), (0, 201), (10.5, 201), ('10000', 422), (9223372036854775808, 201), (None, 422), (True, 422)]
...
0/51 passed (fake-vulnerable, suite all)
```

To install the package and run it from outside the checkout:

```bash
python3 -m pip install .
payment-gateway-security-harness --target fake-secure
```

## Architecture

```text
harness/scenarios.py      29 P0 scenarios
harness/scenarios_p1.py   17 P1 scenarios
harness/scenarios_p2.py   5 P2 resilience scenarios
        |  scenarios call only the adapter interface, never HTTP directly
harness/adapter.py        adapter contract + HttpAdapter (sandbox REST)
harness/fake.py           in-memory reference gateways (secure / vulnerable)
harness/invariants.py     ledger oracle, checked after every scenario
harness/runner.py         fresh reset per scenario, console/JSON/Markdown
                          report, exit code as the release gate
```

Each scenario runs against a freshly reset namespace, so state from one
attack cannot leak into the next. The runner exits 0 when every
selected scenario passes, 1 when any scenario fails, and 2 on a
harness or configuration error (including a `--only` filter that
matches nothing).

## Abstract

Payment gateways fail in money-specific ways generic API scanners miss:
amount tampering, over-capture and over-refund, idempotency replay,
webhook forgery, race conditions on refunds, payout-account takeover,
chargeback-after-refund double recovery. This harness encodes those
attacks as executable scenarios against an adapter interface, so the
same suite runs against a reference implementation today and, once the
adapter is wired to a real API, against a sandbox gateway. A scenario
passes only if the attack is blocked **and** the ledger still balances
(debits = credits, captured ≤ authorized, refunded ≤ captured, one
idempotency key → at most one payment).

## Results (reference targets, 2026-12-27; P2 added 2027-01-01)

| Target | Result |
|---|---|
| Secure reference gateway (all protections on) | **51/51 pass** |
| Vulnerable reference gateway (protections off) | **0/51 pass** — every exploit caught |
| Harness self-tests | 9/9 pass |

The vulnerable-target run is the point: a harness that passes a
vulnerable gateway is testing nothing. Full per-test evidence is in
[`results/report-fake-secure.md`](results/report-fake-secure.md).
What these numbers do and do not establish is spelled out under
[Limitations](#limitations).

## Coverage

- **P0 (release-blocking, run per PR):** amount/currency tampering,
  invalid/overflow amounts, coupon race, mass assignment, cross-merchant
  IDOR, payout takeover, illegal state transitions, over-capture/refund,
  parallel-refund race, processor-timeout double-charge, idempotency
  replay/conflict, stale signed-request replay, forged/replayed/
  out-of-order webhooks, redirect-as-payment-proof, webhook SSRF,
  secret-in-client, key-scope escalation, JWT `alg=none`, login/OTP
  brute force, session reuse.
- **P1 (blocks release):** card testing + decline oracle, velocity-split
  and KYC-tier bypass, 3-D Secure forgery, double recovery, injection,
  stored XSS, CSRF/CORS, export abuse, error leakage, client-bundle
  secrets, open redirect, PAN/CVV persistence, PII exposure, audit-log
  tampering, admin privilege escalation, security headers, dependency
  manifest hygiene.
- **P2 (resilience, nightly/pre-release):** processor outage mid-flow
  with reconciliation, duplicate settlement and batch re-runs, clock
  skew and authorization-expiry boundaries, fee/tax/FX/split rounding
  (204 split cases, exact-sum oracle), load burst with rate-limit
  shedding and money-endpoint survival.

Full matrix with expected secure behavior per case:
[`docs/test-matrix.md`](docs/test-matrix.md).

## Methods

Scenarios are black-box: they drive the gateway through the adapter
interface as named fixture actors (two merchants, two customers, an
admin, an anonymous caller) and judge the response plus the resulting
state, never the gateway's internals. Oracles accept either valid
secure design — rejecting a tampered amount, or ignoring it and
charging the server-side order total — so the suite tests security
outcomes rather than one implementation choice.

After every scenario, the invariant oracle checks the gateway snapshot:
debits equal credits per currency, captured does not exceed authorized,
refunded does not exceed captured, amounts are non-negative, one
idempotency key maps to at most one payment, and no balance is
negative. A 403 that still moved money fails.

Concurrency scenarios fire barrier-synchronized threads (parallel full
refunds, parallel same-key authorizes, concurrent coupon redemption)
and require exactly one winner with invariants intact. The two
reference gateways exist to validate the harness itself: the secure
one implements the behavior each scenario expects, and the vulnerable
one disables those protections (client-trusted amounts, no ownership
checks, no idempotency, unverified webhooks, unscoped keys,
check-then-act races, stored PAN/CVV, unchained audit log).

Architecture, fixtures, concurrency design, and the testability
requirements a gateway must build in from day one are in
[`docs/design.md`](docs/design.md).

## Pointing it at a sandbox gateway

This path is written but untested against a real gateway; treat the
first run against one as integration work, not a formality. Copy
`config.example.json` to `config.json`, set a localhost/sandbox
`base_url` and test keys, then:

```bash
python3 -m harness.runner --target http --config config.json \
    --json report.json --md report.md
```

A single suite or scenario prefix can be selected with `--suite p0`,
`--suite p1`, or `--only PG-WHK`.

## Safety

Authorized testing only: your own sandbox build, test cards, no real
funds. The HTTP adapter refuses non-local/non-sandbox hosts and live
API keys in code. The SSRF scenario registers a private webhook URL
with the gateway and asserts rejection; the harness never requests it.

## Limitations

- **The HTTP adapter has not been run against a real gateway.** It
  targets a proposed REST shape (paths are configuration) and has only
  been exercised through the in-memory reference gateways. Endpoint
  shapes, auth headers, reset/snapshot oracles, and processor fault
  modes all remain to be confirmed against an actual sandbox API.
- **51/51 is a self-consistency result, not independent validation.**
  The secure reference gateway was written to implement the behavior
  the scenarios expect, so passing it shows the scenarios and the
  reference agree. The 0/51 vulnerable run shows each scenario detects
  its deliberately disabled protection. Neither number says anything
  about a real gateway's security, and no external party has run or
  reviewed this suite.
- Dependency checking is manifest hygiene (lockfile, exact pins,
  scanner configured), not CVE matching — run pip-audit/npm audit in CI.
- Header checks do not replace a TLS handshake scan.
- PAN/CVV and bundle scans prove non-exposure only where the
  adapter/oracle can see; real DB, log, and app-bundle inspection
  joins at integration time.
- Timing side-channels are not tested.

## Citation

See [`CITATION.cff`](CITATION.cff).

MIT — see `LICENSE`.
