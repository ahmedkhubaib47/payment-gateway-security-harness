# Payment Gateway Security Harness

**Author:** Ahmed Khubaib

An automated exploit-test harness for payment gateway sandbox builds:
46 black-box security scenarios (29 P0 money-moving, 17 P1 fraud/API/
client/data/admin/infra) with a ledger-invariant oracle. Python 3
standard library only — no dependencies, no paid services.

## Abstract

Payment gateways fail in money-specific ways generic API scanners miss:
amount tampering, over-capture and over-refund, idempotency replay,
webhook forgery, race conditions on refunds, payout-account takeover,
chargeback-after-refund double recovery. This harness encodes those
attacks as executable scenarios against an adapter interface, so the
same suite runs against a reference implementation today and a real
sandbox gateway API tomorrow. A scenario passes only if the attack is
blocked **and** the ledger still balances (debits = credits, captured
≤ authorized, refunded ≤ captured, one idempotency key → at most one
payment).

## Results (reference targets, 2026-12-27)

| Target | Result |
|---|---|
| Secure reference gateway (all protections on) | **46/46 pass** |
| Vulnerable reference gateway (protections off) | **0/46 pass** — every exploit caught |
| Harness self-tests | 7/7 pass |

The vulnerable-target run is the point: a harness that passes a
vulnerable gateway is testing nothing. Full per-test evidence is in
[`results/report-fake-secure.md`](results/report-fake-secure.md).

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

Full matrix with expected secure behavior per case:
[`docs/test-matrix.md`](docs/test-matrix.md). Architecture, fixtures,
concurrency design, and the testability requirements a gateway must
build in from day one: [`docs/design.md`](docs/design.md).

## Reproduce

```bash
python3 -m harness.runner --target fake-secure       # 46/46, exit 0
python3 -m harness.runner --target fake-vulnerable   # 0/46, exit 1
python3 -m harness.runner --target fake-secure --suite p1
python3 -m unittest discover -s tests -v

# Real sandbox gateway: copy config.example.json to config.json,
# set a localhost/sandbox base_url and test keys, then:
python3 -m harness.runner --target http --config config.json \
    --json report.json --md report.md
```

## Safety

Authorized testing only: your own sandbox build, test cards, no real
funds. The HTTP adapter refuses non-local/non-sandbox hosts and live
API keys in code. The SSRF scenario registers a private webhook URL
with the gateway and asserts rejection; the harness never requests it.

## Limitations

- The HTTP adapter targets a proposed REST shape (paths are config);
  it has not yet run against a production gateway.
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
