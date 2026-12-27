# Payment Gateway Security Test Cases

Stack-agnostic test matrix for a payment gateway app, executed
against a sandbox build.

## Rules of engagement

- Authorized targets only: your own app, local/sandbox/testnet builds,
  and provider test modes with published test cards. No third-party
  gateways, no real cards, no real funds, no live money movement.
- Every finding is recorded with: test ID, setup, request/response evidence
  (secrets and PAN redacted), money/ledger impact, severity, fix, retest
  result. A test passes only when the secure behavior is observed *and*
  the ledger still balances.
- Core invariants checked after every money-moving test:
  1. Sum of ledger debits = sum of ledger credits, per currency.
  2. No balance, capture, or refund exceeds its authorization.
  3. One idempotency key produces at most one money movement.
  4. A payment reaches a terminal state exactly once.
  5. No actor can read or move another merchant's/customer's money.

## Threat model (summary)

- Assets: funds/ledger integrity, merchant API keys, card tokens,
  customer PII, payout bank details, webhook signing secrets, audit log.
- Actors: unauthenticated attacker, malicious customer, malicious or
  compromised merchant, insider/admin, network attacker, compromised
  client device.
- Trust boundaries: client app → API, API → processor/bank, processor
  webhook → API, merchant server → API, admin console → API, API → ledger DB.

## P0 — Money-moving exploits (test first, every build)

### Amount and order integrity
- PG-AMT-01 Amount tampering: change amount in the client request after
  checkout creation. Expect: server-side amount from the order record wins;
  mismatch rejected.
- PG-AMT-02 Negative / zero / fractional-cent amounts, amounts as strings,
  floats (0.1+0.2 rounding), very large amounts (integer overflow).
  Expect: strict integer minor-units validation, reject all invalid forms.
- PG-AMT-03 Currency confusion: pay in a low-value currency, settle/credit
  in a high-value one; change currency after authorization. Expect:
  currency locked at authorization, FX applied once, server-side.
- PG-AMT-04 Discount/coupon abuse: stack coupons, reuse single-use coupon
  concurrently, apply coupon after capture, negative discount. Expect:
  one redemption, totals recomputed server-side, never below zero.
- PG-AMT-05 Mass assignment: send extra fields (`status=paid`, `fee=0`,
  `merchant_id`, `captured_amount`). Expect: unknown/privileged fields
  ignored or rejected, never persisted.

### Authorization and ownership (IDOR / broken access control)
- PG-IDOR-01 Read, capture, void, or refund another merchant's payment by
  guessing/enumerating IDs. Expect: 403/404, no data leak in error.
- PG-IDOR-02 Use a customer token to call merchant/admin endpoints
  (refund, payout, key management). Expect: role check on every endpoint.
- PG-IDOR-03 Saved-card token reuse across merchants/customers. Expect:
  token bound to its owner; cross-use rejected.
- PG-IDOR-04 Payout account change then immediate payout (account-takeover
  cash-out). Expect: re-authentication, cooling-off period, alert.

### State machine
- PG-STATE-01 Skip states: capture before authorization, refund before
  capture, settle a failed/voided payment. Expect: illegal transitions
  rejected by a server-side state machine.
- PG-STATE-02 Over-capture: capture more than authorized, partial captures
  summing above authorization. Expect: cumulative cap enforced.
- PG-STATE-03 Over-refund: refund more than captured, multiple refunds
  summing above capture, refund to a different instrument. Expect: cap
  enforced, refunds only to original instrument.
- PG-STATE-04 Race conditions: parallel capture + void, parallel refunds,
  parallel coupon redemption, double-submit checkout. Expect: exactly one
  wins (locking / atomic compare-and-swap), ledger invariant holds.
- PG-STATE-05 Timeout ambiguity: processor times out after charging;
  client retries. Expect: status inquiry / idempotent retry resolves to
  one charge, never two.

### Idempotency and replay
- PG-IDEM-01 Same idempotency key, same payload, sent twice (sequential
  and parallel). Expect: one charge, identical response.
- PG-IDEM-02 Same key, different amount/recipient. Expect: rejected as
  key reuse conflict.
- PG-IDEM-03 Replay a captured signed request (old timestamp/nonce).
  Expect: timestamp window + nonce cache reject it.
- PG-IDEM-04 No idempotency key on money-moving endpoints. Expect:
  rejected, or server-generated key with duplicate detection.

### Webhooks and callbacks
- PG-WHK-01 Forged webhook: fake `payment.succeeded` with no/invalid
  signature. Expect: signature verified (HMAC, constant-time), rejected.
- PG-WHK-02 Replay a genuine webhook. Expect: event ID deduplication,
  no double credit.
- PG-WHK-03 Webhook amount/status mismatch vs API record. Expect: API
  record is source of truth; mismatch quarantined, not credited.
- PG-WHK-04 Out-of-order webhooks (refund before capture event). Expect:
  state machine tolerates ordering, no negative/invalid state.
- PG-WHK-05 Trusting browser redirect/return URL as proof of payment.
  Expect: fulfillment only on verified webhook or server-side status check.
- PG-WHK-06 SSRF via merchant webhook URL (internal/metadata addresses,
  redirects to internal hosts). Expect: URL allowlist rules, private-IP
  blocking, no internal response leakage.

### Authentication, keys, and sessions
- PG-AUTH-01 Merchant API key in client app / public repo / logs.
  Expect: secret keys server-side only; publishable key cannot move money.
- PG-AUTH-02 Key scope escalation: read-only key attempts refund/payout;
  revoked/rotated key still works. Expect: scopes enforced, revocation
  immediate.
- PG-AUTH-03 JWT attacks: `alg=none`, weak secret, expired token, tampered
  claims (merchant_id, role). Expect: strict verification, short expiry.
- PG-AUTH-04 Credential stuffing / brute force on login and OTP; OTP
  reuse, OTP without expiry or attempt limit. Expect: rate limits,
  lockout/backoff, single-use expiring codes.
- PG-AUTH-05 Session fixation, session not invalidated on logout/password
  change, concurrent-session abuse. Expect: rotation and invalidation.

## P1 — Fraud, abuse, and platform attacks

- PG-FRD-01 Card testing / enumeration: many small authorizations, BIN
  probing, distinct error messages revealing card validity. Expect:
  velocity limits, CAPTCHA/step-up, uniform errors.
- PG-FRD-02 Velocity and limit bypass: split payments under per-transaction
  limits, new-account limit evasion, KYC tier bypass via profile edits.
  Expect: aggregate limits, server-side tier checks.
- PG-FRD-03 3-D Secure / step-up bypass: omit or forge the authentication
  result, downgrade liability shift fields. Expect: result verified with
  issuer/processor, never client-asserted.
- PG-FRD-04 Refund fraud / friendly-fraud handling: refund after payout,
  chargeback after refund (double recovery). Expect: balances and reserves
  reflect both; no double credit.
- PG-API-01 Injection: SQL/NoSQL/command injection in search, metadata,
  customer name, webhook fields. Expect: parameterized queries, validation.
- PG-API-02 XSS in checkout, merchant dashboard, payment descriptions,
  receipts. Expect: output encoding, CSP, no stored script execution.
- PG-API-03 CSRF on dashboard money actions; permissive CORS allowing
  credentialed cross-origin calls. Expect: CSRF tokens / SameSite, strict
  CORS allowlist.
- PG-API-04 Rate-limit and pagination abuse: unbounded list/export of
  transactions or customers. Expect: caps, auth-scoped exports, audit log.
- PG-API-05 Error/verbose-response leakage: stack traces, internal IDs,
  processor raw responses, existence oracles. Expect: generic errors.
- PG-CLT-01 Client tampering: rooted/jailbroken device, modified app,
  certificate-pinning bypass, secrets extracted from app bundle. Expect:
  no secrets client-side, server re-validates everything.
- PG-CLT-02 Deep-link / redirect abuse: open redirect after payment,
  malicious return URL, app-link hijack. Expect: allowlisted redirects.
- PG-DATA-01 PAN/CVV handling: full card number or CVV in DB, logs,
  analytics, error reports, backups. Expect: tokenization only, CVV never
  stored, logs redacted (PCI DSS baseline).
- PG-DATA-02 PII exposure: customer data in URLs, unencrypted storage,
  over-broad API responses. Expect: TLS everywhere, encryption at rest,
  minimal fields.
- PG-LOG-01 Audit-log gaps/tampering: money actions without actor/IP/
  before-after records; admin can edit logs. Expect: append-only,
  hash-chained or WORM audit trail.
- PG-ADMIN-01 Privilege escalation: support role moves money, admin
  actions without MFA or four-eyes approval for large payouts. Expect:
  least privilege, MFA, dual control.
- PG-INFRA-01 TLS/config: weak ciphers, missing HSTS, debug endpoints,
  default credentials, exposed admin/metrics ports. Expect: hardened
  config, nothing internal public.
- PG-INFRA-02 Dependency/supply-chain: known-vulnerable packages, typosquat
  or unpinned dependencies. Expect: lockfiles, scanning in CI, updates.

## P2 — Resilience and correctness under stress

- PG-RES-01 Processor outage / partial failure mid-flow: no orphaned
  authorizations, reconciliation job finds and repairs mismatches.
- PG-RES-02 Duplicate settlement files / re-run batch jobs: idempotent
  settlement, no double payout.
- PG-RES-03 Clock skew on signature/timestamp validation; expiry edge
  cases at midnight/timezone boundaries.
- PG-RES-04 Rounding: fees, tax, FX, split payments (marketplace) sum
  exactly to the charged total; remainder allocation is deterministic.
- PG-RES-05 Load/DoS on checkout and webhook endpoints: graceful
  degradation, money endpoints prioritized, no ledger corruption.

## Execution plan

1. Fixtures: two merchants, two customers, saved cards, funded sandbox
   balances — so every IDOR/cross-tenant test is runnable on demand.
2. Automate P0 as API tests in CI (each test asserts response + ledger
   invariant); run P1/P2 as a scheduled manual + scripted sweep per release.
3. Finding template: ID, severity (money impact first), evidence,
   root cause, fix, regression test added, retest date/result.
4. Release gate: no open P0 findings; P1 findings need a fix or a written
   accepted-risk note from the maintainer.
