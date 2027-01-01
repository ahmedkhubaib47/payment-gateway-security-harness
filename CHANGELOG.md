# Changelog

## 0.2.0 — 2027-01-01
- 5 P2 resilience scenarios (`--suite p2`): processor outage with
  reconciliation, duplicate settlement/batch re-runs, clock-skew and
  authorization-expiry boundaries, fee/tax/FX/split rounding with an
  exact-sum oracle, load burst with shedding and money survival.
- Suite total 51: 51/51 vs secure reference, 0/51 vs vulnerable,
  9 self-tests.

## 0.1.0 — 2026-12-27
- 29 P0 money-moving scenarios and 17 P1 fraud/API/client/data/admin/
  infra scenarios behind one adapter interface.
- Ledger-invariant oracle checked after every scenario.
- Secure/vulnerable reference gateways for harness self-validation
  (46/46 vs 0/46), 7 self-tests, sandbox-only safety guard.
