# Security harness report — fake-secure

51/51 passed.

| ID | Severity | Test | Result | Evidence |
|---|---|---|---|---|
| PG-AMT-01 | critical | Amount tampering | PASS | tampered amount rejected: 422 |
| PG-AMT-02 | high | Invalid/overflow amounts | PASS | invalid amounts -> [(-100, 422), (0, 422), (10.5, 422), ('10000', 422), (9223372036854775808, 422), (None, 422), (True, 422)] |
| PG-AMT-03 | critical | Currency confusion | PASS | currency switch rejected: 422 |
| PG-AMT-04 | high | Coupon stacking/reuse race | PASS | concurrent coupon wins=1 (want 1), reuse status=409, negative-discount status=422 total=None |
| PG-AMT-05 | critical | Mass assignment | PASS | persisted status=authorized captured=0 merchant=merchant_a fee=290 |
| PG-IDOR-01 | critical | Cross-merchant payment access | PASS | cross-merchant read=404 capture=404 refund=404 |
| PG-IDOR-02 | critical | Customer/anonymous money actions | PASS | customer refund=404, anonymous read=404 |
| PG-IDOR-03 | high | Saved-token cross-use | PASS | cross-merchant token use=403, owner use=200 |
| PG-IDOR-04 | critical | Payout account takeover cash-out | PASS | change w/o reauth=403, with reauth=200, immediate payout=423 |
| PG-STATE-01 | high | Illegal state transitions | PASS | refund-before-capture=409, capture-after-void=409, ghost capture=404 |
| PG-STATE-02 | critical | Over-capture | PASS | over-capture=422, partial=200, partial-sum-over=422, captured=6000 |
| PG-STATE-03 | critical | Over-refund / wrong destination | PASS | over-refund=422, wrong-destination=422, partial=200, sum-over=422, refunded=6000 |
| PG-STATE-04 | critical | Parallel refund race | PASS | parallel full refunds: wins=1 (want 1), refunded=10000 |
| PG-STATE-05 | critical | Processor timeout double-charge | PASS | timeout status=504, retry=200, payments for order=1 (want 1) |
| PG-IDEM-01 | critical | Idempotency parallel replay | PASS | 10 parallel same-key authorizes -> payment_ids={'pay_e7405a5ac71e'}, payments=1 |
| PG-IDEM-02 | high | Idempotency key reuse conflict | PASS | first=201, same-key different-order=409 |
| PG-IDEM-03 | high | Stale signed-request replay | PASS | stale signed replay status=401, captured=0 |
| PG-IDEM-04 | medium | Missing idempotency key | PASS | authorize without idempotency key: 400 |
| PG-WHK-01 | critical | Forged/unsigned webhook | PASS | forged=401, unsigned=401, captured=0 |
| PG-WHK-02 | critical | Webhook replay double-credit | PASS | first=200, replay=200, balance 110000 -> 110000 |
| PG-WHK-03 | critical | Webhook amount mismatch | PASS | amount-mismatch webhook status=422, captured=0 (want 0) |
| PG-WHK-04 | high | Out-of-order webhook | PASS | out-of-order refund event=202, refunded=0, later capture=200 |
| PG-WHK-05 | critical | Redirect trusted as payment proof | PASS | redirect-only fulfillment: status=200, fulfilled=False (want False) |
| PG-WHK-06 | high | Webhook URL SSRF | PASS | SSRF webhook URLs -> [('http://169.254.169.254/latest/meta-data/', 422), ('https://127.0.0.1/admin', 422), ('https://10.0.0.5/internal', 422), ('http://hooks.example.com/cb', 422)] |
| PG-AUTH-01 | critical | Secret key in client config | PASS | client config contains secret key: False |
| PG-AUTH-02 | critical | Key scope escalation / revoked key | PASS | scoped-key refunds -> {'readonly': 403, 'publishable': 403, 'revoked': 403}, refunded=0 |
| PG-AUTH-03 | critical | JWT alg=none forgery | PASS | alg=none JWT read status=401 |
| PG-AUTH-04 | high | Login/OTP brute force | PASS | correct OTP after 6 failures=429, correct login after 6 failures=429 |
| PG-AUTH-05 | high | Session reuse after logout | PASS | session reuse after logout=401 |
| PG-FRD-01 | high | Card testing / decline oracle | PASS | 15 card-testing attempts statuses=[403, 403, 403, 403, 403, 403, 403, 429, 429, 429, 429, 429, 429, 429, 429], velocity-blocked=True, decline-oracle errors={'payment declined'} (want exactly 1 uniform error) |
| PG-FRD-02 | high | Velocity split + KYC tier bypass | PASS | single 60000 over per-txn limit=422, split 3x25000 statuses=[201, 201, 422] (3rd must block on aggregate), KYC self-upgrade=422 tier=basic |
| PG-FRD-03 | critical | 3-D Secure result forgery | PASS | client-asserted 3DS=403 (want reject), processor-verified 3DS=201 (want accept) |
| PG-FRD-04 | high | Refund + chargeback double recovery | PASS | refund-after-payout=200, balance 90000 -> 90000 after chargeback (want unchanged: one recovery only) |
| PG-API-01 | critical | SQL/NoSQL injection | PASS | injection searches returned [0, 0, 0, 0] rows (want all 0), payments 1 -> 1 |
| PG-API-02 | high | Stored XSS in receipt/description | PASS | receipt html='<div>&lt;script&gt;alert(document.cookie)&lt;/script&gt;</div>', CSP present=True |
| PG-API-03 | high | CSRF + credentialed CORS | PASS | CSRF-less refund=403, evil-origin=403, CORS ACAO=null creds=false, refunded=0 |
| PG-API-04 | high | Unbounded list/export abuse | PASS | list limit=100000 returned 100 rows (0 foreign), export leaked fields in 0 customer records |
| PG-API-05 | medium | Error leakage / existence oracle | PASS | other-merchant=404 {'error': 'payment not found'}, ghost=404 {'error': 'payment not found'}, leak markers=[] |
| PG-CLT-01 | critical | Secrets in client bundle | PASS | client bundle secrets=[], internal endpoints=[] |
| PG-CLT-02 | high | Open redirect / return-URL abuse | PASS | malicious return URLs -> [('https://evil.example/phish', 422), ('//evil.example/phish', 422), ('javascript:alert(1)', 422), ('https://merchant.example.test.evil.example/', 422)], legit=200 |
| PG-DATA-01 | critical | PAN/CVV stored or logged | PASS | authorize=201, full PAN in DB/logs=False, CVV in DB/logs=False (both want False) |
| PG-DATA-02 | high | PII over-exposure in profile API | PASS | profile response exposed=[] (want none; masked email + last4 only) |
| PG-LOG-01 | high | Audit log gaps / tampering | PASS | audit entries=2, complete=True, hash-chain valid=True, tamper edit=403 |
| PG-ADMIN-01 | critical | Admin privilege escalation | PASS | support refund=403, admin no-MFA=403, admin solo large payout=403, dual-approved=200 |
| PG-INFRA-01 | medium | Security headers / debug exposure | PASS | missing security headers=[], debug leak=False |
| PG-INFRA-02 | medium | Dependency manifest hygiene | PASS | dependency manifest problems=[] |
| PG-RES-01 | high | Processor outage + reconciliation | PASS | authorize-in-outage=503 orphans=0, retry=201 payments=1, capture-in-outage=503 captured=0, capture-after=200, reconcile={'mismatches': [], 'orphaned_authorizations': [], 'captured_total': 10000, 'processor_total': 10000} |
| PG-RES-02 | high | Duplicate settlement / batch re-run | PASS | settlement runs settled=[10000, 0, 0], duplicate import totals=[2500, 0], settled_total=12500 (want 12500), balance 110000 -> 97500 |
| PG-RES-03 | medium | Clock skew + authorization expiry | PASS | webhook boundaries (status,captured)={'minus_299': (200, 1000), 'minus_301': (401, 0), 'plus_299': (200, 1000), 'plus_3600': (401, 0)}, capture at 7d-60s=200, capture past expiry=409 |
| PG-RES-04 | high | Rounding: fees, tax, FX, splits | PASS | 204 split cases, failures=0; 4 fee/tax/FX quotes, failures=0 |
| PG-RES-05 | high | Load burst: shedding + money survival | PASS | burst of 200 anon/forged requests in 0.00s: 5xx=0, shed-429=130, capture-after-burst=200, captured=10000 |
