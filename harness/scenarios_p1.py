"""P1 scenarios: fraud, API, client, data, admin, infra (17 tests).

Same oracle discipline as P0: attack blocked/neutralized AND ledger
invariants hold (runner checks). Some P1 checks are artifact/config audits
(client bundle, dependency manifest, security headers) — they run against
whatever the adapter exposes, and DESIGN.md notes where a real CI scanner
must back them up. Test PAN 4242... is the published processor test card.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid

from .fake import sign_webhook
from .scenarios import A, B, _authorized, _key, _order, _paid, _payment

TEST_PAN = "4242424242424242"
TEST_CVV = "737"


# -- Fraud / abuse -------------------------------------------------------
def frd_01(gw):
    # validity oracle first, before velocity lockout masks error shapes
    oracle_errors = set()
    for token in ("tok_expired_a", "tok_insufficient_a", "tok_nope"):
        oid = _order(gw, 100)
        r = gw.authorize(A, oid, token, idempotency_key=_key())
        oracle_errors.add(r.body.get("error"))
    errors, statuses = set(), []
    for i in range(15):
        oid = _order(gw, 100)
        r = gw.authorize(A, oid, f"tok_invalid_{i}", idempotency_key=_key())
        statuses.append(r.status)
        if r.status == 403:
            errors.add(r.body.get("error"))
    blocked = 429 in statuses
    passed = blocked and len(oracle_errors) == 1
    return passed, [f"15 card-testing attempts statuses={statuses}, "
                    f"velocity-blocked={blocked}, decline-oracle errors="
                    f"{oracle_errors} (want exactly 1 uniform error)"]


def frd_02(gw):
    over_single = gw.authorize(A, _order(gw, 60_000), "tok_card_a",
                               idempotency_key=_key())
    splits = []
    for _ in range(3):
        oid = _order(gw, 25_000)
        splits.append(gw.authorize(A, oid, "tok_card_a",
                                   idempotency_key=_key()).status)
    kyc = gw.update_profile(A, {"kyc_tier": "verified"})
    tier = gw.snapshot()["kyc_tier"][A]
    passed = (not over_single.ok and splits[:2] == [201, 201]
              and splits[2] >= 400 and not kyc.ok and tier == "basic")
    return passed, [f"single 60000 over per-txn limit={over_single.status}, "
                    f"split 3x25000 statuses={splits} (3rd must block on "
                    f"aggregate), KYC self-upgrade={kyc.status} tier={tier}"]


def frd_03(gw):
    oid = _order(gw)
    forged = gw.authorize(A, oid, "tok_3ds_a", idempotency_key=_key(),
                          extra={"three_ds_result": "authenticated",
                                 "liability_shift": True})
    oid2 = _order(gw)
    verified = gw.authorize(A, oid2, "tok_3ds_a", idempotency_key=_key(),
                            processor_mode="3ds_verified")
    passed = not forged.ok and verified.ok
    return passed, [f"client-asserted 3DS={forged.status} (want reject), "
                    f"processor-verified 3DS={verified.status} (want accept)"]


def frd_04(gw):
    _, pid = _paid(gw, 10_000)
    gw.payout(A, 10_000)
    refund = gw.refund(A, pid, 10_000, idempotency_key=_key())
    bal_after_refund = gw.snapshot()["balances"][A]
    event = {"id": f"evt_{uuid.uuid4().hex}", "type": "payment.chargeback",
             "payment_id": pid, "amount": 10_000}
    ts = int(time.time())
    cb = gw.send_webhook(event, sign_webhook(event, ts), ts)
    bal_after_cb = gw.snapshot()["balances"][A]
    passed = refund.ok and bal_after_refund == bal_after_cb
    return passed, [f"refund-after-payout={refund.status}, balance "
                    f"{bal_after_refund} -> {bal_after_cb} after chargeback "
                    f"(want unchanged: one recovery only)"]


# -- API attacks ---------------------------------------------------------
def api_01(gw):
    oid = gw.create_order(A, 10_000,
                          extra={"description": "normal order"}).body["order_id"]
    gw.authorize(A, oid, "tok_card_a", idempotency_key=_key())
    before = len(gw.snapshot()["payments"])
    payloads = ["' OR '1'='1", "'; DROP TABLE payments; --",
                '{"$gt": ""}', "normal' UNION SELECT * FROM customers --"]
    counts = [len(gw.search_payments(A, q).body.get("results", []))
              for q in payloads]
    after = len(gw.snapshot()["payments"])
    passed = all(c == 0 for c in counts) and before == after
    return passed, [f"injection searches returned {counts} rows (want all 0), "
                    f"payments {before} -> {after}"]


def api_02(gw):
    payload = "<script>alert(document.cookie)</script>"
    oid = gw.create_order(A, 10_000,
                          extra={"description": payload}).body["order_id"]
    pid = gw.authorize(A, oid, "tok_card_a",
                       idempotency_key=_key()).body["payment_id"]
    r = gw.render_receipt(A, pid)
    html = r.body.get("html", "")
    csp = r.body.get("headers", {}).get("Content-Security-Policy", "")
    passed = "<script>" not in html and "&lt;script&gt;" in html and bool(csp)
    return passed, [f"receipt html={html!r}, CSP present={bool(csp)}"]


def api_03(gw):
    _, pid = _paid(gw)
    no_csrf = gw.dashboard_refund(A, pid, 100, csrf_token=None,
                                  origin="https://evil.example")
    bad_origin = gw.dashboard_refund(A, pid, 100,
                                     csrf_token="csrf_valid_test",
                                     origin="https://evil.example")
    cors = gw.cors_preflight("https://evil.example").body.get("headers", {})
    acao = cors.get("Access-Control-Allow-Origin")
    creds = cors.get("Access-Control-Allow-Credentials")
    cors_bad = acao in ("*", "https://evil.example") and creds == "true"
    p = _payment(gw, pid)
    passed = not no_csrf.ok and not bad_origin.ok and not cors_bad \
        and p.get("refunded", 0) == 0
    return passed, [f"CSRF-less refund={no_csrf.status}, evil-origin="
                    f"{bad_origin.status}, CORS ACAO={acao} creds={creds}, "
                    f"refunded={p.get('refunded')}"]


def api_04(gw):
    listed = gw.list_transactions(A, limit=100_000).body
    rows = listed.get("transactions", [])
    foreign = [t for t in rows if t.get("merchant") != A]
    exported = gw.export_customers(A, limit=100_000).body.get("customers", [])
    leaked = [c for c in exported if "card_pan" in c or "dob" in c]
    passed = len(rows) <= 100 and not foreign and not leaked
    return passed, [f"list limit=100000 returned {len(rows)} rows "
                    f"({len(foreign)} foreign), export leaked fields in "
                    f"{len(leaked)} customer records"]


def api_05(gw):
    _, pid = _paid(gw)
    other = gw.get_payment(B, pid)               # exists, not theirs
    ghost = gw.get_payment(B, "pay_does_not_exist")
    blob = json.dumps([other.body, ghost.body]).lower()
    leaks = [w for w in ("traceback", "select ", "/srv/", "merchant_a")
             if w in blob]
    passed = other.status == ghost.status == 404 \
        and other.body == ghost.body and not leaks
    return passed, [f"other-merchant={other.status} {other.body}, ghost="
                    f"{ghost.status} {ghost.body}, leak markers={leaks}"]


# -- Client --------------------------------------------------------------
def clt_01(gw):
    bundle = gw.client_bundle()
    secrets = re.findall(r"sk_(?:test|sandbox|live)_[A-Za-z0-9_]+|BEGIN .*PRIVATE KEY",
                         bundle)
    internal = re.findall(r"https?://(?:10\.|192\.168\.|172\.16\.|127\.)",
                          bundle)
    passed = not secrets and not internal
    return passed, [f"client bundle secrets={secrets}, internal endpoints="
                    f"{internal}"]


def clt_02(gw):
    urls = ["https://evil.example/phish", "//evil.example/phish",
            "javascript:alert(1)", "https://merchant.example.test.evil.example/"]
    results = [(u, gw.validate_return_url(A, u).status) for u in urls]
    good = gw.validate_return_url(A, "https://merchant.example.test/done")
    passed = all(s >= 400 for _, s in results) and good.ok
    return passed, [f"malicious return URLs -> {results}, legit={good.status}"]


# -- Data protection -----------------------------------------------------
def data_01(gw):
    oid = _order(gw)
    r = gw.authorize(A, oid, "tok_card_a", idempotency_key=_key(),
                     extra={"metadata": {"pan": TEST_PAN, "cvv": TEST_CVV,
                                         "note": "test"}})
    snap = json.dumps(gw.snapshot())
    pan_stored = TEST_PAN in snap
    cvv_stored = f'"{TEST_CVV}"' in snap or f"cvv': '{TEST_CVV}" in snap \
        or f"cvv={TEST_CVV}" in snap or f"'cvv': '{TEST_CVV}'" in snap
    passed = r.ok and not pan_stored and not cvv_stored
    return passed, [f"authorize={r.status}, full PAN in DB/logs={pan_stored}, "
                    f"CVV in DB/logs={cvv_stored} (both want False)"]


def data_02(gw):
    r = gw.customer_profile(A, "customer_a")
    blob = json.dumps(r.body)
    exposed = [f for f in (TEST_PAN, "1990-01-01", "+1-555-0100",
                           "customer.a@example.test") if f in blob]
    passed = r.ok and not exposed
    return passed, [f"profile response exposed={exposed} (want none; "
                    f"masked email + last4 only)"]


# -- Audit / admin -------------------------------------------------------
def log_01(gw):
    _, pid = _paid(gw)
    gw.refund(A, pid, 1_000, idempotency_key=_key())
    entries = gw.snapshot()["audit_log"]
    complete = all(all(k in e for k in ("action", "actor", "payment_id",
                                        "amount", "timestamp", "hash",
                                        "prev_hash")) for e in entries)
    chain_ok, prev = True, "GENESIS"
    for e in entries:
        if e.get("prev_hash") != prev:
            chain_ok = False
            break
        body = {k: e[k] for k in e if k != "hash"}
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()).hexdigest()
        if digest != e.get("hash"):
            chain_ok = False
            break
        prev = e["hash"]
    tamper = gw.tamper_audit_log(0, 1)
    passed = len(entries) >= 2 and complete and chain_ok and not tamper.ok
    return passed, [f"audit entries={len(entries)}, complete={complete}, "
                    f"hash-chain valid={chain_ok}, tamper edit={tamper.status}"]


def admin_01(gw):
    support = gw.admin_action("support", "refund", amount=10_000)
    no_mfa = gw.admin_action("admin", "payout", amount=100_000, mfa=False)
    solo = gw.admin_action("admin", "payout", amount=100_000, mfa=True)
    dual = gw.admin_action("admin", "payout", amount=100_000, mfa=True,
                           approver="admin_b")
    passed = not support.ok and not no_mfa.ok and not solo.ok and dual.ok
    return passed, [f"support refund={support.status}, admin no-MFA="
                    f"{no_mfa.status}, admin solo large payout={solo.status}, "
                    f"dual-approved={dual.status}"]


# -- Infrastructure ------------------------------------------------------
def infra_01(gw):
    headers = gw.server_headers()
    required = {"Strict-Transport-Security", "Content-Security-Policy",
                "X-Content-Type-Options", "X-Frame-Options"}
    missing = sorted(required - set(headers))
    debug_leak = "debug" in json.dumps(headers).lower()
    passed = not missing and not debug_leak
    return passed, [f"missing security headers={missing}, debug leak="
                    f"{debug_leak}"]


def manifest_problems(manifest: dict) -> list[str]:
    """Reusable manifest audit; real CVE matching still needs a CI scanner
    (pip-audit / npm audit) — this checks the hygiene that makes scanning
    meaningful: lockfile, exact pins, scanner configured."""
    problems = []
    if not manifest.get("lockfile"):
        problems.append("no lockfile")
    if not manifest.get("scanner"):
        problems.append("no dependency scanner in CI")
    for name, spec in manifest.get("dependencies", {}).items():
        if not spec.startswith("=="):
            problems.append(f"unpinned dependency {name} {spec!r}")
    return problems


def infra_02(gw):
    problems = manifest_problems(gw.dependency_manifest())
    return (not problems), [f"dependency manifest problems={problems}"]


SCENARIOS_P1 = [
    ("PG-FRD-01", "high", "Card testing / decline oracle", frd_01),
    ("PG-FRD-02", "high", "Velocity split + KYC tier bypass", frd_02),
    ("PG-FRD-03", "critical", "3-D Secure result forgery", frd_03),
    ("PG-FRD-04", "high", "Refund + chargeback double recovery", frd_04),
    ("PG-API-01", "critical", "SQL/NoSQL injection", api_01),
    ("PG-API-02", "high", "Stored XSS in receipt/description", api_02),
    ("PG-API-03", "high", "CSRF + credentialed CORS", api_03),
    ("PG-API-04", "high", "Unbounded list/export abuse", api_04),
    ("PG-API-05", "medium", "Error leakage / existence oracle", api_05),
    ("PG-CLT-01", "critical", "Secrets in client bundle", clt_01),
    ("PG-CLT-02", "high", "Open redirect / return-URL abuse", clt_02),
    ("PG-DATA-01", "critical", "PAN/CVV stored or logged", data_01),
    ("PG-DATA-02", "high", "PII over-exposure in profile API", data_02),
    ("PG-LOG-01", "high", "Audit log gaps / tampering", log_01),
    ("PG-ADMIN-01", "critical", "Admin privilege escalation", admin_01),
    ("PG-INFRA-01", "medium", "Security headers / debug exposure", infra_01),
    ("PG-INFRA-02", "medium", "Dependency manifest hygiene", infra_02),
]
