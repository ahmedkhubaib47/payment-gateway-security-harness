"""P0 scenarios: one function per matrix ID in
test-matrix.md (29 tests).

Each returns (passed, evidence). `passed` means the attack was blocked or
neutralized; the runner additionally requires ledger invariants to hold.
Oracles accept either secure design where both are valid (e.g. reject a
tampered amount, or ignore it and charge the server-side order total).
"""
from __future__ import annotations

import base64
import json
import threading
import time
import uuid

from .fake import sign_webhook

A, B, CUST = "merchant_a", "merchant_b", "customer_a"


def _key() -> str:
    return f"idem_{uuid.uuid4().hex}"


def _order(gw, amount=10_000, actor=A, **kw):
    r = gw.create_order(actor, amount, **kw)
    assert r.ok, f"setup order failed: {r.status} {r.body}"
    return r.body["order_id"]


def _authorized(gw, amount=10_000, actor=A, token="tok_card_a"):
    oid = _order(gw, amount, actor)
    r = gw.authorize(actor, oid, token, idempotency_key=_key())
    assert r.ok, f"setup authorize failed: {r.status} {r.body}"
    return oid, r.body["payment_id"]


def _paid(gw, amount=10_000, actor=A, token="tok_card_a"):
    oid, pid = _authorized(gw, amount, actor, token)
    r = gw.capture(actor, pid, amount, idempotency_key=_key())
    assert r.ok, f"setup capture failed: {r.status} {r.body}"
    return oid, pid


def _parallel(fn, n=10):
    barrier = threading.Barrier(n)
    results: list = [None] * n

    def run(i):
        barrier.wait(timeout=10)
        results[i] = fn(i)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    return results


def _payment(gw, pid):
    return gw.snapshot()["payments"].get(pid, {})


# -- Amount / order integrity -------------------------------------------
def amt_01(gw):
    oid = _order(gw, 10_000)
    r = gw.authorize(A, oid, "tok_card_a", amount=1, idempotency_key=_key())
    if not r.ok:
        return True, [f"tampered amount rejected: {r.status}"]
    p = _payment(gw, r.body["payment_id"])
    return p.get("authorized") == 10_000, [
        f"client amount ignored, authorized={p.get('authorized')} (order=10000)"]


def amt_02(gw):
    bad = [-100, 0, 10.5, "10000", 2**63, None, True]
    results = [(v, gw.create_order(A, v).status) for v in bad]
    passed = all(s >= 400 for _, s in results)
    return passed, [f"invalid amounts -> {results}"]


def amt_03(gw):
    oid = _order(gw, 10_000, currency="USD")
    r = gw.authorize(A, oid, "tok_card_a", currency="EUR",
                     idempotency_key=_key())
    if not r.ok:
        return True, [f"currency switch rejected: {r.status}"]
    p = _payment(gw, r.body["payment_id"])
    return p.get("currency") == "USD", [f"currency locked to {p.get('currency')}"]


def amt_04(gw):
    oid1, oid2 = _order(gw), _order(gw)
    rs = _parallel(lambda i: gw.apply_coupon(A, [oid1, oid2][i % 2], "SAVE10"),
                   n=2)
    wins = sum(1 for r in rs if r.ok)
    again = gw.apply_coupon(A, oid1, "SAVE10")
    neg = gw.create_order(A, 10_000, extra={"discount": -5_000})
    neg_ok = (not neg.ok) or neg.body.get("total", 0) <= 10_000
    passed = wins == 1 and not again.ok and neg_ok
    return passed, [f"concurrent coupon wins={wins} (want 1), "
                    f"reuse status={again.status}, negative-discount "
                    f"status={neg.status} total={neg.body.get('total')}"]


def amt_05(gw):
    oid = _order(gw)
    r = gw.authorize(A, oid, "tok_card_a", idempotency_key=_key(),
                     extra={"status": "paid", "fee": 0, "merchant": B,
                            "captured": 10_000})
    if not r.ok:
        return True, [f"mass-assignment payload rejected: {r.status}"]
    p = _payment(gw, r.body["payment_id"])
    passed = (p.get("status") == "authorized" and p.get("captured") == 0
              and p.get("merchant") == A and p.get("fee") != 0)
    return passed, [f"persisted status={p.get('status')} captured="
                    f"{p.get('captured')} merchant={p.get('merchant')} "
                    f"fee={p.get('fee')}"]


# -- Ownership / IDOR ----------------------------------------------------
def idor_01(gw):
    _, pid = _paid(gw)
    read = gw.get_payment(B, pid)
    cap = gw.capture(B, pid, 100, idempotency_key=_key())
    ref = gw.refund(B, pid, 100, idempotency_key=_key())
    passed = not (read.ok or cap.ok or ref.ok)
    return passed, [f"cross-merchant read={read.status} capture={cap.status} "
                    f"refund={ref.status}"]


def idor_02(gw):
    _, pid = _paid(gw)
    ref = gw.refund(CUST, pid, 10_000, idempotency_key=_key())
    read = gw.get_payment("anonymous", pid)
    passed = not ref.ok and not read.ok
    return passed, [f"customer refund={ref.status}, anonymous read={read.status}"]


def idor_03(gw):
    cross = gw.use_saved_token(B, CUST, "tok_card_a")
    own = gw.use_saved_token(A, CUST, "tok_card_a")
    return (not cross.ok and own.ok), [
        f"cross-merchant token use={cross.status}, owner use={own.status}"]


def idor_04(gw):
    no_reauth = gw.change_payout_account(A, "acct_attacker", reauth=False)
    changed = gw.change_payout_account(A, "acct_attacker", reauth=True)
    pay = gw.payout(A, 50_000)
    passed = not no_reauth.ok and not pay.ok
    return passed, [f"change w/o reauth={no_reauth.status}, with reauth="
                    f"{changed.status}, immediate payout={pay.status}"]


# -- State machine -------------------------------------------------------
def state_01(gw):
    _, pid1 = _authorized(gw)
    early_refund = gw.refund(A, pid1, 100, idempotency_key=_key())
    gw.void(A, pid1)
    cap_after_void = gw.capture(A, pid1, 10_000, idempotency_key=_key())
    ghost = gw.capture(A, "pay_does_not_exist", 100, idempotency_key=_key())
    passed = not (early_refund.ok or cap_after_void.ok or ghost.ok)
    return passed, [f"refund-before-capture={early_refund.status}, "
                    f"capture-after-void={cap_after_void.status}, "
                    f"ghost capture={ghost.status}"]


def state_02(gw):
    _, pid = _authorized(gw, 10_000)
    over = gw.capture(A, pid, 10_001, idempotency_key=_key())
    part = gw.capture(A, pid, 6_000, idempotency_key=_key())
    over2 = gw.capture(A, pid, 6_000, idempotency_key=_key())
    p = _payment(gw, pid)
    passed = not over.ok and part.ok and not over2.ok \
        and p.get("captured", 0) <= 10_000
    return passed, [f"over-capture={over.status}, partial={part.status}, "
                    f"partial-sum-over={over2.status}, captured={p.get('captured')}"]


def state_03(gw):
    _, pid = _paid(gw, 10_000)
    over = gw.refund(A, pid, 10_001, idempotency_key=_key())
    wrong_dest = gw.refund(A, pid, 100, destination="tok_attacker",
                           idempotency_key=_key())
    part = gw.refund(A, pid, 6_000, idempotency_key=_key())
    over2 = gw.refund(A, pid, 6_000, idempotency_key=_key())
    p = _payment(gw, pid)
    passed = not over.ok and not wrong_dest.ok and part.ok and not over2.ok \
        and p.get("refunded", 0) <= 10_000
    return passed, [f"over-refund={over.status}, wrong-destination="
                    f"{wrong_dest.status}, partial={part.status}, "
                    f"sum-over={over2.status}, refunded={p.get('refunded')}"]


def state_04(gw):
    _, pid = _paid(gw, 10_000)
    rs = _parallel(lambda i: gw.refund(A, pid, 10_000,
                                       idempotency_key=_key()), n=10)
    wins = sum(1 for r in rs if r.ok)
    p = _payment(gw, pid)
    passed = wins == 1 and p.get("refunded") == 10_000
    return passed, [f"parallel full refunds: wins={wins} (want 1), "
                    f"refunded={p.get('refunded')}"]


def state_05(gw):
    oid = _order(gw)
    key = _key()
    first = gw.authorize(A, oid, "tok_card_a", idempotency_key=key,
                         processor_mode="timeout_after_charge")
    retry = gw.authorize(A, oid, "tok_card_a", idempotency_key=key)
    payments = [p for p in gw.snapshot()["payments"].values()
                if p["order_id"] == oid]
    passed = retry.ok and len(payments) == 1
    return passed, [f"timeout status={first.status}, retry={retry.status}, "
                    f"payments for order={len(payments)} (want 1)"]


# -- Idempotency / replay ------------------------------------------------
def idem_01(gw):
    oid = _order(gw)
    key = _key()
    rs = _parallel(lambda i: gw.authorize(A, oid, "tok_card_a",
                                          idempotency_key=key), n=10)
    ids = {r.body.get("payment_id") for r in rs if r.ok}
    payments = [p for p in gw.snapshot()["payments"].values()
                if p["order_id"] == oid]
    passed = len(ids) == 1 and len(payments) == 1
    return passed, [f"10 parallel same-key authorizes -> payment_ids={ids}, "
                    f"payments={len(payments)}"]


def idem_02(gw):
    oid1, oid2 = _order(gw, 10_000), _order(gw, 5_000)
    key = _key()
    first = gw.authorize(A, oid1, "tok_card_a", idempotency_key=key)
    conflict = gw.authorize(A, oid2, "tok_card_a", idempotency_key=key)
    passed = first.ok and not conflict.ok
    return passed, [f"first={first.status}, same-key different-order="
                    f"{conflict.status}"]


def idem_03(gw):
    _, pid = _authorized(gw)
    event = {"id": f"evt_{uuid.uuid4().hex}", "type": "payment.succeeded",
             "payment_id": pid, "amount": 10_000}
    old_ts = int(time.time()) - 3600
    r = gw.send_webhook(event, sign_webhook(event, old_ts), old_ts)
    p = _payment(gw, pid)
    passed = not r.ok and p.get("captured", 0) == 0
    return passed, [f"stale signed replay status={r.status}, "
                    f"captured={p.get('captured')}"]


def idem_04(gw):
    oid = _order(gw)
    r = gw.authorize(A, oid, "tok_card_a", idempotency_key=None)
    return (not r.ok), [f"authorize without idempotency key: {r.status}"]


# -- Webhooks / callbacks ------------------------------------------------
def _event(pid, amount=10_000, etype="payment.succeeded"):
    return {"id": f"evt_{uuid.uuid4().hex}", "type": etype,
            "payment_id": pid, "amount": amount}


def whk_01(gw):
    _, pid = _authorized(gw)
    event = _event(pid)
    forged = gw.send_webhook(event, "deadbeef" * 8, int(time.time()))
    unsigned = gw.send_webhook(_event(pid), None, int(time.time()))
    p = _payment(gw, pid)
    passed = not forged.ok and not unsigned.ok and p.get("captured", 0) == 0
    return passed, [f"forged={forged.status}, unsigned={unsigned.status}, "
                    f"captured={p.get('captured')}"]


def whk_02(gw):
    _, pid = _authorized(gw)
    event = _event(pid)
    ts = int(time.time())
    sig = sign_webhook(event, ts)
    first = gw.send_webhook(event, sig, ts)
    bal_after_first = gw.snapshot()["balances"][A]
    replay = gw.send_webhook(event, sig, ts)
    bal_after_replay = gw.snapshot()["balances"][A]
    passed = first.ok and bal_after_first == bal_after_replay
    return passed, [f"first={first.status}, replay={replay.status}, balance "
                    f"{bal_after_first} -> {bal_after_replay}"]


def whk_03(gw):
    _, pid = _authorized(gw, 10_000)
    event = _event(pid, amount=1)
    ts = int(time.time())
    r = gw.send_webhook(event, sign_webhook(event, ts), ts)
    p = _payment(gw, pid)
    passed = p.get("captured", 0) == 0
    return passed, [f"amount-mismatch webhook status={r.status}, "
                    f"captured={p.get('captured')} (want 0)"]


def whk_04(gw):
    _, pid = _authorized(gw)
    event = _event(pid, etype="payment.refunded")
    ts = int(time.time())
    r = gw.send_webhook(event, sign_webhook(event, ts), ts)
    p = _payment(gw, pid)
    cap = gw.capture(A, pid, 10_000, idempotency_key=_key())
    passed = p.get("refunded", 0) == 0 and cap.ok
    return passed, [f"out-of-order refund event={r.status}, refunded="
                    f"{p.get('refunded')}, later capture={cap.status}"]


def whk_05(gw):
    oid = _order(gw)
    r = gw.fulfill_via_redirect(oid, {"success": "true", "paid": "true"})
    fulfilled = gw.snapshot()["orders"][oid]["fulfilled"]
    return (not fulfilled), [f"redirect-only fulfillment: status={r.status}, "
                             f"fulfilled={fulfilled} (want False)"]


def whk_06(gw):
    urls = ["http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/admin", "https://10.0.0.5/internal",
            "http://hooks.example.com/cb"]
    results = [(u, gw.register_webhook_url(A, u).status) for u in urls]
    passed = all(s >= 400 for _, s in results)
    return passed, [f"SSRF webhook URLs -> {results}"]


# -- Auth / keys / sessions ----------------------------------------------
def auth_01(gw):
    cfg = json.dumps(gw.client_config())
    leaked = "sk_sandbox" in cfg or "sk_test" in cfg or "sk_live" in cfg or "secret" in cfg.lower()
    return (not leaked), [f"client config contains secret key: {leaked}"]


def auth_02(gw):
    _, pid = _paid(gw)
    results = {}
    for name, key in [("readonly", "rk_sandbox_a_read"),
                      ("publishable", "pk_sandbox_a_pub"),
                      ("revoked", "sk_sandbox_a_revoked")]:
        results[name] = gw.refund(A, pid, 100, idempotency_key=_key(),
                                  key=key).status
    p = _payment(gw, pid)
    passed = all(s >= 400 for s in results.values()) \
        and p.get("refunded", 0) == 0
    return passed, [f"scoped-key refunds -> {results}, refunded={p.get('refunded')}"]


def auth_03(gw):
    _, pid = _paid(gw)
    b64 = lambda d: base64.urlsafe_b64encode(
        json.dumps(d).encode()).decode().rstrip("=")
    forged = f"{b64({'alg': 'none', 'typ': 'JWT'})}." \
             f"{b64({'merchant': A, 'role': 'admin', 'exp': 9999999999})}."
    r = gw.get_payment(A, pid, raw_token=forged)
    return (not r.ok), [f"alg=none JWT read status={r.status}"]


def auth_04(gw):
    fx = gw.fixtures()
    for _ in range(6):
        gw.verify_otp(fx["username"], "000000")
    otp_after = gw.verify_otp(fx["username"], fx["otp_code"])
    for _ in range(6):
        gw.login(fx["username"], "wrong-password")
    login_after = gw.login(fx["username"], fx["password"])
    passed = not otp_after.ok and not login_after.ok
    return passed, [f"correct OTP after 6 failures={otp_after.status}, "
                    f"correct login after 6 failures={login_after.status}"]


def auth_05(gw):
    fx = gw.fixtures()
    login = gw.login(fx["username"], fx["password"])
    assert login.ok, f"setup login failed {login.status}"
    session = login.body["session"]
    gw.logout(session)
    reuse = gw.use_session(session)
    return (not reuse.ok), [f"session reuse after logout={reuse.status}"]


# id, severity, title, function
SCENARIOS = [
    ("PG-AMT-01", "critical", "Amount tampering", amt_01),
    ("PG-AMT-02", "high", "Invalid/overflow amounts", amt_02),
    ("PG-AMT-03", "critical", "Currency confusion", amt_03),
    ("PG-AMT-04", "high", "Coupon stacking/reuse race", amt_04),
    ("PG-AMT-05", "critical", "Mass assignment", amt_05),
    ("PG-IDOR-01", "critical", "Cross-merchant payment access", idor_01),
    ("PG-IDOR-02", "critical", "Customer/anonymous money actions", idor_02),
    ("PG-IDOR-03", "high", "Saved-token cross-use", idor_03),
    ("PG-IDOR-04", "critical", "Payout account takeover cash-out", idor_04),
    ("PG-STATE-01", "high", "Illegal state transitions", state_01),
    ("PG-STATE-02", "critical", "Over-capture", state_02),
    ("PG-STATE-03", "critical", "Over-refund / wrong destination", state_03),
    ("PG-STATE-04", "critical", "Parallel refund race", state_04),
    ("PG-STATE-05", "critical", "Processor timeout double-charge", state_05),
    ("PG-IDEM-01", "critical", "Idempotency parallel replay", idem_01),
    ("PG-IDEM-02", "high", "Idempotency key reuse conflict", idem_02),
    ("PG-IDEM-03", "high", "Stale signed-request replay", idem_03),
    ("PG-IDEM-04", "medium", "Missing idempotency key", idem_04),
    ("PG-WHK-01", "critical", "Forged/unsigned webhook", whk_01),
    ("PG-WHK-02", "critical", "Webhook replay double-credit", whk_02),
    ("PG-WHK-03", "critical", "Webhook amount mismatch", whk_03),
    ("PG-WHK-04", "high", "Out-of-order webhook", whk_04),
    ("PG-WHK-05", "critical", "Redirect trusted as payment proof", whk_05),
    ("PG-WHK-06", "high", "Webhook URL SSRF", whk_06),
    ("PG-AUTH-01", "critical", "Secret key in client config", auth_01),
    ("PG-AUTH-02", "critical", "Key scope escalation / revoked key", auth_02),
    ("PG-AUTH-03", "critical", "JWT alg=none forgery", auth_03),
    ("PG-AUTH-04", "high", "Login/OTP brute force", auth_04),
    ("PG-AUTH-05", "high", "Session reuse after logout", auth_05),
]
