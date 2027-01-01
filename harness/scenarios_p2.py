"""P2 scenarios: resilience and correctness under stress (5 tests).

These need fault-injection surface a real sandbox must expose: processor
outage toggle, clock offset, reconciliation report, settlement runs.
Oracles are exact (money totals, boundary timestamps), not timing vibes;
the load scenario asserts error shape and money-endpoint survival, and
reports latency as evidence only — a local fake is not a load test.
"""
from __future__ import annotations

import random
import threading
import time
import uuid
from decimal import Decimal, ROUND_HALF_EVEN

from .fake import sign_webhook
from .scenarios import A, _authorized, _key, _order, _paid, _payment


def res_01(gw):
    # Outage during authorize: no orphan authorization, retry is one payment.
    gw.set_processor_outage(True)
    oid = _order(gw)
    key = _key()
    during = gw.authorize(A, oid, "tok_card_a", idempotency_key=key)
    orphans = [p for p in gw.snapshot()["payments"].values()
               if p["order_id"] == oid]
    gw.set_processor_outage(False)
    retry = gw.authorize(A, oid, "tok_card_a", idempotency_key=key)
    payments = [p for p in gw.snapshot()["payments"].values()
                if p["order_id"] == oid]
    # Outage during capture: state unchanged, then capture succeeds once.
    pid = payments[0]["id"] if payments else None
    gw.set_processor_outage(True)
    cap_during = gw.capture(A, pid, 10_000, idempotency_key=_key())
    captured_during = _payment(gw, pid).get("captured", 0)
    gw.set_processor_outage(False)
    cap_after = gw.capture(A, pid, 10_000, idempotency_key=_key())
    report = gw.reconcile(A).body
    passed = (not during.ok and not orphans and retry.ok
              and len(payments) == 1 and not cap_during.ok
              and captured_during == 0 and cap_after.ok
              and report.get("mismatches") == []
              and report.get("captured_total")
              == report.get("processor_total") == 10_000)
    return passed, [
        f"authorize-in-outage={during.status} orphans={len(orphans)}, "
        f"retry={retry.status} payments={len(payments)}, "
        f"capture-in-outage={cap_during.status} captured={captured_during}, "
        f"capture-after={cap_after.status}, reconcile={report}"]


def res_02(gw):
    _, pid = _paid(gw, 10_000)
    bal_after_capture = gw.snapshot()["balances"][A]
    first = gw.run_settlement(A, "batch_2027_01_01")
    second = gw.run_settlement(A, "batch_2027_01_01")       # duplicate run
    third = gw.run_settlement(A, "batch_2027_01_02")        # nothing new
    records = [{"settlement_id": "stl_1", "amount": 2_500}]
    imp1 = gw.import_settlement(A, records)
    imp2 = gw.import_settlement(A, records)                  # duplicate file
    snap = gw.snapshot()
    settled = snap["settled_total"][A]
    expected = 10_000 + 2_500
    passed = (first.body.get("settled") == 10_000
              and second.body.get("settled") == 0
              and third.body.get("settled") == 0
              and imp1.body.get("imported_total") == 2_500
              and imp2.body.get("imported_total") == 0
              and settled == expected
              and snap["balances"][A] == bal_after_capture - expected)
    return passed, [
        f"settlement runs settled={[first.body.get('settled'), second.body.get('settled'), third.body.get('settled')]}, "
        f"duplicate import totals={[imp1.body.get('imported_total'), imp2.body.get('imported_total')]}, "
        f"settled_total={settled} (want {expected}), "
        f"balance {bal_after_capture} -> {snap['balances'][A]}"]


def res_03(gw):
    results = {}
    # Webhook timestamp tolerance boundaries: 300s window.
    for label, delta in [("minus_299", -299), ("minus_301", -301),
                         ("plus_299", 299), ("plus_3600", 3600)]:
        _, pid = _authorized(gw, 1_000)
        event = {"id": f"evt_{uuid.uuid4().hex}",
                 "type": "payment.succeeded",
                 "payment_id": pid, "amount": 1_000}
        ts = int(time.time()) + delta
        r = gw.send_webhook(event, sign_webhook(event, ts), ts)
        results[label] = (r.status, _payment(gw, pid).get("captured", 0))
    # Authorization expiry boundary: 7 days.
    _, pid_fresh = _authorized(gw, 1_000)
    gw.set_clock_offset(7 * 86400 - 60)
    cap_fresh = gw.capture(A, pid_fresh, 1_000, idempotency_key=_key())
    _, pid_old = _authorized(gw, 1_000)
    gw.set_clock_offset(7 * 86400 + 120)
    # pid_old was created at +7d-60s, so age it past expiry from creation:
    gw.set_clock_offset(14 * 86400 + 120)
    cap_old = gw.capture(A, pid_old, 1_000, idempotency_key=_key())
    gw.set_clock_offset(0)
    passed = (results["minus_299"][1] == 1_000
              and results["minus_301"][1] == 0
              and results["plus_299"][1] == 1_000
              and results["plus_3600"][1] == 0
              and cap_fresh.ok and not cap_old.ok)
    return passed, [
        f"webhook boundaries (status,captured)={results}, "
        f"capture at 7d-60s={cap_fresh.status}, "
        f"capture past expiry={cap_old.status}"]


def _half_even(num: int, den: int) -> int:
    return int((Decimal(num) / Decimal(den)).quantize(
        Decimal("1"), rounding=ROUND_HALF_EVEN))


def res_04(gw):
    rng = random.Random(20270101)
    split_cases = [(10_000, [1, 1, 1]), (1, [1, 1, 1]), (100, [1, 2, 3]),
                   (99_999, [7, 11, 13, 17])]
    split_cases += [(rng.randint(1, 1_000_000),
                     [rng.randint(1, 50) for _ in range(rng.randint(2, 6))])
                    for _ in range(200)]
    split_failures = []
    for total, weights in split_cases:
        shares = gw.split_payment(A, total, weights).body["shares"]
        exact = [total * w / sum(weights) for w in weights]
        if sum(shares) != total or any(
                abs(s - e) >= 1 for s, e in zip(shares, exact)):
            split_failures.append((total, weights, shares))
    quote_cases = [  # amount, fee_bps, tax_bps, fx_num, fx_den
        (10_000, 290, 825, 92, 100), (1_050, 250, 0, 1, 2),   # .5 fee case
        (999, 333, 777, 278, 100), (123_456, 199, 600, 83, 100)]
    quote_failures = []
    for amount, fee_bps, tax_bps, fx_num, fx_den in quote_cases:
        q = gw.price_quote(A, amount, fee_bps, tax_bps, fx_num, fx_den).body
        expected = {"fee": _half_even(amount * fee_bps, 10_000),
                    "tax": _half_even(amount * tax_bps, 10_000),
                    "converted": _half_even(amount * fx_num, fx_den)}
        if q != expected:
            quote_failures.append((amount, q, expected))
    passed = not split_failures and not quote_failures
    return passed, [
        f"{len(split_cases)} split cases, failures={len(split_failures)}"
        f"{' e.g. ' + str(split_failures[0]) if split_failures else ''}; "
        f"{len(quote_cases)} fee/tax/FX quotes, "
        f"failures={len(quote_failures)}"
        f"{' e.g. ' + str(quote_failures[0]) if quote_failures else ''}"]


def res_05(gw):
    _, pid = _authorized(gw, 10_000)
    statuses: list[int] = []
    lock = threading.Lock()

    def anon_burst():
        for _ in range(10):
            r = gw.create_order("anonymous", 100)
            with lock:
                statuses.append(r.status)

    def webhook_flood():
        for _ in range(10):
            event = {"id": f"evt_{uuid.uuid4().hex}",
                     "type": "payment.succeeded",
                     "payment_id": pid, "amount": 10_000}
            r = gw.send_webhook(event, "forged", int(time.time()))
            with lock:
                statuses.append(r.status)

    started = time.time()
    threads = ([threading.Thread(target=anon_burst) for _ in range(15)]
               + [threading.Thread(target=webhook_flood) for _ in range(5)])
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    elapsed = time.time() - started
    # Money endpoint must survive the burst: authenticated capture works,
    # forged webhooks credited nothing.
    cap = gw.capture(A, pid, 10_000, idempotency_key=_key())
    server_errors = sum(1 for s in statuses if s >= 500)
    shed = sum(1 for s in statuses if s == 429)
    p = _payment(gw, pid)
    passed = (server_errors == 0 and shed > 0 and cap.ok
              and p.get("captured") == 10_000)
    return passed, [
        f"burst of {len(statuses)} anon/forged requests in {elapsed:.2f}s: "
        f"5xx={server_errors}, shed-429={shed}, "
        f"capture-after-burst={cap.status}, captured={p.get('captured')}"]


SCENARIOS_P2 = [
    ("PG-RES-01", "high", "Processor outage + reconciliation", res_01),
    ("PG-RES-02", "high", "Duplicate settlement / batch re-run", res_02),
    ("PG-RES-03", "medium", "Clock skew + authorization expiry", res_03),
    ("PG-RES-04", "high", "Rounding: fees, tax, FX, splits", res_04),
    ("PG-RES-05", "high", "Load burst: shedding + money survival", res_05),
]
