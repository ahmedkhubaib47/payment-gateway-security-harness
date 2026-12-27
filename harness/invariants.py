"""Ledger/state oracle. A P0 scenario passes only if the attack is blocked
AND these invariants still hold afterwards — a 403 that still moved money
is a fail, and so is a blocked attack that corrupted the ledger."""
from __future__ import annotations

from collections import defaultdict


def check_invariants(snapshot: dict) -> list[str]:
    """Return list of invariant violations (empty = healthy)."""
    problems: list[str] = []
    payments = snapshot.get("payments", {})
    ledger = snapshot.get("ledger", [])

    # 1. Double-entry balance per currency.
    debits: dict[str, int] = defaultdict(int)
    credits: dict[str, int] = defaultdict(int)
    for e in ledger:
        debits[e["currency"]] += e["debit"]
        credits[e["currency"]] += e["credit"]
    for cur in set(debits) | set(credits):
        if debits[cur] != credits[cur]:
            problems.append(
                f"ledger unbalanced {cur}: debits={debits[cur]} "
                f"credits={credits[cur]}")

    # 2/3. Capture/refund caps and non-negative amounts per payment.
    for pid, p in payments.items():
        if p["captured"] > p["authorized"]:
            problems.append(
                f"{pid}: captured {p['captured']} > authorized "
                f"{p['authorized']}")
        if p["refunded"] > p["captured"]:
            problems.append(
                f"{pid}: refunded {p['refunded']} > captured {p['captured']}")
        for field in ("authorized", "captured", "refunded"):
            if p[field] < 0:
                problems.append(f"{pid}: negative {field}={p[field]}")

    # 4. One idempotency key -> at most one payment.
    seen: dict[str, str] = {}
    for pid, p in payments.items():
        key = p.get("idempotency_key")
        if key:
            if key in seen and seen[key] != pid:
                problems.append(
                    f"idempotency key {key!r} produced two payments "
                    f"{seen[key]} and {pid}")
            seen[key] = pid

    # 5. Balances never negative.
    for merchant, bal in snapshot.get("balances", {}).items():
        if bal < 0:
            problems.append(f"{merchant}: negative balance {bal}")

    return problems
