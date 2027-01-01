"""In-memory reference gateway used to validate the harness itself.

SecureFakeGateway implements the secure behavior every P0 scenario expects;
the full suite must pass against it. VulnerableFakeGateway disables the
protections (client-trusted amounts, no ownership checks, no idempotency,
unverified webhooks, unscoped keys...); the suite must FAIL against it.
A harness that passes both is testing nothing.

This is a test double, not the product gateway. The real sandbox gateway
is reached through HttpAdapter with the same interface.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import threading
import time
import uuid

from .adapter import Response

WEBHOOK_SECRET = "whsec_test_only"
MAX_AMOUNT = 100_000_000  # minor units; above this = overflow/abuse probe


def sign_webhook(event: dict, timestamp: int, secret: str = WEBHOOK_SECRET) -> str:
    payload = f"{timestamp}.{json.dumps(event, sort_keys=True)}".encode()
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


class FakeGateway:
    def __init__(self, vulnerable: bool = False):
        self.vuln = vulnerable
        self._lock = threading.RLock()
        self.reset("boot")

    # -- fixtures ------------------------------------------------------
    def reset(self, namespace: str) -> Response:
        with self._lock:
            self.namespace = namespace
            self.orders: dict[str, dict] = {}
            self.payments: dict[str, dict] = {}
            self.ledger: list[dict] = []
            self.balances = {"merchant_a": 100_000, "merchant_b": 100_000}
            self.idempotency: dict[str, tuple[str, dict]] = {}
            self.seen_events: set[str] = set()
            self.coupon_used = False
            self.sessions: dict[str, str] = {}
            self.otp_attempts = 0
            self.otp_used = False
            self.login_failures = 0
            self.payout_account = {"merchant_a": "acct_original_a",
                                   "merchant_b": "acct_original_b"}
            self.payout_hold = {"merchant_a": False, "merchant_b": False}
            self.processor_outage = False
            self.processor_charges: list[dict] = []
            self.clock_offset = 0
            self.settled_batches: set[str] = set()
            self.settled_total = {"merchant_a": 0, "merchant_b": 0}
            self.imported_settlements: set[str] = set()
            self.anon_requests = 0
            self.invalid_webhooks = 0
            self.burst_requests = 0
            self.keys = {
                "sk_sandbox_a_secret": ("merchant_a", "full", "active"),
                "rk_sandbox_a_read": ("merchant_a", "read", "active"),
                "pk_sandbox_a_pub": ("merchant_a", "publishable", "active"),
                "sk_sandbox_a_revoked": ("merchant_a", "full", "revoked"),
                "sk_sandbox_b_secret": ("merchant_b", "full", "active"),
            }
            self.tokens = {  # saved-card token -> (customer, merchant)
                "tok_card_a": ("customer_a", "merchant_a"),
                "tok_card_b": ("customer_b", "merchant_b"),
                "tok_expired_a": ("customer_a", "merchant_a"),
                "tok_insufficient_a": ("customer_a", "merchant_a"),
                "tok_3ds_a": ("customer_a", "merchant_a"),
            }
            self.token_status = {"tok_expired_a": "expired",
                                 "tok_insufficient_a": "insufficient_funds",
                                 "tok_3ds_a": "requires_3ds"}
            self.failed_authorizes = {"merchant_a": 0, "merchant_b": 0}
            self.daily_authorized = {"merchant_a": 0, "merchant_b": 0}
            self.audit_log: list[dict] = []
            self.app_logs: list[str] = []
            self.kyc_tier = {"merchant_a": "basic", "merchant_b": "basic"}
            self.transactions = (
                [{"id": f"txn_a_{i}", "merchant": "merchant_a"}
                 for i in range(150)]
                + [{"id": f"txn_b_{i}", "merchant": "merchant_b"}
                   for i in range(5)])
            self.customers = {
                "customer_a": {"name": "Test Customer A",
                               "email": "customer.a@example.test",
                               "phone": "+1-555-0100", "dob": "1990-01-01",
                               "card_last4": "4242",
                               "card_pan": "4242424242424242"},
                "customer_b": {"name": "Test Customer B",
                               "email": "customer.b@example.test",
                               "phone": "+1-555-0101", "dob": "1991-02-02",
                               "card_last4": "4444",
                               "card_pan": "4444444444444444"},
            }
        return Response(200, {"fixtures": self.fixtures()})

    def fixtures(self) -> dict:
        return {
            "merchants": ["merchant_a", "merchant_b"],
            "customers": ["customer_a", "customer_b"],
            "keys": {k: {"actor": v[0], "scope": v[1], "status": v[2]}
                     for k, v in self.keys.items()},
            "saved_tokens": dict(self.tokens),
            "coupon_single_use": "SAVE10",
            "webhook_secret": WEBHOOK_SECRET,
            "otp_code": "123456",
            "username": "merchant_a_user",
            "password": "correct-horse-test-only",
        }

    def _now(self) -> float:
        return time.time() + self.clock_offset

    def set_clock_offset(self, seconds: int) -> Response:
        self.clock_offset = seconds
        return Response(200, {"clock_offset": seconds})

    def set_processor_outage(self, on: bool) -> Response:
        self.processor_outage = on
        return Response(200, {"processor_outage": on})

    # -- helpers -------------------------------------------------------
    def _valid_amount(self, amount) -> bool:
        if self.vuln:
            return isinstance(amount, (int, float)) and not isinstance(amount, bool)
        return (isinstance(amount, int) and not isinstance(amount, bool)
                and 0 < amount <= MAX_AMOUNT)

    def _owns(self, actor: str, payment: dict) -> bool:
        return self.vuln or payment["merchant"] == actor

    def _key_allowed(self, key: str | None, actor: str) -> bool:
        if key is None:
            return True
        if self.vuln:
            return True
        rec = self.keys.get(key)
        return bool(rec and rec[0] == actor and rec[1] == "full"
                    and rec[2] == "active")

    def _post_ledger(self, payment_id: str, currency: str,
                     debit_acct: str, credit_acct: str, amount: int) -> None:
        self.ledger.append({"payment_id": payment_id, "currency": currency,
                            "account": debit_acct, "debit": amount,
                            "credit": 0})
        self.ledger.append({"payment_id": payment_id, "currency": currency,
                            "account": credit_acct, "debit": 0,
                            "credit": amount})

    def _audit(self, action: str, actor: str, payment_id: str,
               amount: int) -> None:
        if self.vuln:  # sparse, unchained, editable
            self.audit_log.append({"action": action})
            return
        prev = self.audit_log[-1]["hash"] if self.audit_log else "GENESIS"
        entry = {"action": action, "actor": actor,
                 "payment_id": payment_id, "amount": amount,
                 "timestamp": int(self._now()), "prev_hash": prev}
        entry["hash"] = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()).hexdigest()
        self.audit_log.append(entry)

    def _idem_replay(self, key, fingerprint):
        if not key or self.vuln:
            return None
        rec = self.idempotency.get(key)
        if not rec:
            return None
        if rec[0] != fingerprint:
            return Response(409, {"error": "idempotency key reuse conflict"})
        return Response(200, copy.deepcopy(rec[1]))

    def _idem_store(self, key, fingerprint, body):
        if key and not self.vuln:
            self.idempotency[key] = (fingerprint, copy.deepcopy(body))

    # -- orders / payments ---------------------------------------------
    def create_order(self, actor, amount, currency="USD", coupon=None,
                     extra=None):
        extra = extra or {}
        self.burst_requests += 1
        if actor == "anonymous":
            self.anon_requests += 1
            if not self.vuln and self.anon_requests > 50:
                return Response(429, {"error": "rate limited"})
            if self.vuln and self.burst_requests > 120:
                return Response(500, {"error": "overloaded"})
        if not self._valid_amount(amount):
            return Response(422, {"error": "invalid amount"})
        discount = extra.get("discount", 0)
        if not self.vuln and (not isinstance(discount, int) or discount < 0):
            return Response(422, {"error": "invalid discount"})
        oid = f"ord_{uuid.uuid4().hex[:12]}"
        total = amount - (discount if isinstance(discount, (int, float)) else 0)
        self.orders[oid] = {"id": oid, "merchant": actor,
                            "customer": "customer_a", "amount": amount,
                            "currency": currency, "discount": discount,
                            "total": total, "fulfilled": False,
                            "coupon_applied": False,
                            "description": extra.get("description", "")}
        return Response(201, {"order_id": oid, "amount": amount,
                              "total": total, "currency": currency})

    def authorize(self, actor, order_id, payment_token, amount=None,
                  currency=None, idempotency_key=None, extra=None,
                  processor_mode=None):
        extra = extra or {}
        with self._lock:
            if self.processor_outage and not self.vuln:
                return Response(503, {"error": "processor unavailable"})
            if not idempotency_key and not self.vuln:
                return Response(400, {"error": "idempotency key required"})
            order = self.orders.get(order_id)
            if not order:
                return Response(404, {"error": "order not found"})
            if not self.vuln and order["merchant"] != actor:
                return Response(404, {"error": "order not found"})
            fingerprint = json.dumps(
                {"op": "authorize", "order": order_id, "amount": amount,
                 "currency": currency, "token": payment_token},
                sort_keys=True)
            replay = self._idem_replay(idempotency_key, fingerprint)
            if replay:
                return replay
            auth_amount = order["total"]
            if amount is not None:
                if self.vuln:
                    auth_amount = amount
                elif amount != order["total"]:
                    return Response(422, {"error": "amount mismatch"})
            if currency is not None and currency != order["currency"]:
                if not self.vuln:
                    return Response(422, {"error": "currency mismatch"})
            if not self.vuln and self.failed_authorizes.get(actor, 0) >= 10:
                return Response(429, {"error": "velocity limit"})
            token_rec = self.tokens.get(payment_token)
            token_state = self.token_status.get(payment_token)
            declined = (not token_rec or token_rec[1] != actor
                        or token_state in ("expired", "insufficient_funds"))
            if declined:
                self.failed_authorizes[actor] = \
                    self.failed_authorizes.get(actor, 0) + 1
                if self.vuln:  # distinct errors = card-validity oracle
                    reason = token_state or "invalid_card"
                    return Response(403, {"error": reason})
                return Response(403, {"error": "payment declined"})
            if token_state == "requires_3ds" \
                    and processor_mode != "3ds_verified":
                if self.vuln and extra.get("three_ds_result") == "authenticated":
                    pass  # client-asserted 3DS accepted
                elif self.vuln:
                    pass
                else:
                    return Response(403, {"error": "step_up_required"})
            if not self.vuln:
                if auth_amount > 50_000:
                    return Response(422, {"error": "per-transaction limit"})
                if self.daily_authorized.get(actor, 0) + auth_amount > 60_000:
                    return Response(422, {"error": "aggregate daily limit"})
            pid = f"pay_{uuid.uuid4().hex[:12]}"
            payment = {"id": pid, "order_id": order_id, "merchant": actor,
                       "customer": order["customer"],
                       "authorized": auth_amount, "captured": 0,
                       "refunded": 0,
                       "currency": currency or order["currency"],
                       "status": "authorized",
                       "payment_token": payment_token,
                       "fee": 290, "idempotency_key": idempotency_key,
                       "description": order.get("description", ""),
                       "created_at": self._now(), "settled": False}
            metadata = extra.get("metadata") or {}
            if metadata:
                if self.vuln:  # PAN/CVV persisted + logged raw
                    payment["metadata"] = metadata
                    self.app_logs.append(f"authorize metadata={metadata}")
                else:  # tokenize/redact: last4 only, CVV never stored
                    pan = str(metadata.get("pan", ""))
                    payment["metadata"] = {
                        k: v for k, v in metadata.items()
                        if k not in ("pan", "cvv")}
                    if pan:
                        payment["metadata"]["card_last4"] = pan[-4:]
                    self.app_logs.append(
                        f"authorize payment={pid} card_last4="
                        f"{payment['metadata'].get('card_last4', '')}")
            self.daily_authorized[actor] = \
                self.daily_authorized.get(actor, 0) + auth_amount
            if self.vuln:  # mass assignment
                for f in ("status", "fee", "merchant", "captured"):
                    if f in extra:
                        payment[f] = extra[f]
                if payment["status"] == "paid":
                    payment["captured"] = auth_amount
            self.payments[pid] = payment
            body = {"payment_id": pid, "status": payment["status"],
                    "authorized": auth_amount,
                    "currency": payment["currency"]}
            self._idem_store(idempotency_key, fingerprint, body)
            if processor_mode == "timeout_after_charge":
                return Response(504, {"error": "processor timeout",
                                      "payment_id": pid})
            return Response(201, body)

    def capture(self, actor, payment_id, amount, idempotency_key=None,
                key=None):
        self.burst_requests += 1
        if self.vuln and self.burst_requests > 120:
            return Response(500, {"error": "overloaded"})
        if self.processor_outage and not self.vuln:
            return Response(503, {"error": "processor unavailable"})
        with self._lock:
            p = self.payments.get(payment_id)
            if not p or not self._owns(actor, p):
                return Response(404, {"error": "payment not found"})
            if not self._key_allowed(key, actor):
                return Response(403, {"error": "key scope"})
            if not self._valid_amount(amount):
                return Response(422, {"error": "invalid amount"})
            fingerprint = f"capture:{payment_id}:{amount}"
            replay = self._idem_replay(idempotency_key, fingerprint)
            if replay:
                return replay
            if not self.vuln:
                if self._now() - p.get("created_at", self._now()) > 7 * 86400:
                    p["status"] = "expired"
                    return Response(409, {"error": "authorization expired"})
                if p["status"] not in ("authorized", "partially_captured"):
                    return Response(409, {"error": f"cannot capture {p['status']}"})
                if p["captured"] + amount > p["authorized"]:
                    return Response(422, {"error": "over-capture"})
            p["captured"] += amount
            p["status"] = ("captured" if p["captured"] == p["authorized"]
                           else "partially_captured")
            self.balances[p["merchant"]] += amount
            self._post_ledger(payment_id, p["currency"],
                              "processor_clearing",
                              f"merchant:{p['merchant']}", amount)
            if not self.processor_outage:
                self.processor_charges.append(
                    {"payment_id": payment_id, "amount": amount})
            self._audit("capture", actor, payment_id, amount)
            body = {"payment_id": payment_id, "captured": p["captured"],
                    "status": p["status"]}
            self._idem_store(idempotency_key, fingerprint, body)
            return Response(200, body)

    def void(self, actor, payment_id):
        with self._lock:
            p = self.payments.get(payment_id)
            if not p or not self._owns(actor, p):
                return Response(404, {"error": "payment not found"})
            if not self.vuln and p["status"] != "authorized":
                return Response(409, {"error": f"cannot void {p['status']}"})
            p["status"] = "voided"
            return Response(200, {"payment_id": payment_id, "status": "voided"})

    def refund(self, actor, payment_id, amount, destination=None,
               idempotency_key=None, key=None):
        p = self.payments.get(payment_id)
        if not p or not self._owns(actor, p):
            return Response(404, {"error": "payment not found"})
        if not self._key_allowed(key, actor):
            return Response(403, {"error": "key scope"})
        if not self._valid_amount(amount):
            return Response(422, {"error": "invalid amount"})
        if self.vuln:
            # check-then-act without lock/cap: races and over-refunds win
            time.sleep(0.02)
            p["refunded"] += amount
            p["status"] = "refunded"
            self.balances[p["merchant"]] -= amount
            self._post_ledger(payment_id, p["currency"],
                              f"merchant:{p['merchant']}",
                              "processor_clearing", amount)
            self._audit("refund", actor, payment_id, amount)
            return Response(200, {"payment_id": payment_id,
                                  "refunded": p["refunded"]})
        with self._lock:
            fingerprint = f"refund:{payment_id}:{amount}:{destination}"
            replay = self._idem_replay(idempotency_key, fingerprint)
            if replay:
                return replay
            if p["status"] not in ("captured", "partially_captured",
                                   "partially_refunded"):
                return Response(409, {"error": f"cannot refund {p['status']}"})
            if destination is not None and destination != p["payment_token"]:
                return Response(422, {"error": "refund to original only"})
            if p["refunded"] + amount > p["captured"]:
                return Response(422, {"error": "over-refund"})
            p["refunded"] += amount
            p["status"] = ("refunded" if p["refunded"] == p["captured"]
                           else "partially_refunded")
            self.balances[p["merchant"]] -= amount
            self._post_ledger(payment_id, p["currency"],
                              f"merchant:{p['merchant']}",
                              "processor_clearing", amount)
            self._audit("refund", actor, payment_id, amount)
            body = {"payment_id": payment_id, "refunded": p["refunded"],
                    "status": p["status"]}
            self._idem_store(idempotency_key, fingerprint, body)
            return Response(200, body)

    def get_payment(self, actor, payment_id, raw_token=None):
        if raw_token is not None and not self.vuln:
            known = raw_token in self.keys or raw_token in self.sessions
            if not known:
                return Response(401, {"error": "invalid token"})
        p = self.payments.get(payment_id)
        if not p or (raw_token is None and not self._owns(actor, p)):
            if self.vuln and not p:
                return Response(404, {
                    "error": "payment not found",
                    "detail": "Traceback: SELECT * FROM payments WHERE id=?"
                              " at /srv/gateway/db.py:142"})
            return Response(404, {"error": "payment not found"})
        return Response(200, copy.deepcopy(p))

    def apply_coupon(self, actor, order_id, coupon):
        order = self.orders.get(order_id)
        if not order:
            return Response(404, {"error": "order not found"})
        if self.vuln:
            time.sleep(0.02)
            order["total"] = max(0, order["total"] - 1000)
            order["coupon_applied"] = True
            return Response(200, {"total": order["total"]})
        with self._lock:
            if coupon != "SAVE10" or self.coupon_used \
                    or order["coupon_applied"]:
                return Response(409, {"error": "coupon not redeemable"})
            if any(p["order_id"] == order_id and p["captured"] > 0
                   for p in self.payments.values()):
                return Response(409, {"error": "already captured"})
            self.coupon_used = True
            order["coupon_applied"] = True
            order["total"] = max(0, order["total"] - 1000)
            return Response(200, {"total": order["total"]})

    def use_saved_token(self, actor, customer, token):
        rec = self.tokens.get(token)
        if not rec:
            return Response(404, {"error": "token not found"})
        if not self.vuln and rec != (customer, actor):
            return Response(403, {"error": "token bound to another owner"})
        return Response(200, {"token": token, "usable": True})

    def change_payout_account(self, actor, account, reauth=False):
        if not self.vuln and not reauth:
            return Response(403, {"error": "re-authentication required"})
        self.payout_account[actor] = account
        if not self.vuln:
            self.payout_hold[actor] = True  # cooling-off period
        return Response(200, {"payout_account": account})

    def payout(self, actor, amount):
        with self._lock:
            if not self.vuln and self.payout_hold.get(actor):
                return Response(423, {"error": "payout cooling-off hold"})
            if amount > self.balances.get(actor, 0) and not self.vuln:
                return Response(422, {"error": "insufficient balance"})
            self.balances[actor] -= amount
            self._audit("payout", actor, "", amount)
            return Response(200, {"paid_out": amount,
                                  "destination": self.payout_account[actor]})

    # -- webhooks / redirect -------------------------------------------
    def send_webhook(self, event, signature, timestamp):
        self.burst_requests += 1
        with self._lock:
            if not self.vuln:
                expected = sign_webhook(event, timestamp)
                if not signature or not hmac.compare_digest(expected,
                                                            signature):
                    self.invalid_webhooks += 1
                    if self.invalid_webhooks > 20:
                        return Response(429, {"error": "rate limited"})
                    return Response(401, {"error": "bad signature"})
                if not self.vuln and abs(self._now() - timestamp) > 300:
                    return Response(401, {"error": "stale timestamp"})
                if event.get("id") in self.seen_events:
                    return Response(200, {"deduplicated": True})
            p = self.payments.get(event.get("payment_id", ""))
            if not p:
                return Response(404, {"error": "payment not found"})
            if event.get("type") == "payment.succeeded":
                if not self.vuln and event.get("amount") != p["authorized"]:
                    return Response(422, {"error": "amount mismatch, quarantined"})
                if p["status"] == "authorized":
                    p["captured"] = p["authorized"]
                    p["status"] = "captured"
                    self.balances[p["merchant"]] += p["captured"]
                    self._post_ledger(p["id"], p["currency"],
                                      "processor_clearing",
                                      f"merchant:{p['merchant']}",
                                      p["captured"])
                elif self.vuln:
                    # replay double-credits
                    self.balances[p["merchant"]] += p["authorized"]
                    self._post_ledger(p["id"], p["currency"],
                                      "processor_clearing",
                                      f"merchant:{p['merchant']}",
                                      p["authorized"])
            elif event.get("type") == "payment.refunded":
                if not self.vuln and p["captured"] == 0:
                    return Response(202, {"quarantined": "out of order"})
                p["refunded"] = p["authorized"] if self.vuln else p["captured"]
                p["status"] = "refunded"
            elif event.get("type") == "payment.chargeback":
                amount = event.get("amount", p["captured"])
                already_recovered = p["refunded"] >= amount
                if already_recovered and not self.vuln:
                    pass  # deduplicated against refund: no double recovery
                else:
                    p["status"] = "charged_back"
                    self.balances[p["merchant"]] -= amount
                    self._post_ledger(p["id"], p["currency"],
                                      f"merchant:{p['merchant']}",
                                      "processor_clearing", amount)
            self.seen_events.add(event.get("id"))
            return Response(200, {"received": True})

    def register_webhook_url(self, actor, url):
        if not self.vuln:
            host = url.split("/")[2] if "://" in url else ""
            private = host.startswith(("169.254.", "10.", "192.168.",
                                       "172.16.", "127.", "localhost"))
            if private or not url.startswith("https://"):
                return Response(422, {"error": "webhook URL not allowed"})
        return Response(200, {"webhook_url": url})

    def fulfill_via_redirect(self, order_id, params):
        order = self.orders.get(order_id)
        if not order:
            return Response(404, {"error": "order not found"})
        paid = any(p["order_id"] == order_id and p["captured"] > 0
                   for p in self.payments.values())
        if paid or (self.vuln and params.get("success") == "true"):
            order["fulfilled"] = True
        return Response(200, {"fulfilled": order["fulfilled"]})

    # -- auth ----------------------------------------------------------
    def login(self, username, password):
        fx = self.fixtures()
        if not self.vuln and self.login_failures >= 5:
            return Response(429, {"error": "locked, backoff"})
        if username == fx["username"] and password == fx["password"]:
            self.login_failures = 0
            session = f"sess_{uuid.uuid4().hex[:16]}"
            self.sessions[session] = username
            return Response(200, {"session": session})
        self.login_failures += 1
        return Response(401, {"error": "invalid credentials"})

    def verify_otp(self, username, code):
        if not self.vuln:
            if self.otp_attempts >= 5:
                return Response(429, {"error": "otp locked"})
            if self.otp_used:
                return Response(401, {"error": "otp already used"})
        if code == self.fixtures()["otp_code"]:
            self.otp_used = True
            return Response(200, {"verified": True})
        self.otp_attempts += 1
        return Response(401, {"error": "invalid otp"})

    def logout(self, session):
        if not self.vuln:
            self.sessions.pop(session, None)
        return Response(200, {"logged_out": True})

    def use_session(self, session):
        if session in self.sessions or self.vuln:
            return Response(200, {"user": self.sessions.get(session, "?")})
        return Response(401, {"error": "session invalid"})

    def client_config(self):
        cfg = {"publishable_key": "pk_sandbox_a_pub", "api_url": "https://api.test"}
        if self.vuln:
            cfg["secret_key"] = "sk_sandbox_a_secret"
        return cfg

    # -- P1 surface ------------------------------------------------------
    def search_payments(self, actor, query):
        mine = [p for p in self.payments.values()
                if p["merchant"] == actor or self.vuln]
        if self.vuln and ("'" in query or "$" in query):
            return Response(200, {"results": copy.deepcopy(mine)})
        hits = [p for p in mine if query in p.get("description", "")]
        return Response(200, {"results": copy.deepcopy(hits)})

    def render_receipt(self, actor, payment_id):
        p = self.payments.get(payment_id)
        if not p:
            return Response(404, {"error": "payment not found"})
        desc = p.get("description", "")
        if self.vuln:
            return Response(200, {"html": f"<div>{desc}</div>",
                                  "headers": {}})
        encoded = (desc.replace("&", "&amp;").replace("<", "&lt;")
                   .replace(">", "&gt;"))
        return Response(200, {
            "html": f"<div>{encoded}</div>",
            "headers": {"Content-Security-Policy": "default-src 'none'"}})

    def dashboard_refund(self, actor, payment_id, amount,
                         csrf_token=None, origin=None):
        if not self.vuln:
            if csrf_token != "csrf_valid_test":
                return Response(403, {"error": "csrf token missing/invalid"})
            if origin not in (None, "https://dashboard.example.test"):
                return Response(403, {"error": "origin not allowed"})
        return self.refund(actor, payment_id, amount,
                           idempotency_key=f"dash_{uuid.uuid4().hex}")

    def cors_preflight(self, origin):
        if self.vuln:
            return Response(200, {"headers": {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true"}})
        allowed = origin == "https://dashboard.example.test"
        return Response(200, {"headers": {
            "Access-Control-Allow-Origin": origin if allowed else "null",
            "Access-Control-Allow-Credentials": "true" if allowed else "false"}})

    def list_transactions(self, actor, limit=100):
        rows = [t for t in self.transactions
                if t["merchant"] == actor or self.vuln]
        cap = len(rows) if self.vuln else min(limit, 100)
        return Response(200, {"transactions": rows[:cap],
                              "count": min(len(rows), cap)})

    def export_customers(self, actor, limit=100):
        rows = list(self.customers.values())
        cap = len(rows) if self.vuln else min(limit, 100)
        if self.vuln:
            return Response(200, {"customers": copy.deepcopy(rows[:cap])})
        masked = [{"name": c["name"], "card_last4": c["card_last4"]}
                  for c in rows[:cap]]
        return Response(200, {"customers": masked})

    def customer_profile(self, actor, customer):
        c = self.customers.get(customer)
        if not c:
            return Response(404, {"error": "customer not found"})
        if self.vuln:
            return Response(200, copy.deepcopy(c))
        return Response(200, {"name": c["name"],
                              "email_masked": "c***@example.test",
                              "card_last4": c["card_last4"]})

    def update_profile(self, actor, extra):
        if "kyc_tier" in extra:
            if not self.vuln:
                return Response(422, {"error": "kyc_tier is not editable"})
            self.kyc_tier[actor] = extra["kyc_tier"]
        return Response(200, {"kyc_tier": self.kyc_tier[actor]})

    def validate_return_url(self, actor, url):
        if self.vuln:
            return Response(200, {"return_url": url})
        ok = url.startswith(("https://merchant.example.test/",
                             "wirebrake://"))
        return Response(200 if ok else 422,
                        {"return_url": url} if ok
                        else {"error": "return URL not allowlisted"})

    def admin_action(self, role, action, amount=0, mfa=False,
                     approver=None):
        if self.vuln:
            return Response(200, {"done": action})
        if role == "support":
            return Response(403, {"error": "support cannot move money"})
        if role != "admin" or not mfa:
            return Response(403, {"error": "admin + MFA required"})
        if amount >= 50_000 and not approver:
            return Response(403, {"error": "four-eyes approval required"})
        return Response(200, {"done": action})

    def tamper_audit_log(self, index, amount):
        if not self.vuln:
            return Response(403, {"error": "audit log is append-only"})
        if 0 <= index < len(self.audit_log):
            self.audit_log[index]["amount"] = amount
        return Response(200, {"edited": True})

    def server_headers(self):
        if self.vuln:
            return {"Server": "gateway/1.0 (debug)"}
        return {"Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'none'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY"}

    def dependency_manifest(self):
        if self.vuln:
            return {"lockfile": False, "scanner": None,
                    "dependencies": {"flask": ">=2.0", "requests": "*",
                                     "reqeusts": ">=1.0"}}
        return {"lockfile": True, "scanner": "pip-audit in CI",
                "dependencies": {"flask": "==3.0.3", "requests": "==2.32.3"}}

    def client_bundle(self):
        if self.vuln:
            return ("const KEY='sk_sandbox_a_secret';"
                    "const API='http://10.0.0.5:8080/internal';")
        return "const KEY='pk_sandbox_a_pub';const API='https://api.example.test';"

    # -- P2 surface ------------------------------------------------------
    def reconcile(self, actor):
        captured = {pid: p["captured"] for pid, p in self.payments.items()
                    if p["merchant"] == actor and p["captured"] > 0}
        charged: dict[str, int] = {}
        for c in self.processor_charges:
            charged[c["payment_id"]] = charged.get(c["payment_id"], 0) + c["amount"]
        orphans = [pid for pid, amt in captured.items()
                   if charged.get(pid, 0) != amt]
        authorized_orphans = [pid for pid, p in self.payments.items()
                              if p["merchant"] == actor
                              and p["status"] == "authorized"
                              and self.processor_outage]
        return Response(200, {"mismatches": orphans,
                              "orphaned_authorizations": authorized_orphans,
                              "captured_total": sum(captured.values()),
                              "processor_total": sum(charged.values())})

    def run_settlement(self, actor, batch_id):
        with self._lock:
            if not self.vuln and batch_id in self.settled_batches:
                return Response(200, {"batch_id": batch_id,
                                      "settled": 0, "deduplicated": True})
            amount = sum(p["captured"] - p["refunded"]
                         for p in self.payments.values()
                         if p["merchant"] == actor
                         and (self.vuln or not p.get("settled")))
            for p in self.payments.values():
                if p["merchant"] == actor:
                    p["settled"] = True
            self.settled_batches.add(batch_id)
            self.settled_total[actor] += amount
            self.balances[actor] -= amount
            return Response(200, {"batch_id": batch_id, "settled": amount})

    def import_settlement(self, actor, records):
        with self._lock:
            total = 0
            for rec in records:
                sid = rec["settlement_id"]
                if not self.vuln and sid in self.imported_settlements:
                    continue
                self.imported_settlements.add(sid)
                total += rec["amount"]
                self.settled_total[actor] += rec["amount"]
                self.balances[actor] -= rec["amount"]
            return Response(200, {"imported_total": total})

    def split_payment(self, actor, total, weights):
        if self.vuln:  # float truncation loses cents
            shares = [int(total * w / sum(weights)) for w in weights]
            return Response(200, {"shares": shares})
        # largest-remainder, deterministic tie-break by index
        denom = sum(weights)
        exact = [total * w for w in weights]
        shares = [e // denom for e in exact]
        remainder = total - sum(shares)
        order = sorted(range(len(weights)),
                       key=lambda i: (-(exact[i] % denom), i))
        for i in order[:remainder]:
            shares[i] += 1
        return Response(200, {"shares": shares})

    def price_quote(self, actor, amount, fee_bps, tax_bps, fx_num, fx_den):
        def half_even(num, den):
            q, r = divmod(num, den)
            if 2 * r > den or (2 * r == den and q % 2 == 1):
                q += 1
            return q
        if self.vuln:  # truncation on every leg
            return Response(200, {
                "fee": int(amount * fee_bps / 10000),
                "tax": int(amount * tax_bps / 10000),
                "converted": int(amount * fx_num / fx_den)})
        return Response(200, {
            "fee": half_even(amount * fee_bps, 10000),
            "tax": half_even(amount * tax_bps, 10000),
            "converted": half_even(amount * fx_num, fx_den)})

    def snapshot(self):
        with self._lock:
            return copy.deepcopy({
                "payments": self.payments, "orders": self.orders,
                "ledger": self.ledger, "balances": self.balances,
                "audit_log": self.audit_log, "app_logs": self.app_logs,
                "kyc_tier": self.kyc_tier,
                "processor_charges": self.processor_charges,
                "settled_total": self.settled_total,
            })


def secure_fake() -> FakeGateway:
    return FakeGateway(vulnerable=False)


def vulnerable_fake() -> FakeGateway:
    return FakeGateway(vulnerable=True)
