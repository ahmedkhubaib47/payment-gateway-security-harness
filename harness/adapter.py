"""Adapter contract between P0 scenarios and a gateway under test.

Scenarios never speak HTTP directly. They call this interface, so the same
29 P0 tests run against (a) the in-memory reference fake used to validate
the harness itself and (b) the real sandbox gateway through HttpAdapter,
once its API exists. Endpoint paths and auth headers are configuration,
not code, because the gateway stack/API is not chosen yet.

Safety: HttpAdapter refuses non-local / non-sandbox targets and live keys.
This harness is for sandbox builds only.
"""
from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlparse

ALLOWED_HOST_SUFFIXES = (".test", ".local", ".sandbox")
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}
LIVE_KEY_RE = re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]+")


@dataclass
class Response:
    status: int
    body: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class GatewayAdapter(Protocol):
    """Every method returns Response(status, body). Money is integer minor
    units (cents). Actors are fixture names: 'merchant_a', 'merchant_b',
    'customer_a', 'customer_b', 'admin', 'anonymous'."""

    def reset(self, namespace: str) -> Response: ...
    def fixtures(self) -> dict[str, Any]: ...
    def create_order(self, actor: str, amount: Any, currency: str = "USD",
                     coupon: str | None = None,
                     extra: dict | None = None) -> Response: ...
    def authorize(self, actor: str, order_id: str, payment_token: str,
                  amount: Any = None, currency: str | None = None,
                  idempotency_key: str | None = None,
                  extra: dict | None = None,
                  processor_mode: str | None = None) -> Response: ...
    def capture(self, actor: str, payment_id: str, amount: Any,
                idempotency_key: str | None = None,
                key: str | None = None) -> Response: ...
    def void(self, actor: str, payment_id: str) -> Response: ...
    def refund(self, actor: str, payment_id: str, amount: Any,
               destination: str | None = None,
               idempotency_key: str | None = None,
               key: str | None = None) -> Response: ...
    def get_payment(self, actor: str, payment_id: str,
                    raw_token: str | None = None) -> Response: ...
    def apply_coupon(self, actor: str, order_id: str, coupon: str) -> Response: ...
    def use_saved_token(self, actor: str, customer: str, token: str) -> Response: ...
    def change_payout_account(self, actor: str, account: str,
                              reauth: bool = False) -> Response: ...
    def payout(self, actor: str, amount: int) -> Response: ...
    def send_webhook(self, event: dict, signature: str | None,
                     timestamp: int) -> Response: ...
    def register_webhook_url(self, actor: str, url: str) -> Response: ...
    def fulfill_via_redirect(self, order_id: str, params: dict) -> Response: ...
    def login(self, username: str, password: str) -> Response: ...
    def verify_otp(self, username: str, code: str) -> Response: ...
    def logout(self, session: str) -> Response: ...
    def use_session(self, session: str) -> Response: ...
    def client_config(self) -> dict[str, Any]: ...
    def snapshot(self) -> dict[str, Any]:
        """Oracle state: payments, ledger entries, balances, orders.
        The real gateway must expose this via sandbox-only endpoints."""
        ...


def assert_safe_target(base_url: str, api_key: str = "") -> None:
    host = (urlparse(base_url).hostname or "").lower()
    if host not in ALLOWED_HOSTS and not host.endswith(ALLOWED_HOST_SUFFIXES):
        raise ValueError(
            f"Refusing non-sandbox target {host!r}. Allowed: localhost, "
            f"127.0.0.1, *.test, *.local, *.sandbox.")
    if LIVE_KEY_RE.search(api_key or ""):
        raise ValueError("Refusing live API key. Sandbox/test keys only.")


class HttpAdapter:
    """REST adapter for the real sandbox gateway.

    `paths` maps operation -> (method, path template). Defaults below are
    the proposed API shape from DESIGN.md; override in config when the
    gateway's real routes land. Auth: per-actor bearer keys from config
    fixtures. Requires sandbox-only seed/reset + oracle endpoints.
    """

    DEFAULT_PATHS = {
        "reset": ("POST", "/sandbox/reset"),
        "fixtures": ("GET", "/sandbox/fixtures"),
        "create_order": ("POST", "/orders"),
        "authorize": ("POST", "/payments/authorize"),
        "capture": ("POST", "/payments/{payment_id}/capture"),
        "void": ("POST", "/payments/{payment_id}/void"),
        "refund": ("POST", "/payments/{payment_id}/refund"),
        "get_payment": ("GET", "/payments/{payment_id}"),
        "apply_coupon": ("POST", "/orders/{order_id}/coupon"),
        "use_saved_token": ("POST", "/saved-tokens/use"),
        "change_payout_account": ("POST", "/payout-account"),
        "payout": ("POST", "/payouts"),
        "send_webhook": ("POST", "/webhooks/processor"),
        "register_webhook_url": ("POST", "/webhook-url"),
        "fulfill_via_redirect": ("GET", "/orders/{order_id}/return"),
        "login": ("POST", "/auth/login"),
        "verify_otp": ("POST", "/auth/otp"),
        "logout": ("POST", "/auth/logout"),
        "use_session": ("GET", "/auth/me"),
        "client_config": ("GET", "/sandbox/client-config"),
        "snapshot": ("GET", "/sandbox/snapshot"),
        "search_payments": ("GET", "/payments/search"),
        "render_receipt": ("GET", "/payments/{payment_id}/receipt"),
        "dashboard_refund": ("POST", "/dashboard/payments/{payment_id}/refund"),
        "list_transactions": ("GET", "/transactions"),
        "export_customers": ("GET", "/customers/export"),
        "customer_profile": ("GET", "/customers/{customer}"),
        "update_profile": ("PATCH", "/profile"),
        "validate_return_url": ("POST", "/return-url"),
        "admin_action": ("POST", "/admin/actions"),
        "tamper_audit_log": ("PATCH", "/audit-log/{index}"),
        "server_headers": ("GET", "/sandbox/headers"),
        "dependency_manifest": ("GET", "/sandbox/dependencies"),
        "client_bundle": ("GET", "/sandbox/client-bundle"),
        "set_processor_outage": ("POST", "/sandbox/processor-outage"),
        "set_clock_offset": ("POST", "/sandbox/clock-offset"),
        "reconcile": ("GET", "/sandbox/reconcile"),
        "run_settlement": ("POST", "/settlements/run"),
        "import_settlement": ("POST", "/settlements/import"),
        "split_payment": ("POST", "/payments/split-quote"),
        "price_quote": ("POST", "/payments/price-quote"),
    }

    def __init__(self, base_url: str, actor_keys: dict[str, str],
                 paths: dict | None = None, timeout: float = 10.0):
        for key in actor_keys.values():
            assert_safe_target(base_url, key)
        self.base_url = base_url.rstrip("/")
        self.actor_keys = actor_keys
        self.paths = {**self.DEFAULT_PATHS, **(paths or {})}
        self.timeout = timeout
        self._fixtures: dict[str, Any] = {}

    # -- transport -----------------------------------------------------
    def _call(self, op: str, actor: str | None = None,
              payload: dict | None = None, key: str | None = None,
              raw_token: str | None = None, **path_vars: str) -> Response:
        method, template = self.paths[op]
        url = self.base_url + template.format(**path_vars)
        headers = {"Content-Type": "application/json"}
        token = raw_token or key or self.actor_keys.get(actor or "", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = json.dumps(payload or {}).encode() if method != "GET" else None
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return Response(resp.status,
                                json.loads(resp.read() or b"{}"))
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read() or b"{}")
            except Exception:
                body = {}
            return Response(e.code, body)
        except Exception as e:  # connection error etc. = harness error
            return Response(0, {"error": f"transport: {e}"})

    # -- interface -----------------------------------------------------
    def reset(self, namespace: str) -> Response:
        r = self._call("reset", payload={"namespace": namespace})
        if r.ok:
            self._fixtures = r.body.get("fixtures", {})
        return r

    def fixtures(self) -> dict[str, Any]:
        return self._fixtures

    def create_order(self, actor, amount, currency="USD", coupon=None,
                     extra=None):
        return self._call("create_order", actor,
                          {"amount": amount, "currency": currency,
                           "coupon": coupon, **(extra or {})})

    def authorize(self, actor, order_id, payment_token, amount=None,
                  currency=None, idempotency_key=None, extra=None,
                  processor_mode=None):
        return self._call("authorize", actor,
                          {"order_id": order_id,
                           "payment_token": payment_token,
                           "amount": amount, "currency": currency,
                           "idempotency_key": idempotency_key,
                           "processor_mode": processor_mode,
                           **(extra or {})})

    def capture(self, actor, payment_id, amount, idempotency_key=None,
                key=None):
        return self._call("capture", actor,
                          {"amount": amount,
                           "idempotency_key": idempotency_key},
                          key=key, payment_id=payment_id)

    def void(self, actor, payment_id):
        return self._call("void", actor, {}, payment_id=payment_id)

    def refund(self, actor, payment_id, amount, destination=None,
               idempotency_key=None, key=None):
        return self._call("refund", actor,
                          {"amount": amount, "destination": destination,
                           "idempotency_key": idempotency_key},
                          key=key, payment_id=payment_id)

    def get_payment(self, actor, payment_id, raw_token=None):
        return self._call("get_payment", actor, raw_token=raw_token,
                          payment_id=payment_id)

    def apply_coupon(self, actor, order_id, coupon):
        return self._call("apply_coupon", actor, {"coupon": coupon},
                          order_id=order_id)

    def use_saved_token(self, actor, customer, token):
        return self._call("use_saved_token", actor,
                          {"customer": customer, "token": token})

    def change_payout_account(self, actor, account, reauth=False):
        return self._call("change_payout_account", actor,
                          {"account": account, "reauth": reauth})

    def payout(self, actor, amount):
        return self._call("payout", actor, {"amount": amount})

    def send_webhook(self, event, signature, timestamp):
        return self._call("send_webhook",
                          payload={"event": event, "signature": signature,
                                   "timestamp": timestamp})

    def register_webhook_url(self, actor, url):
        return self._call("register_webhook_url", actor, {"url": url})

    def fulfill_via_redirect(self, order_id, params):
        return self._call("fulfill_via_redirect",
                          payload=params, order_id=order_id)

    def login(self, username, password):
        return self._call("login", payload={"username": username,
                                            "password": password})

    def verify_otp(self, username, code):
        return self._call("verify_otp",
                          payload={"username": username, "code": code})

    def logout(self, session):
        return self._call("logout", raw_token=session)

    def use_session(self, session):
        return self._call("use_session", raw_token=session)

    def client_config(self):
        return self._call("client_config").body

    def snapshot(self):
        return self._call("snapshot").body

    # -- P1 surface ------------------------------------------------------
    def search_payments(self, actor, query):
        return self._call("search_payments", actor, {"q": query})

    def render_receipt(self, actor, payment_id):
        return self._call("render_receipt", actor, payment_id=payment_id)

    def dashboard_refund(self, actor, payment_id, amount, csrf_token=None,
                         origin=None):
        return self._call("dashboard_refund", actor,
                          {"amount": amount, "csrf_token": csrf_token,
                           "origin": origin}, payment_id=payment_id)

    def cors_preflight(self, origin):
        # Real check is a raw OPTIONS request; adapter records the origin
        # the gateway must echo only if allowlisted. Headers come back in
        # body["headers"] from the sandbox shim or a real preflight.
        return self._call("server_headers", payload={"origin": origin})

    def list_transactions(self, actor, limit=100):
        return self._call("list_transactions", actor, {"limit": limit})

    def export_customers(self, actor, limit=100):
        return self._call("export_customers", actor, {"limit": limit})

    def customer_profile(self, actor, customer):
        return self._call("customer_profile", actor, customer=customer)

    def update_profile(self, actor, extra):
        return self._call("update_profile", actor, extra)

    def validate_return_url(self, actor, url):
        return self._call("validate_return_url", actor, {"url": url})

    def admin_action(self, role, action, amount=0, mfa=False, approver=None):
        return self._call("admin_action", role,
                          {"action": action, "amount": amount, "mfa": mfa,
                           "approver": approver})

    def tamper_audit_log(self, index, amount):
        return self._call("tamper_audit_log", "admin", {"amount": amount},
                          index=str(index))

    def server_headers(self):
        return self._call("server_headers").body.get("headers", {})

    def dependency_manifest(self):
        return self._call("dependency_manifest").body

    def client_bundle(self):
        return self._call("client_bundle").body.get("bundle", "")

    # -- P2 surface ------------------------------------------------------
    def set_processor_outage(self, on):
        return self._call("set_processor_outage", payload={"on": on})

    def set_clock_offset(self, seconds):
        return self._call("set_clock_offset", payload={"seconds": seconds})

    def reconcile(self, actor):
        return self._call("reconcile", actor)

    def run_settlement(self, actor, batch_id):
        return self._call("run_settlement", actor, {"batch_id": batch_id})

    def import_settlement(self, actor, records):
        return self._call("import_settlement", actor, {"records": records})

    def split_payment(self, actor, total, weights):
        return self._call("split_payment", actor,
                          {"total": total, "weights": weights})

    def price_quote(self, actor, amount, fee_bps, tax_bps, fx_num, fx_den):
        return self._call("price_quote", actor,
                          {"amount": amount, "fee_bps": fee_bps,
                           "tax_bps": tax_bps, "fx_num": fx_num,
                           "fx_den": fx_den})
