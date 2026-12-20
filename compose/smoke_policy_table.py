#!/usr/bin/env python3
"""Live check of docs/policy/features/access-policy/design.md's "Decision table" against the running compose
stack, one case per table row. Policy correctness is already heavily unit
tested (internal/policy/policy_test.go uses the same `analytics` fixture as
compose/config.yaml) — this script exists to prove the *wired-up* runner
gives the documented answer end to end: real HTTP, real Postgres parser,
real warehouse for the two allow rows. No mocks.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("RUNNER_URL", "http://127.0.0.1:8443").rstrip("/")
KEY = os.environ.get("RUNNER_KEY", "smoke-runner-key")


def request(method: str, path: str, *, key: str | None = None, body: dict | None = None):
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    if key is not None:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode() or "null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw.decode() or "null")
        except json.JSONDecodeError:
            parsed = {"raw": raw.decode(errors="replace")}
        return e.code, parsed


def wait_healthz(deadline_s: float = 60) -> dict:
    start = time.time()
    last = None
    while time.time() - start < deadline_s:
        try:
            status, body = request("GET", "/healthz")
            if status == 200 and isinstance(body, dict) and body.get("status") == "ok":
                return body
            last = f"{status} {body}"
        except Exception as e:  # noqa: BLE001 — wait loop
            last = str(e)
        time.sleep(0.4)
    raise SystemExit(f"healthz not ready: {last}")


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def sql(request_id: str, statement: str):
    return request(
        "POST",
        "/v1/sql",
        key=KEY,
        body={
            "request_id": request_id,
            "tenant_id": "org_smoke",
            "source": "warehouse_main",
            "sql": statement,
        },
    )


# One entry per row of docs/policy/features/access-policy/design.md's "Decision table", in the same order and
# numbering as the doc, against the `analytics` policy in compose/config.yaml
# (which mirrors docs/policy/features/access-policy/design.md's own Shape example / policy_test.go's analytics()
# fixture, including public.customers).
#
# want is None for an allow row (just expect 200); otherwise a dict of the
# exact error/grain/object/rule the runner must return.
ROWS = [
    (1, "orders.id, orders.amount", "SELECT id, amount FROM public.orders", None),
    (
        2,
        "orders.internal_cost",
        "SELECT internal_cost FROM public.orders",
        {"error": "policy_denied", "grain": "field", "object": "public.orders.internal_cost", "rule": "public.orders"},
    ),
    (
        3,
        "orders.* (star)",
        "SELECT * FROM public.orders",
        {"error": "policy_denied", "grain": "field", "object": "public.orders.internal_cost", "rule": "public.orders"},
    ),
    (
        4,
        "employees.id",
        "SELECT id FROM public.employees",
        {"error": "policy_denied", "grain": "table", "object": "public.employees", "rule": "public.employees"},
    ),
    (
        5,
        "orders join employees",
        "SELECT o.id FROM public.orders o JOIN public.employees e ON e.id = o.customer_id",
        {"error": "policy_denied", "grain": "table", "object": "public.employees", "rule": "public.employees"},
    ),
    (6, "customers.name", "SELECT name FROM public.customers", None),
    (
        7,
        "customers.ssn",
        "SELECT ssn FROM public.customers",
        {"error": "policy_denied", "grain": "field", "object": "public.customers.ssn", "rule": "public.customers"},
    ),
    (
        8,
        "public.secret",
        "SELECT id FROM public.secret",
        {"error": "policy_denied", "grain": "table", "object": "public.secret", "rule": ""},
    ),
    (
        9,
        "pg_catalog.pg_user",
        "SELECT usename FROM pg_catalog.pg_user",
        {"error": "policy_denied", "grain": "table", "object": "pg_catalog.pg_user", "rule": ""},
    ),
    (
        10,
        "unparsable SQL",
        "SELECT SELECT FROM",
        {"error": "policy_denied", "grain": "unresolved_ref", "object": "", "rule": ""},
    ),
]


def check_row(n: int, touches: str, statement: str, want: dict | None) -> None:
    status, body = sql(f"req_policytable_{n}", statement)
    label = f"row {n} ({touches})"
    print(f"{label}: {status} {json.dumps(body)}")
    if want is None:
        if status != 200:
            fail(f"{label}: wanted 200 allow, got {status} {body}")
        if not isinstance(body, dict) or not isinstance(body.get("rows"), list):
            fail(f"{label}: expected a rows array, got {body!r}")
        return
    if status != 403:
        fail(f"{label}: wanted 403, got {status} {body}")
    if not isinstance(body, dict):
        fail(f"{label}: error body is not an object: {body!r}")
    got = {
        "error": body.get("error"),
        "grain": body.get("grain", ""),
        "object": body.get("object", ""),
        "rule": body.get("rule", ""),
    }
    for k, v in want.items():
        if got.get(k) != v:
            fail(f"{label}: {k} wanted {v!r}, got {got.get(k)!r} (full body {body!r})")


def main() -> int:
    wait_healthz()
    for n, touches, statement, want in ROWS:
        check_row(n, touches, statement, want)
    print("POLICY DECISION TABLE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
