#!/usr/bin/env python3
"""Smoke the live Query Runner HTTP contract. No mocks."""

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


def main() -> int:
    health = wait_healthz()
    print(f"healthz: {json.dumps(health, sort_keys=True)}")

    status, allowed = request(
        "POST",
        "/v1/sql",
        key=KEY,
        body={
            "request_id": "req_smoke_allow",
            "tenant_id": "org_smoke",
            "source": "warehouse_main",
            "sql": "SELECT id, amount, region FROM public.orders ORDER BY id",
        },
    )
    print(f"sql allow: {status} {json.dumps(allowed)}")
    if status != 200:
        fail(f"allowed sql wanted 200, got {status}")
    if not isinstance(allowed, dict):
        fail("allowed sql body is not an object")
    if allowed.get("request_id") != "req_smoke_allow":
        fail(f"request_id not echoed: {allowed.get('request_id')}")
    rows = allowed.get("rows")
    if not isinstance(rows, list) or len(rows) < 1:
        fail(f"expected non-empty rows, got {rows!r}")
    regions = {r[2] for r in rows if isinstance(r, list) and len(r) >= 3}
    if not regions.issubset({"US", "EU"}):
        fail(f"value wrap leaked regions {regions!r}")
    if allowed.get("row_count") != 2:
        fail(f"value wrap should drop APAC and deleted, row_count={allowed.get('row_count')}")

    status, denied = request(
        "POST",
        "/v1/sql",
        key=KEY,
        body={
            "request_id": "req_smoke_deny",
            "tenant_id": "org_smoke",
            "source": "warehouse_main",
            "sql": "SELECT id FROM public.employees",
        },
    )
    print(f"sql deny: {status} {json.dumps(denied)}")
    if status != 403:
        fail(f"denied table wanted 403, got {status}")
    err = (denied or {}).get("error")
    if err != "policy_denied":
        fail(f"denied error wanted policy_denied, got {err!r}")

    status, forbidden = request(
        "POST",
        "/v1/sql",
        key=KEY,
        body={
            "request_id": "req_smoke_dml",
            "tenant_id": "org_smoke",
            "source": "warehouse_main",
            "sql": "DELETE FROM public.orders",
        },
    )
    print(f"sql forbidden: {status} {json.dumps(forbidden)}")
    if status != 403 or (forbidden or {}).get("error") != "forbidden_statement":
        fail(f"non-SELECT wanted 403 forbidden_statement, got {status} {forbidden}")

    status, unauth = request(
        "POST",
        "/v1/sql",
        key="not-the-runner-key",
        body={
            "request_id": "req_smoke_unauth",
            "tenant_id": "org_smoke",
            "source": "warehouse_main",
            "sql": "SELECT id FROM public.orders",
        },
    )
    print(f"sql bad key: {status} {json.dumps(unauth)}")
    if status != 401 or (unauth or {}).get("error") != "unauthorized":
        fail(f"bad key wanted 401 unauthorized, got {status} {unauth}")

    status, catalog = request(
        "POST",
        "/v1/schema",
        key=KEY,
        body={
            "request_id": "req_smoke_schema",
            "tenant_id": "org_smoke",
            "source": "warehouse_main",
        },
    )
    print(f"schema: {status} {json.dumps(catalog)}")
    if status != 200:
        fail(f"schema wanted 200, got {status}")
    tables = {t.get("name") for t in (catalog or {}).get("tables") or [] if isinstance(t, dict)}
    if "orders" not in tables:
        fail(f"schema missing orders: {tables!r}")
    if "employees" in tables:
        fail(f"schema leaked employees: {tables!r}")

    print("SMOKE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
