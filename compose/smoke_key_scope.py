#!/usr/bin/env python3
"""Live check of per-key source scoping (`sources:` on a key).

compose/config.yaml has two warehouses (warehouse_main, and the unreachable
warehouse_broken) and two keys with the same policy: `smoke` (unscoped) and
`smoke_scoped` (sources: [warehouse_main]).

What must hold, on every endpoint that takes a source:
  - the scoped key reaches its own source;
  - the scoped key asking for the other source gets exactly what it gets for a
    source that does not exist (404 unknown_source, same body shape), so it
    cannot learn which other warehouses are configured;
  - the unscoped key is unchanged (backward compatible): it reaches the other
    source, and fails there with 503 warehouse_unreachable because that DSN is
    deliberately dead — proving the scoped 404 was the scope, not the network.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("RUNNER_URL", "http://127.0.0.1:8443").rstrip("/")
UNSCOPED = os.environ.get("RUNNER_KEY", "smoke-runner-key")
SCOPED = os.environ.get("RUNNER_SCOPED_KEY", "smoke-scoped-key")


def request(method, path, *, key=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode()
            return r.status, json.loads(raw or "null")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw or "null")
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def wait_healthz(deadline_s=60):
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            if request("GET", "/healthz")[0] == 200:
                return
        except Exception:  # noqa: BLE001 — wait loop
            pass
        time.sleep(0.4)
    fail("healthz not ready")


def call(path, source, key):
    return request(
        "POST",
        path,
        key=key,
        body={"request_id": "req_keyscope", "tenant_id": "org_smoke", "source": source,
              "sql": "SELECT id FROM public.orders"},
    )


def main():
    wait_healthz()
    for path in ("/v1/sql", "/v1/schema", "/v1/ping"):
        status, body = call(path, "warehouse_main", SCOPED)
        print(f"{path} scoped/own: {status}")
        if status != 200:
            fail(f"{path}: scoped key must reach its own source, got {status} {body}")

        other_status, other_body = call(path, "warehouse_broken", SCOPED)
        ghost_status, ghost_body = call(path, "does_not_exist", SCOPED)
        print(f"{path} scoped/other: {other_status} {json.dumps(other_body)}")
        if (other_status, other_body.get("error")) != (404, "unknown_source"):
            fail(f"{path}: scoped key on another source must be 404 unknown_source, got {other_status} {other_body}")
        if (other_status, other_body.get("error"), other_body.get("message")) != (
            ghost_status, ghost_body.get("error"), ghost_body.get("message")):
            fail(f"{path}: scoped key can tell a real other source from a missing one: {other_body} vs {ghost_body}")
        if "warehouse_broken" in json.dumps(other_body):
            fail(f"{path}: response names the out-of-scope source: {other_body}")

        status, body = call(path, "warehouse_broken", UNSCOPED)
        print(f"{path} unscoped/other: {status}")
        if status != 503 or body.get("error") != "warehouse_unreachable":
            fail(f"{path}: unscoped key must still reach the other source (and hit its dead DSN), got {status} {body}")
    print("KEY SCOPE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
