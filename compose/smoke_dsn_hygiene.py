#!/usr/bin/env python3
"""Live check that the warehouse DSN never leaves the process.

The rule (docs/security.md, HTTP API): the DSN is omitted from logs, errors and
/healthz, and a `warehouse_unreachable` or `internal` message never contains it.

The run module's unit tests prove this for the in-process error value.
This script proves it end to end against the
running container: a real HTTP client only ever sees the generic
`warehouse_unreachable` code, the admin surfaces never echo the DSN, and —
the one path a unit test cannot reach — the process's own stdout logs
(`docker compose logs`) never do either, even though the raw driver error
is what gets passed to the server-side warning log before being discarded
in favor of the generic message the HTTP client receives.

`warehouse_broken` (compose/config.yaml) is a source whose DSN embeds a
unique credential token and points at a port nothing listens on inside the
runner container (127.0.0.1:1) — connection failure is immediate and
deterministic, no network/DNS dependency, and never touches warehouse_main
or the other smoke scripts' state.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("RUNNER_URL", "http://127.0.0.1:8443").rstrip("/")
KEY = os.environ.get("RUNNER_KEY", "smoke-runner-key")
COMPOSE_SERVICE = os.environ.get("RUNNER_COMPOSE_SERVICE", "runner")

# The secret fragment compose/config.yaml's warehouse_broken DSN embeds.
# Anything derived from it (the whole DSN, the credentials, or just this
# token) must never surface anywhere this script inspects.
DSN_SECRET = "ghost_pw_DSN_MUST_NOT_LEAK"
DSN_FULL = "postgres://ghost_user:ghost_pw_DSN_MUST_NOT_LEAK@127.0.0.1:1/nope"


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
            return resp.status, raw.decode(errors="replace"), json.loads(raw.decode() or "null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        text = raw.decode(errors="replace")
        try:
            parsed = json.loads(text or "null")
        except json.JSONDecodeError:
            parsed = {"raw": text}
        return e.code, text, parsed


def wait_healthz(deadline_s: float = 60) -> dict:
    start = time.time()
    last = None
    while time.time() - start < deadline_s:
        try:
            status, _, body = request("GET", "/healthz")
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


def assert_clean(label: str, text: str) -> None:
    if DSN_SECRET in text:
        fail(f"{label}: DSN secret leaked: {text!r}")
    if DSN_FULL in text:
        fail(f"{label}: full DSN leaked: {text!r}")


def admin_get(path: str) -> str:
    """Fetch an admin-listener path from inside the container. The admin
    listener binds 127.0.0.1:9090 *inside the container's own network
    namespace* by design (docs/architecture.md: "That bind address is the control") —
    it is not published on docker-compose.yml and is not reachable from the
    host, so this shells into the container rather than routing around a
    boundary the runner deliberately enforces.
    """
    try:
        out = subprocess.run(
            ["docker", "compose", "exec", "-T", COMPOSE_SERVICE, "wget", "-qO-", f"http://127.0.0.1:9090{path}"],
            capture_output=True,
            timeout=15,
            check=True,
        )
    except subprocess.CalledProcessError as e:
        fail(f"admin GET {path} failed: {e.stderr.decode(errors='replace')}")
    except FileNotFoundError:
        fail("docker compose not found on PATH — run this via `make smoke` after `make up`")
    return out.stdout.decode(errors="replace")


def container_logs() -> str:
    out = subprocess.run(
        ["docker", "compose", "logs", "--no-color", COMPOSE_SERVICE],
        capture_output=True,
        timeout=15,
    )
    return out.stdout.decode(errors="replace") + out.stderr.decode(errors="replace")


def main() -> int:
    wait_healthz()

    # /v1/ping against the broken source: exec() opens/pings the pool and
    # fails immediately (connection refused on 127.0.0.1:1 inside the
    # container), taking the same run.classify() -> ErrUnreachable path
    # run_test.go unit-tests, but now through the real HTTP surface.
    status, text, body = request(
        "POST",
        "/v1/ping",
        key=KEY,
        body={"request_id": "req_dsnhy_ping", "tenant_id": "org_smoke", "source": "warehouse_broken"},
    )
    print(f"ping broken source: {status} {text}")
    if status != 503 or (body or {}).get("error") != "warehouse_unreachable":
        fail(f"ping broken source: wanted 503 warehouse_unreachable, got {status} {body}")
    assert_clean("ping response body", text)

    # /v1/sql: policy is evaluated against the SQL text, independent of
    # which source it targets, so `SELECT id FROM public.orders` is allowed
    # by the analytics policy — the failure has to come from actually trying
    # to open warehouse_broken's pool, exercising the same code path
    # exec.Query's callers hit for a real down warehouse.
    status, text, body = request(
        "POST",
        "/v1/sql",
        key=KEY,
        body={
            "request_id": "req_dsnhy_sql",
            "tenant_id": "org_smoke",
            "source": "warehouse_broken",
            "sql": "SELECT id FROM public.orders",
        },
    )
    print(f"sql against broken source: {status} {text}")
    if status != 503 or (body or {}).get("error") != "warehouse_unreachable":
        fail(f"sql against broken source: wanted 503 warehouse_unreachable, got {status} {body}")
    assert_clean("sql response body", text)

    # /v1/schema: the other caller of executor(wh) — same failure class,
    # different handler (schema introspect failed to get executor).
    status, text, body = request(
        "POST",
        "/v1/schema",
        key=KEY,
        body={"request_id": "req_dsnhy_schema", "tenant_id": "org_smoke", "source": "warehouse_broken"},
    )
    print(f"schema against broken source: {status} {text}")
    if status != 503 or (body or {}).get("error") != "warehouse_unreachable":
        fail(f"schema against broken source: wanted 503 warehouse_unreachable, got {status} {body}")
    assert_clean("schema response body", text)

    # Admin status/logs: no secrets by shape (status only ever lists source
    # *names* and key *ids*; the in-memory audit ring never has a field that
    # can carry a raw driver error — see internal/audit.Record) — asserted
    # live rather than only by reading the struct, since this is the one
    # place the security boundary (loopback-only bind) also has to be
    # exercised, not just the payload shape.
    admin_status = admin_get("/admin/v1/status")
    print(f"admin status: {admin_status.strip()}")
    assert_clean("admin status", admin_status)
    if "warehouse_broken" not in admin_status:
        fail(f"admin status should list warehouse_broken among sources: {admin_status!r}")

    admin_logs = admin_get("/admin/v1/logs?n=50")
    assert_clean("admin logs", admin_logs)
    try:
        recs = json.loads(admin_logs)["items"]
    except (json.JSONDecodeError, KeyError, TypeError):
        fail(f"admin logs did not return JSON: {admin_logs!r}")
    if not isinstance(recs, list) or not any(r.get("source") == "warehouse_broken" for r in recs):
        fail(f"admin logs should contain a record for warehouse_broken's requests: {admin_logs!r}")

    # The process's own stdout (what `docker compose logs` captures) is the
    # one surface a unit test cannot reach: the raw pgx dial error — the
    # thing classify() wraps as ErrUnreachable before the HTTP layer ever
    # sees it — is exactly what gets passed to s.warn(...err=%v...) here.
    # If the DSN were ever going to leak anywhere, this is where it would.
    logs = container_logs()
    assert_clean("container stdout logs", logs)
    if "warehouse ping failed" not in logs and "warehouse_broken" not in logs:
        fail("container logs should show evidence the broken-source requests were actually handled, found none")

    print("DSN HYGIENE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
