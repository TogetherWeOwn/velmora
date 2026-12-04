"""The management entry point through the real Worker (local slice step 0-mgmt).

Drives `wrangler dev` three ways, through the slice's main module
(`body-probe.mjs`):

- from the edge (plain HTTP to the Worker's default entrypoint);
- over the Worker's binding to its default entrypoint (`x-e2e-via: default`),
  as any binding that names no entrypoint;
- over a binding to the named entrypoint `MgmtEntry` (`x-e2e-via: mgmt`), as
  the plane's caller does: the positive control, and every gate answer at the
  HTTP boundary (status, code, `Retry-After`, `Allow`, `WWW-Authenticate`).

It then reads the Worker's own log output and checks that no token, no token
digest and no part of a digest is in it, on the success and the refusal paths.

Arguments: <base-url> <tokens-file> <admin-header-file> <wrangler-log> <tenant>.
The tokens file (0600) is JSON {standard, confirmed, disabled}; the admin
header file is the slice's `Authorization: Bearer ...` line. No value of
either reaches argv or the output.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
import ssl
import sys
import time
from urllib.parse import urlsplit


def main():
    base, tokens_file, admin_file, log_path, tenant = sys.argv[1:]
    with open(tokens_file, encoding="utf-8") as f:
        tokens = json.load(f)
    with open(admin_file, encoding="utf-8") as f:
        admin = f.read().strip().split("Bearer ", 1)[1]
    std, conf, disabled = tokens["standard"], tokens["confirmed"], tokens["disabled"]
    url = urlsplit(base)
    checks = 0

    def send(method, path, *, via=None, token=None, bearer=None, headers=None, body=None, keep_edge=False):
        sent = {"host": url.netloc, "user-agent": "velmora-slice-mgmt-probe"}
        if via:
            sent["x-e2e-via"] = via
        if keep_edge:
            sent["x-e2e-keep-edge"] = "1"
        if token or bearer:
            sent["authorization"] = f"Bearer {token or bearer}"
        sent.update(headers or {})
        data = None if body is None else body.encode()
        if data is not None:
            sent["content-type"] = "application/json"
            sent["content-length"] = str(len(data))
        if url.scheme == "https":
            context = ssl.create_default_context(cafile=os.environ["AWS_CA_BUNDLE"])
            conn = http.client.HTTPSConnection(url.netloc, context=context, timeout=30)
        else:
            conn = http.client.HTTPConnection(url.netloc, timeout=30)
        with closing(conn):
            conn.request(method, path, body=data, headers=sent)
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode("utf-8", "replace")

    def check(what, ok, got):
        nonlocal checks
        if not ok:
            # The answer only: never a header that was sent.
            raise SystemExit(f"mgmt probe: {what}: got {got}")
        checks += 1

    def plane(what, answer, status, code, *, retry_after=None, allow=None):
        got_status, headers, body = answer
        shown = (got_status, body[:300], {k: headers.get(k) for k in ("retry-after", "allow", "content-type")})
        check(what, got_status == status and body == json.dumps({"code": code}, separators=(",", ":")), shown)
        check(f"{what}: JSON, not stored", headers.get("content-type") == "application/json"
              and headers.get("cache-control") == "no-store", shown)
        check(f"{what}: Retry-After", headers.get("retry-after") == retry_after, shown)
        check(f"{what}: Allow", headers.get("allow") == allow, shown)

    def s3_refusal(what, answer):
        status, _, body = answer
        check(what, (400 <= status < 500 or status == 501) and "<Error>" in body and '"code"' not in body,
              (status, body[:300]))

    readiness = "/v1/readiness"
    plane("MgmtEntry readiness without a token", send("GET", readiness, via="mgmt"), 401, "unauthenticated")
    for token_class, token in [("standard", std), ("confirmed", conf)]:
        status, headers, body = send("GET", readiness, via="mgmt", token=token)
        check(f"MgmtEntry readiness ({token_class})", status == 200 and body == '{"status":"ready"}', status)
        check(f"readiness is not stored ({token_class})", headers.get("cache-control") == "no-store", status)
    s3_refusal("default binding cannot reach readiness", send("GET", readiness, via="default", token=std))

    ops = "/_admin/ops-tenant"
    status, _, _ = send("POST", ops)
    check("ops tenant bootstrap requires the operator bearer", status == 401, status)
    status, _, _ = send("POST", ops, token=conf)
    check("management token cannot bootstrap the ops tenant", status == 403, status)
    plane("management tenant create refuses the reserved reference",
          send("POST", "/v1/tenants", via="mgmt", token=conf, headers={"idempotency-key": "ops-tenant-e2e"},
               body='{"external_ref":"ops-canary"}'), 400, "bad_request")
    status, headers, body = send("POST", ops, bearer=admin)
    check("ops tenant bootstrap creates one tenant", status == 201 and json.loads(body)["tenant"].startswith("t_"), status)
    check("ops tenant bootstrap response is private", headers.get("cache-control") == "no-store", status)
    repeat_status, _, repeat_body = send("POST", ops, bearer=admin)
    check("ops tenant bootstrap is idempotent", repeat_status == 200 and repeat_body == body, repeat_status)
    ops_id = json.loads(body)["tenant"]
    for resource in ("keys", "buckets"):
        plane(f"management cannot list the monitoring tenant's {resource}",
              send("GET", f"/v1/tenants/{ops_id}/{resource}", via="mgmt", token=conf), 404, "tenant_not_found")

    t = f"/v1/tenants/{tenant}"
    write = {"kofra-acting-owner-ref": "usr_e2e01", "idempotency-key": "req_e2e01"}

    # Named binding: the positive control, then each answer of the gate.
    plane("MgmtEntry validates tenant create after confirmed admission",
          send("POST", "/v1/tenants", via="mgmt", token=conf, headers=write, body="{}"),
          400, "bad_request")
    status, headers, body = send("GET", t, via="mgmt", token=std)
    check("MgmtEntry serves a tenant read (standard)", status == 200 and json.loads(body)["id"] == tenant,
          (status, body[:300]))
    check("tenant read: JSON, not stored", headers.get("content-type") == "application/json"
          and headers.get("cache-control") == "no-store", status)
    status, _, body = send("GET", f"{t}/usage", via="mgmt", token=std)
    check("managed usage reports quota and downloads",
          status == 200 and json.loads(body)["storage_limit_bytes"] == 1 << 40
          and json.loads(body)["downloads"]["used_bytes"] == 0, (status, body[:300]))
    # Choose a closed UTC day outside the midnight settlement interval.
    closed = datetime.now(timezone.utc).date() - timedelta(days=2)
    closed_day = (closed - datetime(1970, 1, 1, tzinfo=timezone.utc).date()).days
    readback = f"/_admin/usage/tenant-downloads?tenant={tenant}&first={closed_day}&last={closed_day}"
    status, _, _ = send("GET", readback)
    check("tenant download readback requires an admin bearer", status == 401, status)
    status, _, _ = send("GET", readback, token=conf)
    check("tenant download readback refuses a management token", status == 403, status)
    status, _, _ = send("POST", readback, bearer=admin)
    check("tenant download readback is GET only", status == 405, status)
    status, headers, body = send("GET", readback, bearer=admin)
    check("tenant download readback serves a private empty ledger",
          status == 200 and headers.get("cache-control") == "no-store"
          and json.loads(body)["days"] == [], status)
    after = closed - timedelta(days=1)
    status, _, body = send("GET", f"{t}/usage/days?after_day={after}&limit=1", via="mgmt", token=std)
    idle = json.loads(body)["items"][0] if status == 200 else {}
    check("idle UTC day finalizes at zero", idle.get("day") == str(closed)
          and idle.get("status") == "final" and idle.get("downloaded_bytes") == 0
          and idle.get("requests_approx") == 0, (status, body[:300]))
    bucket_request = '{"name":"e2e-mgmt-created"}'
    status, _, created = send("POST", f"{t}/buckets", via="mgmt", token=std, headers=write, body=bucket_request)
    check("MgmtEntry creates a tenant bucket", status == 201 and json.loads(created)["name"] == "e2e-mgmt-created",
          (status, created[:300]))
    replay_status, _, replay = send("POST", f"{t}/buckets", via="mgmt", token=std, headers=write, body=bucket_request)
    check("MgmtEntry replays a stored bucket answer", (replay_status, replay) == (201, created),
          (replay_status, replay[:300]))
    plane("standard token on tenant create", send("POST", "/v1/tenants", via="mgmt", token=std, headers=write, body="{}"),
          403, "insufficient_scope")
    no_token = send("GET", t, via="mgmt")
    plane("no token", no_token, 401, "unauthenticated")
    check("no token: WWW-Authenticate", no_token[1].get("www-authenticate") == "Bearer", no_token[1].get("www-authenticate"))
    plane("disabled token", send("GET", t, via="mgmt", token=disabled), 401, "unauthenticated")
    plane("array body", send("POST", f"{t}/buckets", via="mgmt", token=std, headers=write, body="[]"),
          400, "bad_request")
    plane("write without Idempotency-Key",
          send("POST", f"{t}/buckets", via="mgmt", token=std, headers={"kofra-acting-owner-ref": "usr_e2e01"}, body="{}"),
          400, "idempotency_key_required")
    plane("presign without Idempotency-Key",
          send("POST", f"{t}/objects/presign", via="mgmt", token=std, headers={"kofra-acting-owner-ref": "usr_e2e01"},
               body="{}"),
          503, "service_unavailable", retry_after="3600")
    plane("malformed acting ref", send("POST", f"{t}/buckets", via="mgmt", token=std,
                                       headers={**write, "kofra-acting-owner-ref": "a b"}, body="{}"),
          400, "bad_request")
    plane("tenant not found", send("GET", "/v1/tenants/t_00000000000000ff", via="mgmt", token=std),
          404, "tenant_not_found")
    for method, path in [("GET", f"{t}/events"), ("DELETE", f"{t}?hold_days=30"), ("POST", f"{t}/principals")]:
        plane(f"NOT_SERVED {method} {path.replace(tenant, '{t}')}",
              send(method, path, via="mgmt", token=conf, headers=write, body="{}" if method == "POST" else None),
              404, "not_found")
    for method, path, allow in [("PUT", t, "GET"), ("GET", "/v1/tenants", "POST"),
                                ("PUT", f"{t}/keys/VKEXAMPLE0000001", "GET, PATCH, DELETE")]:
        plane(f"405 {method} {path.replace(tenant, '{t}')}", send(method, path, via="mgmt", token=conf),
              405, "method_not_allowed", allow=allow)
    # The admin API is not reachable through MgmtEntry, with its own token.
    plane("MgmtEntry with the admin token on /_admin/keys", send("GET", "/_admin/keys", via="mgmt", bearer=admin),
          404, "not_found")
    # MgmtEntry's mark beside an edge header: refused at once, never routed.
    for method, path in [("GET", "/"), ("GET", t)]:
        status, _, body = send(method, path, via="mgmt", token=conf, keep_edge=True)
        check(f"MgmtEntry with an edge header: {method} {path.replace(tenant, '{t}')}",
              status == 400 and "<Code>InvalidRequest</Code>" in body and '"code"' not in body, (status, body[:300]))

    # From the edge, and over the binding to the default entrypoint: an S3
    # refusal with a valid token of each class, with or without a forged
    # marker; never an answer of the plane.
    for via in (None, "default"):
        where = via or "edge"
        for token in (std, conf):
            for forged in (False, True):
                extra = {**write, "x-velmora-entry": "mgmt"} if forged else write
                for method, path, body in [("GET", t, None), ("POST", "/v1/tenants", "{}"),
                                           ("POST", f"{t}/keys", "{}"), ("GET", "/_admin/keys", None),
                                           ("POST", "/_admin/keys", "{}")]:
                    s3_refusal(f"{where} {method} {path.replace(tenant, '{t}')} forged={forged}",
                               send(method, path, via=via, token=token, headers=extra, body=body))
        # The admin token is no management token either.
        s3_refusal(f"{where} /v1 with the admin token",
                   send("POST", "/v1/tenants", via=via, bearer=admin, headers={**write, "x-velmora-entry": "mgmt"},
                        body="{}"))

    # The Worker's own log: wait until the plane's lines are written, then
    # look for every token and digest, whole and in part.
    want = ["mgmt POST /v1/tenants 400 bad_request", "mgmt GET /v1/tenants/{t} 200 ",
            "mgmt GET /v1/tenants/{t} 401 unauthenticated",
            "mgmt POST /v1/tenants/{t}/buckets 201 ",
            "mgmt POST /v1/tenants/{t}/buckets 400 bad_request", "mgmt - 404 not_found"]
    deadline = time.monotonic() + 60
    while True:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            log = f.read()
        missing = [w for w in want if w not in log]
        if not missing:
            break
        if time.monotonic() > deadline:
            raise SystemExit(f"mgmt probe: the Worker log has no line {missing}")
        time.sleep(0.5)
    for name, token in [("standard", std), ("confirmed", conf), ("disabled", disabled), ("admin", admin)]:
        digest = hashlib.sha256(token.encode()).hexdigest()
        for what, value in [("token", token), ("digest", digest), ("digest prefix", digest[:16]),
                            ("token prefix", token[:16])]:
            check(f"no {name} {what} in the Worker log", value not in log, "found")
    lines = sum(1 for line in log.splitlines() if "mgmt " in line)
    print(f"mgmt probe: {checks} checks passed; {lines} management log lines scanned")


if __name__ == "__main__":
    main()
