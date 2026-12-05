#!/usr/bin/env python3
"""Customer-experience probe: signed GET and HEAD of one small object.

Run from a GitHub-hosted runner in the US East (`.github/workflows/cx-probe.yml`).
The Worker marks every request that a key with a grant on PROBE_BUCKET
signed (route `probe` in the `METRICS` dataset), so `ops/cx_readback.py`
counts these as the ENAM probe and leaves them out of tenant figures.
The probe only reads: it makes no bucket, key or object, and holds no
state, so there is nothing to clean up.

Env: VELMORA_S3_HOST (host name), CX_PROBE_KEY_ID, CX_PROBE_SECRET.
Options: --gets N, --heads N, --pause SECONDS.
Prints counts by status and by colo (from the cf-ray suffix); never a
credential, URL or body. Exits 1 when more than a fifth of the requests
did not get the expected answer.
"""

import argparse
import datetime
import hashlib
import hmac
import http.client
import os
import re
import sys
import time
import urllib.parse

BUCKET = "velmora-cx-probe"
OBJECT_KEY = "fixture.txt"
BODY = b"velmora cx probe fixture v1\n"
REGION = "auto"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
HOST_RE = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
MAX_FAILED = 0.2


def sign(method, host, path, key_id, secret, now, region=REGION, extra=()):
    """The SigV4 `Authorization` and date headers of a request with no body.
    `extra` are more (name, value) headers to sign, names in lower case."""
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    day = stamp[:8]
    headers = {"host": host, "x-amz-content-sha256": EMPTY_SHA256, "x-amz-date": stamp, **dict(extra)}
    names = sorted(headers)
    canonical = "\n".join([
        method, urllib.parse.quote(path, safe="/-_.~"), "",
        "".join(f"{n}:{headers[n]}\n" for n in names), ";".join(names), EMPTY_SHA256,
    ])
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    derived = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request"):
        derived = hmac.new(derived, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(derived, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, "
                                f"SignedHeaders={';'.join(names)}, Signature={signature}")
    return headers


def one(method, host, key_id, secret, opener=http.client.HTTPSConnection):
    """One request on a new connection: (status, colo, body ok)."""
    path = f"/{BUCKET}/{OBJECT_KEY}"
    headers = sign(method, host, path, key_id, secret, datetime.datetime.now(datetime.timezone.utc))
    conn = opener(host, timeout=30)
    try:
        conn.request(method, path, headers={k: v for k, v in headers.items() if k != "host"})
        resp = conn.getresponse()
        body = resp.read(4096)
        ray = resp.getheader("cf-ray") or ""
        colo = ray.rsplit("-", 1)[-1] if "-" in ray else "-"
        good = resp.status == 200 and (method == "HEAD" or body == BODY)
        return resp.status, colo, good
    finally:
        conn.close()


def run(host, key_id, secret, gets, heads, pause, request=one, sleep=time.sleep):
    # HEADs are spread through the GETs.
    order = []
    total = max(gets, heads, 1)
    for i in range(total):
        if i < gets:
            order.append("GET")
        if i < heads:
            order.append("HEAD")
    answers, colos, failed = {}, {}, 0
    for n, method in enumerate(order):
        if n:
            sleep(pause)
        try:
            status, colo, good = request(method, host, key_id, secret)
        except OSError as error:
            status, colo, good = type(error).__name__, "-", False
        label = f"{method} {status}"
        answers[label] = answers.get(label, 0) + 1
        colos[colo] = colos.get(colo, 0) + 1
        failed += not good
    return {"requests": len(order), "failed": failed, "answers": answers, "colos": colos}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--gets", type=int, default=30)
    ap.add_argument("--heads", type=int, default=6)
    ap.add_argument("--pause", type=float, default=1.0)
    a = ap.parse_args(argv)
    if not (0 <= a.gets <= 500 and 0 <= a.heads <= 500 and 0 <= a.pause <= 30 and a.gets + a.heads > 0):
        sys.exit("cx_probe: counts out of range")
    host = os.environ.get("VELMORA_S3_HOST", "")
    key_id = os.environ.get("CX_PROBE_KEY_ID", "")
    secret = os.environ.get("CX_PROBE_SECRET", "")
    if not HOST_RE.fullmatch(host) or not re.fullmatch(r"[A-Za-z0-9]{8,64}", key_id) \
            or not re.fullmatch(r"[A-Za-z0-9/+=]{16,128}", secret):
        sys.exit("cx_probe: set VELMORA_S3_HOST, CX_PROBE_KEY_ID and CX_PROBE_SECRET")
    out = run(host, key_id, secret, a.gets, a.heads, a.pause)
    print(f"cx_probe: {out['requests']} requests, {out['failed']} not served as expected")
    print(f"answers: {out['answers']}")
    print(f"colos: {out['colos']}")
    return 1 if out["failed"] > MAX_FAILED * out["requests"] else 0


if __name__ == "__main__":
    sys.exit(main())
