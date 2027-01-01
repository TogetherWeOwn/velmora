"""Signed local workerd body and request record probes. Reads credentials from the slice's file."""

from base64 import b64encode
import configparser
from contextlib import closing
from typing import cast
import datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.parse import quote, urlencode, urlsplit
from xml.etree import ElementTree
import zlib


def wait_for(log: Path, marker: str, offset: int = 0) -> str:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        with log.open("rb") as stream:
            stream.seek(offset)
            lines = stream.read().decode(errors="replace").rpartition("\n")[0]
        if marker in lines:
            return lines
        time.sleep(0.05)
    raise AssertionError(f"workerd did not log {marker!r}")


def main():
    base, bucket, log_path = sys.argv[1:]
    url = urlsplit(base)
    if url.hostname not in {"127.0.0.1", "localhost"}:
        raise AssertionError("body probes require local workerd")
    log = Path(log_path)

    try:
        creds = configparser.ConfigParser(interpolation=None)
        creds.read(os.environ["AWS_SHARED_CREDENTIALS_FILE"])
        access = creds["default"]["aws_access_key_id"]
        secret = creds["default"]["aws_secret_access_key"]
    except Exception:
        sys.exit("credentials file unreadable")

    def send(method, key, headers=None, *, signed=True, query=()):
        path = f"/{bucket}/{key}"
        query_string = urlencode(sorted(query), quote_via=quote)
        headers = dict(headers or {})
        canonical_headers = {"host": url.netloc}
        if signed:
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            payload = headers.get("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            canonical_headers.update(
                (k, v) for k, v in headers.items() if k.startswith("x-amz-") or k == "content-encoding"
            )
            canonical_headers.update({"x-amz-date": stamp, "x-amz-content-sha256": payload})
            names = ";".join(sorted(canonical_headers))
            fields = "".join(f"{k}:{canonical_headers[k]}\n" for k in sorted(canonical_headers))
            canonical = f"{method}\n{path}\n{query_string}\n{fields}\n{names}\n{payload}"
            region = os.environ["AWS_DEFAULT_REGION"]
            scope = f"{stamp[:8]}/{region}/s3/aws4_request"
            signing_key = ("AWS4" + secret).encode()
            for part in scope.split("/"):
                signing_key = hmac.digest(signing_key, part.encode(), "sha256")
            digest = hashlib.sha256(canonical.encode()).hexdigest()
            signature = hmac.digest(
                signing_key, f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{digest}".encode(), "sha256"
            ).hex()
            headers["authorization"] = (
                f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={names}, Signature={signature}"
            )
        headers.update(canonical_headers)
        if url.scheme == "https":
            context = ssl.create_default_context(cafile=os.environ["AWS_CA_BUNDLE"])
            conn = http.client.HTTPSConnection(url.netloc, context=context, timeout=20)
        else:
            conn = http.client.HTTPConnection(url.netloc, timeout=20)
        target = f"{path}?{query_string}" if query_string else path
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.endheaders()
        return closing(conn)

    vectors_raw = cast(object, json.loads((Path(__file__).parents[1] / "test/ray-ids.json").read_text()))
    assert isinstance(vectors_raw, list)
    request_id = ""
    cf_ray = ""
    for item in cast(list[object], vectors_raw):
        if isinstance(item, dict):
            mapping = cast(dict[object, object], item)
            vid = mapping.get("id")
            vray = mapping.get("cfRay")
            if isinstance(vid, str) and vid and isinstance(vray, str) and "-" in vray:
                request_id = vid
                cf_ray = vray
                break
    assert request_id and cf_ray, "missing ray-id vector"

    def check_record(
        method: str,
        op: str,
        key: str,
        *,
        query: tuple[tuple[str, str], ...] = (),
        payload: bytes = b"",
        object_size: int | None = None,
    ) -> bytes:
        headers: dict[str, str] = {"cf-ray": cf_ray, "x-e2e-record": "1"}
        if payload:
            headers["content-length"] = str(len(payload))
        offset = log.stat().st_size
        with send(method, key, headers, query=query) as conn:
            if payload:
                conn.send(payload)
            response = conn.getresponse()
            body: bytes = response.read()
        assert response.status == 200, f"{op}: got HTTP {response.status}"
        for header in ("x-amz-request-id", "x-amz-id-2"):
            assert response.getheader(header) == request_id, f"{op}: {header} must be the bare ray ID"

        # Stop at the end of this fetch, even if Wrangler flushes several records at once.
        marker = "Record probe: "
        before, _, after = wait_for(log, marker, offset).partition(marker)
        colo, length = after.splitlines()[0].split()
        if object_size is not None:
            assert length == response.getheader("content-length") == str(object_size), f"{op}: wrong object length"
        if op == "ListObjectsV2":
            assert length == "null", "listing must exercise a buffered body without Content-Length"

        # Wrangler prints one field per line and single-quotes string values.
        records: list[dict[str, str]] = []
        blocks: list[str] = re.findall(r"^\{\n([^{}]+)^\}", before, re.MULTILINE)
        for block in blocks:
            pairs: list[tuple[str, str]] = re.findall(r"^ +(\w+): ([^,\n]+),?$", block, re.MULTILINE)
            fields = dict(pairs)
            if fields.get("msg") == "'req'" and fields.get("requestId") == repr(request_id):
                records.append(fields)
        assert len(records) == 1, f"{op}: expected one matching request record, got {len(records)}"
        record = records[0]
        assert record.get("errorClass") == "null", f"{op}: unexpected error class"
        expected: dict[str, str | int] = {
            "cfRay": f"{request_id}-{colo}" if re.fullmatch("[A-Z]{3}", colo) else request_id,
            "method": method,
            "op": op,
            "status": response.status,
            "bytesIn": len(payload),
            "bytesOut": len(body),
            "bucketHash": hashlib.sha256(bucket.encode()).hexdigest()[:16],
        }
        for name, value in expected.items():
            assert record.get(name) == repr(value), f"{op}: expected {name}={value!r}"
        return body

    listing = check_record("GET", "ListObjectsV2", "", query=(("list-type", "2"),))
    assert ElementTree.fromstring(listing).tag.endswith("ListBucketResult"), "expected a ListObjectsV2 response"
    key, payload = "w/record", b"record probe"
    uploaded = check_record("PUT", "PutObject", key, payload=payload)
    assert uploaded == b"", "unexpected PUT response body"
    head = check_record("HEAD", "HeadObject", key, object_size=len(payload))
    assert head == b"", "unexpected HEAD response body"
    downloaded = check_record("GET", "GetObject", key, object_size=len(payload))
    assert downloaded == payload, "GET readback mismatch"
    print("Record probe: verified listing, PUT, HEAD and GET bytes and request IDs")

    def probe(name, declared, size, *, signed, extra_headers=None):
        headers = {"x-e2e-byob": "synthetic", "x-e2e-byob-size": str(size), "content-length": "0"}
        headers.update(extra_headers or {})
        if declared is not None:
            headers["x-e2e-byob-length"] = str(declared)
        elif not extra_headers:
            headers["x-amz-copy-source"] = f"/{bucket}/w/byob-cap-1"
        with send("PUT", name, headers, signed=signed) as conn:
            response = conn.getresponse()
            report = response.getheader("x-e2e-byob-observed")
            return response.status, response.read(), json.loads(report) if report else None

    for declared, cap in [(0, 1), (1, 1), (32768, 32768), (65536, 65536), (65537, 65536), (None, 4096)]:
        size = declared or 0
        status, _, report = probe(f"w/byob-denied-{declared}", declared, size, signed=False)
        assert status == 403 and report == {"allocations": [], "firstRead": None}, (
            f"declared {declared}: wanted 403 with no allocations before polling, got {status} {report}"
        )
        status, _, report = probe(f"w/byob-cap-{declared}", declared, size, signed=True)
        expected = {"allocations": [cap], "cap": cap, "minimum": cap if declared is not None else 1}
        assert status == 200 and report and report["firstRead"] == expected, (
            f"declared {declared}: wanted 200 and first read {expected}, got {status} {report}"
        )
        assert report["allocations"] == [cap], f"declared {declared}: allocated again: {report}"

    for decoded, wire, cap in [(1, 65536, 1), (1, "exact", 1), (1, None, 1), (32768, None, 32768), (65537, None, 65536)]:
        key = f"w/byob-aws-chunked-{decoded}-{wire}"
        payload = b"x" * decoded
        crc32 = b64encode(zlib.crc32(payload).to_bytes(4, "big")).decode("ascii")
        framing = {
            "content-encoding": "aws-chunked",
            "x-amz-content-sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            "x-amz-decoded-content-length": str(decoded),
            "x-amz-trailer": "x-amz-checksum-crc32",
            "x-e2e-byob-crc32": crc32,
        }
        declared = len(f"1\r\nx\r\n0\r\nx-amz-checksum-crc32:{crc32}\r\n\r\n") if wire == "exact" else wire
        status, body, report = probe(key, declared, decoded, signed=True, extra_headers=framing)
        expected_read = {"allocations": [cap], "cap": cap, "minimum": cap}
        assert report == {"firstRead": expected_read, "allocations": [cap]}, (
            f"aws-chunked encoded={wire}, decoded={decoded}: wanted one {cap}-byte buffer; got {status} {report}"
        )
        if wire == 65536:
            assert status == 400 and b"<Code>IncompleteBody</Code>" in body, (
                f"aws-chunked encoded length mismatch: wanted 400 IncompleteBody, got HTTP {status}"
            )
        else:
            assert status == 200, f"valid aws-chunked upload: wanted 200, got {status}"
            with send("GET", key) as conn:
                response = conn.getresponse()
                assert (response.status, response.read()) == (200, payload), "aws-chunked readback mismatch"
    print("BYOB probe: aws-chunked used the decoded-length bound; verified readbacks and rejected overstated wire length")

    status, body, _ = probe("w/byob-surplus", 1, 2, signed=True)
    assert status == 400 and b"<Code>EntityTooLarge</Code>" in body, (
        f"wanted 400 EntityTooLarge for a surplus byte, got HTTP {status}"
    )
    print("BYOB probe: allocation and surplus checks passed")

    copy_timeouts = []
    for_copy = {"x-amz-copy-source": f"/{bucket}/w/byob-cap-1"}
    copy_framing = {
        "content-encoding": "aws-chunked",
        "x-amz-content-sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        "x-amz-decoded-content-length": "65536",
        "x-amz-trailer": "x-amz-checksum-crc32",
    }

    def reject_open_copy(key, operation, query=()):
        for name, framing in ((operation, {}), (f"{operation} with aws-chunked headers", copy_framing)):
            headers = {"transfer-encoding": "chunked", **for_copy, **framing}
            with send("PUT", key, headers, query=query) as conn:
                conn.send(b"1\r\nx\r\n")
                conn.sock.settimeout(3)
                try:
                    response = conn.getresponse()
                    status, body = response.status, response.read()
                except TimeoutError:
                    copy_timeouts.append(f"{name}: no response while the one-byte body stayed open")
                    continue
                assert status == 400 and b"<Code>InvalidRequest</Code>" in body, (
                    f"{name}: wanted 400 InvalidRequest while the body stayed open, got HTTP {status}"
                )
            print(f"BYOB probe: {name} refused one byte without waiting for EOF")

    reject_open_copy("w/byob-open-copy", "CopyObject")

    def disconnect(key, kind, query=()):
        headers = {"x-e2e-byob": "disconnect", "content-length": "1048576"}
        with send("PUT", key, headers, query=query) as conn:
            conn.send(bytes(4096))
            wait_for(log, f"BYOB probe: {kind} fill pending")
        wait_for(log, f"BYOB probe: {kind} reader cancelled")
        wait_for(log, f"BYOB probe: {kind} finished HTTP 400")

    disconnect("w/byob-disconnect", "object")
    for key in ("w/byob-surplus", "w/byob-disconnect"):
        with send("HEAD", key) as conn:
            response = conn.getresponse()
            assert response.status == 404, f"{key}: wanted 404, got {response.status}"
    print("BYOB probe: disconnected PutObject mid-fill; reader cancelled, no object published")

    key = "w/byob-disconnect-part"
    with send("POST", key, {"content-length": "0"}, query=[("uploads", "")]) as conn:
        response = conn.getresponse()
        assert response.status == 200, f"CreateMultipartUpload: wanted 200, got {response.status}"
        upload_id = ElementTree.fromstring(response.read()).findtext("{*}UploadId")
        assert upload_id, "CreateMultipartUpload: missing upload ID"
    query = [("uploadId", upload_id)]
    reject_open_copy(key, "UploadPartCopy", [*query, ("partNumber", "2")])
    disconnect(key, "part", [*query, ("partNumber", "1")])
    with send("GET", key, query=query) as conn:
        response = conn.getresponse()
        assert response.status == 200, f"ListParts: wanted 200, got {response.status}"
        assert ElementTree.fromstring(response.read()).find("{*}Part") is None, "ListParts: found an incomplete part"
    with send("DELETE", key, query=query) as conn:
        response = conn.getresponse()
        assert response.status == 204, f"AbortMultipartUpload: wanted 204, got {response.status}"
    print("BYOB probe: disconnected UploadPart mid-fill; reader cancelled, no part published")
    assert not copy_timeouts, "; ".join(copy_timeouts)


if __name__ == "__main__":
    main()
