"""Verify Cloudflare Logs and Traces on an isolated Alerts deployment."""

import argparse
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request


def send_fixture(url, query, authorization):
    request = urllib.request.Request(
        f"{url.rstrip('/')}/v1/alert?{urllib.parse.urlencode(query)}",
        data=b"{}",
        headers={
            "Authorization": f"Bearer {authorization}",
            "Content-Type": "application/json",
            "User-Agent": "curl/8.17.0",
        },
    )
    for _ in range(12):
        try:
            with urllib.request.urlopen(request, timeout=15):
                raise SystemExit("Expected Alerts to reject the synthetic credential")
        except urllib.error.HTTPError as response:
            with response:
                body = response.read(1024)
                ray = response.headers.get("cf-ray", "").split("-")[0]
                if response.code == 401 and body == b'{"error":"unauthorized"}' and ray:
                    return ray
                if response.code != 404 or b"1042" not in body:
                    raise SystemExit(f"Expected an Alerts 401 with a Ray ID, got {response.code}")
        time.sleep(3)
    raise SystemExit("The staging route still returned Cloudflare error 1042")


def fetch_events(worker, ray, start):
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    request = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}"
        "/workers/observability/telemetry/query",
        data=json.dumps({
            "queryId": "alerts-redaction-test",
            "dry": True,
            "view": "events",
            "limit": 25,
            "timeframe": {"from": start, "to": int(time.time() * 1000)},
            "parameters": {
                "filters": [
                    {"key": "$metadata.service", "type": "string", "operation": "eq", "value": worker},
                    {"key": "$metadata.rayId", "type": "string", "operation": "eq", "value": ray},
                ],
            },
        }).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.load(response)
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        raise SystemExit("Telemetry query returned an invalid response")
    events_group = payload["result"].get("events")
    if events_group is None:
        return []
    if not isinstance(events_group, dict):
        raise SystemExit("Telemetry query returned an invalid events payload")
    events = events_group.get("events")
    if events is None:
        return []
    if not isinstance(events, list):
        raise SystemExit("Telemetry query returned an invalid events list")
    return events


def check_fixture(url, worker, query, label, marker):
    start = int(time.time() * 1000) - 5_000
    authorization = f"synthetic-auth-{secrets.token_hex(8)}"
    ray = send_fixture(url, query, authorization)
    private_values = [authorization, marker]
    if "X-Amz-Signature" in query:
        private_values.append(query["X-Amz-Signature"])
    for _ in range(24):
        events = fetch_events(worker, ray, start)
        invocation_log = root_span = False
        for event in events:
            raw_metadata = event.get("$metadata") if isinstance(event, dict) else None
            metadata = raw_metadata if isinstance(raw_metadata, dict) else {}
            if metadata.get("rayId") != ray:
                raise SystemExit("Telemetry query returned an unrelated invocation")
            decoded = urllib.parse.unquote_plus(json.dumps(event))
            if any(value in decoded for value in private_values):
                raise SystemExit(f"{label} fixture values appeared in telemetry")
            if any(f"{name.lower()}=" in decoded.lower() for name in query):
                raise SystemExit(f"{label} fixture query appeared in telemetry")
            if "/v1/alert" not in decoded:
                continue
            invocation_log |= metadata.get("type") == "cf-worker-event"
            root_span |= metadata.get("type") == "span" and not metadata.get("parentSpanId")
        if invocation_log and root_span:
            print(f"{label} redacted in invocation log and root span")
            return
        time.sleep(5)
    raise SystemExit(f"Missing invocation log or root span for {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("worker", help="Isolated Alerts Worker name")
    parser.add_argument("url", help="Isolated Alerts base URL")
    args = parser.parse_args()
    marker = secrets.token_hex(8)
    check_fixture(args.url, args.worker, {
        "token": f"synthetic-token-{marker}",
        "invite": f"synthetic-invite-{marker}",
        "reset_token": f"synthetic-reset-{marker}",
        "key": f"synthetic-key-{marker}",
        "code": f"synthetic-code-{marker}",
    }, "Token query", marker)
    check_fixture(args.url, args.worker, {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"synthetic-credential-{marker}/20261201/auto/s3/aws4_request",
        "X-Amz-Date": "20261201T000000Z",
        "X-Amz-Expires": "1234",
        "X-Amz-SignedHeaders": "host",
        "X-Amz-Signature": secrets.token_hex(32),
        "X-Amz-Security-Token": f"synthetic-session-{marker}",
    }, "Presigned query", marker)


if __name__ == "__main__":
    main()
