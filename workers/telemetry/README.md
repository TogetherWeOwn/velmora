# Velmora telemetry collector

The private Worker receives four allowlisted fields from answered S3
requests by RPC and bounded batches from the console at a fixed internal
HTTP endpoint. It writes one structured log and one custom span per
observation. Cloudflare's own invocation spans describe the collector
call. Cloudflare retains its own Ray ID and data-center fields on
those records. The `latencyMs` attribute measures the caller's work through
response headers or failure. Streaming body completion is outside that
measurement.

Native Logs, Traces and Logpush stay off on S3 and the console. These
features can retain incoming URLs or binding paths, which can contain
object keys. The collector has no public endpoints or data bindings.
Alerts keeps its existing observability configuration.

The protected S3 workflow stages the collector on a disposable Worker
before deploying it to production. S3 samples 5% of eligible responses
independently of request fields. The console reports each completion,
with up to 100 S3 binding calls in the same submission. Both exporters
run in the background without retries. For a release, query retained logs
and spans on the collector and verify that synthetic markers placed in
request paths, headers, and payloads are absent, including in provider
metadata. Use the previous S3 and console versions for rollback.
The collector deploy verifies the active version before replacing it and
restores that version if the new version fails readback while still active.
