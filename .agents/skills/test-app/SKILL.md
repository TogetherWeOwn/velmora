---
name: test-app
description: Run the velmora S3 Worker locally against the synthetic NNTP server and verify a change end to end.
---

# Test the S3 Worker locally

1. Build the synthetic NNTP server: `cargo build --locked -p velmora-test-nntp --bin fakesrv`.
2. Install the pinned Wrangler: `npm ci --ignore-scripts --no-audit --no-fund` in `workers/s3-bridge`.
3. Run the slice from `workers/s3-bridge`: `FAKESRV_BIN=<repo>/target/debug/fakesrv bash e2e/slice.sh http://127.0.0.1:8787`.
   It starts `wrangler dev --env dev --local`, applies the local migrations, and drives the S3 API with aws-cli.

Report the slice's last lines and any step that failed. TODO(owner): which flows to exercise beyond the slice, and how to check the console (`apps/console`).
