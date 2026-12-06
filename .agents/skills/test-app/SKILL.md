---
name: test-app
description: Run the velmora S3 Worker locally against the synthetic NNTP server and verify a change end to end.
---

# Test the S3 Worker locally

1. Build the synthetic NNTP server: `cargo build --locked -p velmora-test-nntp --bin fakesrv`.
2. Install the pinned Wrangler: `npm ci --ignore-scripts --no-audit --no-fund` in `workers/s3-bridge`.
3. Run the slice from `workers/s3-bridge`: `FAKESRV_BIN=<repo>/target/debug/fakesrv bash e2e/slice.sh http://127.0.0.1:8787`.
   It starts `wrangler dev --env dev --local`, applies the local migrations, and drives the S3 API with aws-cli.

Report the slice's last lines and any step that failed.

For an S3 change, also run the changed operation with aws-cli against the same local Worker and compare the answer with what [S3 compatibility](../../../docs/s3-compatibility.md) promises. For a console change, run `npm test` in `apps/console` and open the changed page against the local Worker.
