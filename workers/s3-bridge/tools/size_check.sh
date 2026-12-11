#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out_json=$1
work=$(mktemp -d)
trap 'rm -r -- "$work"; [ ! -e wrangler.size.toml ] || rm -- wrangler.size.toml' EXIT
# The config sits next to wrangler.toml: its paths are relative to it.
python3 -I tools/bundle_size.py config wrangler.toml wrangler.size.toml
WRANGLER_SEND_METRICS=false ./node_modules/.bin/wrangler deploy --dry-run --env="" \
  --outdir "$work/out" -c wrangler.size.toml >"$work/log" 2>&1 || {
  cat "$work/log"
  echo "::error::wrangler deploy --dry-run failed"
  exit 1
}
python3 -I tools/bundle_size.py measure "$work/out" "$work/log" "$out_json"

if [ "$#" -eq 2 ]; then
  rm -- "$work/out/README.md"
  find "$work/out" -maxdepth 1 -type f -name '*.map' -delete
  mv -T -- "$work/out" "$2"
fi
