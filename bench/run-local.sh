#!/usr/bin/env bash
set -euo pipefail
umask 022
unset CDPATH

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
WORK=${BENCH_WORK:-/var/tmp/velmora-bench}
REF='' NAME='' OUT='' TINY='' CPU='' LATE='' BACKEND=''
while (($#)); do
  case $1 in
    --ref) REF=$2; shift 2 ;;
    --name) NAME=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --tiny) TINY=$2; shift 2 ;;
    --late-queue) LATE=1; shift ;;
    --cpu) CPU=$2; shift 2 ;;
    --backend) BACKEND=$2; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
log() { printf '[bench %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
# The scratch directory holds the wrangler this script runs: it must be
# ours and closed to other users, or another local user could put code
# there that runs as us. A new one is made 700; an existing one of ours is
# closed to others (chmod go-w), and the wrangler install inside it is
# checked on its own below (owner, not writable by others).
while [[ $WORK == */ && $WORK != / ]]; do WORK=${WORK%/}; done
if [[ ! -e $WORK ]]; then mkdir -p -- "$(dirname -- "$WORK")"; mkdir -m 700 -- "$WORK" 2>/dev/null || true; fi
writable_by_others() { [[ -n $(find "$1" -maxdepth 0 -perm /022 2>/dev/null) ]]; }
if [[ -L $WORK || ! -d $WORK || ! -O $WORK ]]; then
  log "FAILED: $WORK is a symlink, not a directory or not owned by $(id -un)"; exit 1
fi
if writable_by_others "$WORK"; then
  log "closing $WORK to other users (chmod go-w)"; chmod go-w -- "$WORK"
fi
# What another user may have left there while it was open: anything near
# the top not owned by us is refused (the run opens paths there).
# (Another run may remove its scratch meanwhile: a vanished entry is no error.)
foreign=$(find "$WORK" -mindepth 1 -maxdepth 2 ! -user "$(id -u)" -print -quit 2>/dev/null || true)
if [[ -n $foreign ]]; then
  log "FAILED: $foreign in $WORK is not owned by $(id -un)"; exit 1
fi
WORK=$(cd -P -- "$WORK" && pwd)

SRC=$REPO
RUN=''
cleanup() {
  [[ -n $RUN ]] || return 0
  git -C "$REPO" worktree remove --force "$RUN/src" 2>/dev/null || true
  rm -rf "$RUN"
}
trap cleanup EXIT
if [[ -n $REF ]]; then
  SHA=$(git -C "$REPO" rev-parse --short=7 "$REF^{commit}")
  RUN=$(mktemp -d "$WORK/run-$SHA.XXXXXX")
  SRC=$RUN/src
  git -C "$REPO" worktree add --detach "$SRC" "$SHA" >/dev/null \
    || { log "FAILED: no checkout of $REF ($SHA) in $SRC"; exit 1; }
  for f in tests/bench_counts.rs src/testkit.rs src/testkit_pg.rs; do
    cp "$REPO/crates/velmora-bridge/$f" "$SRC/crates/velmora-bridge/$f"
  done
  TARGET=$RUN/target
else
  SHA=$(git -C "$REPO" rev-parse --short=7 HEAD)
  [[ -z $(git -C "$REPO" status --porcelain --untracked-files=no) ]] || SHA="$SHA-dirty"
  TARGET=${CARGO_TARGET_DIR:-$WORK/target-worktree}
fi
PROD=$(python3 -I "$HERE/pg_stats.py" backend "$REPO/workers/s3-bridge/wrangler.toml")
CAND=$(python3 -I "$HERE/pg_stats.py" backend "$SRC/workers/s3-bridge/wrangler.toml")
if [[ $CAND != "$PROD" ]]; then
  log "FAILED: $SHA selects the $CAND catalogue; production selects $PROD"; exit 1
fi
BACKEND=${BACKEND:-$PROD}
case $BACKEND in pg | d1) ;; *) log "FAILED: --backend $BACKEND (pg or d1)"; exit 1 ;; esac
if [[ $BACKEND != "$PROD" && ${BENCH_ALLOW_NONPROD:-} != 1 ]]; then
  log "FAILED: --backend $BACKEND, but production runs on $PROD (BENCH_ALLOW_NONPROD=1 for a comparison only)"; exit 1
fi
if [[ $BACKEND == pg && -z ${VELMORA_TEST_PG_URL:-} ]]; then
  [[ -n ${BENCH_PG_ENV:-} && -f $BENCH_PG_ENV && -O $BENCH_PG_ENV ]] && ! writable_by_others "$BENCH_PG_ENV" \
    && [[ $(stat -c %a "$BENCH_PG_ENV") == 600 ]] \
    || { log "FAILED: a PostgreSQL run needs VELMORA_TEST_PG_URL or BENCH_PG_ENV (a 0600 file of ours)"; exit 1; }
  VELMORA_TEST_PG_URL=$(sed -n 's/^VELMORA_TEST_PG_URL=//p' "$BENCH_PG_ENV" | head -n 1)
  [[ -n $VELMORA_TEST_PG_URL ]] || { log "FAILED: no VELMORA_TEST_PG_URL line in BENCH_PG_ENV"; exit 1; }
fi
[[ $BACKEND == pg ]] && export VELMORA_TEST_PG_URL || unset VELMORA_TEST_PG_URL
# A BENCH_VARS run without --name or --out gets its own name, so it never
# overwrites the plain run of the same commit it is compared against.
# The readable part is the keys only (a value never reaches a name or the
# log); a hash of the whole value keeps two different values apart.
BV=${BENCH_VARS:-}
BV_KEYS=$(printf '%s' "$BV" | grep -oE '(^|,)[A-Z][A-Z0-9_]*=' | tr -d ',=' | paste -sd+ - || true)
AUTO_NAME=0
[[ -n $NAME || -n $OUT ]] || AUTO_NAME=1
if [[ -n ${BV//[[:space:]]/} && $AUTO_NAME == 1 ]]; then
  NAME="$SHA-vars-$(printf '%s' "$BV_KEYS" | cut -c1-60)-$(printf '%s' "$BENCH_VARS" | sha256sum | cut -c1-8)"
fi
if [[ -n $TINY && $AUTO_NAME == 1 ]]; then
  NAME="${NAME:-$SHA}-tiny$TINY"
fi
if [[ -n $LATE && $AUTO_NAME == 1 ]]; then
  NAME="${NAME:-$SHA}-late"
fi
NAME=${NAME:-$SHA}
OUT=${OUT:-$WORK/runs/$NAME}
mkdir -p "$OUT"
if command -v flock >/dev/null; then
  exec 8<"$OUT"
  rc=0; flock -n -E 75 8 || rc=$?
  if ((rc == 75)); then log "FAILED: another run writes $OUT"; exit 1; fi
  ((rc == 0)) || log "warning: $OUT cannot be locked here (flock rc $rc); not guarded against a second run"
fi
OUT=$(cd -- "$OUT" && pwd)
if [[ -n $CPU ]]; then
  [[ -f $CPU ]] || { log "FAILED: --cpu $CPU: no such file"; exit 1; }
  CPU=$(realpath -- "$CPU")
  case $CPU in "$OUT/results.json" | "$OUT/results.md") log "FAILED: --cpu is this run's own report"; exit 1 ;; esac
  python3 -I "$HERE/report.py" --check-cpu "$CPU" || { log "FAILED: --cpu $CPU"; exit 1; }
fi
log "measuring $NAME ($SRC, $BACKEND catalogue) into $OUT${BV_KEYS:+ with BENCH_VARS keys $BV_KEYS}"

NODE_DIR=$WORK/node-$(sha256sum "$REPO/workers/s3-bridge/package-lock.json" | cut -c1-12)
install_wrangler() {
  for d in "$NODE_DIR" "$NODE_DIR/node_modules"; do
    if [[ -e $d ]] && { [[ -L $d || ! -O $d ]] || writable_by_others "$d"; }; then
      log "FAILED: $d is a symlink, not owned by $(id -un) or writable by others"; exit 1
    fi
  done
  if ! cmp -s "$REPO/workers/s3-bridge/package-lock.json" "$NODE_DIR/package-lock.json" 2>/dev/null \
    || [[ ! -x $NODE_DIR/node_modules/.bin/wrangler ]]; then
    log "installing the pinned wrangler into $NODE_DIR"
    mkdir -p "$NODE_DIR"
    cp "$REPO/workers/s3-bridge/package.json" "$REPO/workers/s3-bridge/package-lock.json" "$NODE_DIR/"
    (cd "$NODE_DIR" && npm ci --no-audit --no-fund >/dev/null)
  fi
}
if [[ $BACKEND == d1 ]]; then
  if command -v flock >/dev/null; then
    (flock 9; install_wrangler) 9>"$NODE_DIR.lock"
  else
    install_wrangler
  fi
fi

t=$(date +%s)
FEATURES=''
if [[ $BACKEND == pg ]]; then
  FEATURES='--features testkit-pg'
  python3 -I "$HERE/pg_stats.py" before >"$OUT/pg-before.json" || { log "FAILED: the PostgreSQL snapshot before the run"; exit 1; }
fi
(
  cd "$SRC"
  export CARGO_TARGET_DIR=$TARGET CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
  export VELMORA_BENCH_OUT=$OUT ${TINY:+VELMORA_BENCH_TINY=$TINY} ${LATE:+VELMORA_BENCH_LATE_QUEUE=1} VELMORA_BENCH_VARS=${BENCH_VARS:-}
  cargo test -q -p velmora-bridge $FEATURES --test bench_counts -- --ignored --exact bench_counts_full >"$OUT/cargo.log" 2>&1
) || { tail -n 40 "$OUT/cargo.log" >&2; log "FAILED: the native run (log: $OUT/cargo.log)"; exit 1; }
log "native run done in $(($(date +%s) - t)) s"
rm -f "$OUT/results.json" "$OUT/results.md"

if [[ $BACKEND == pg ]]; then
  python3 -I "$HERE/pg_stats.py" after "$OUT/pg-before.json" >"$OUT/pg-stats.json" \
    || { log "FAILED: the PostgreSQL snapshot after the run"; exit 1; }
  rm -f "$OUT/d1.json" "$OUT/d1-trace.jsonl.gz"
  python3 -I "$HERE/report.py" "$OUT" --name "$NAME" --production-backend "$PROD" --pg-stats "$OUT/pg-stats.json" ${CPU:+--cpu "$CPU"} >&2 \
    || { log "FAILED: the report (the native meter and PostgreSQL's own count differ, or a bad input): $OUT/results.md"; exit 1; }
  echo "$OUT/results.md"
  exit 0
fi

t=$(date +%s)
D1_WORK=$(mktemp -d "$WORK/d1.XXXXXX")
NODE_DIR=$NODE_DIR node "$HERE/d1-replay.mjs" "$OUT/d1-trace.jsonl" "$SRC/workers/s3-bridge/migrations" \
  "$D1_WORK" "$OUT/d1.json" 2>"$OUT/replay.log" || { rm -rf "$D1_WORK"; cat "$OUT/replay.log" >&2; log "FAILED: the D1 replay"; exit 1; }
rm -rf "$D1_WORK"
log "D1 replay done in $(($(date +%s) - t)) s: $(tail -n 1 "$OUT/replay.log")"
gzip -f "$OUT/d1-trace.jsonl"

python3 -I "$HERE/report.py" "$OUT" --name "$NAME" --production-backend "$PROD" ${CPU:+--cpu "$CPU"} >&2 \
  || { log "FAILED: the report (native and replay rows written differ beyond the noise, or a bad input): $OUT/results.md"; exit 1; }
echo "$OUT/results.md"
