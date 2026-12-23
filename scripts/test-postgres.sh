#!/usr/bin/env bash
# usage: test-postgres.sh [cargo test args]   (default: the whole bridge suite)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

(($#)) || set -- --tests --no-fail-fast

container="velmora-test-postgres-$$-$RANDOM"
suite=

cleanup() {
  local code=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n $suite ]]; then
    kill -TERM -- "-$suite" 2>/dev/null || true
    wait "$suite" 2>/dev/null || true
  fi
  docker rm -fv "$container" >/dev/null 2>&1 || true
  if [[ -n $(docker ps -aq --filter "name=^/$container\$" || echo unknown) ]]; then
    echo "test-postgres: could not confirm that $container is gone" >&2
    ((code)) || code=1
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

# With host networking another server can answer on the port. The container's own
# socket reports 127.0.0.1 only after its final server has bound the port.
ready() {
  local address
  for _ in {1..120}; do
    address=$(docker exec "$container" psql -U postgres -d velmora_test -Atc 'show listen_addresses' 2>/dev/null) || true
    [[ $address == 127.0.0.1 ]] && return
    [[ $(docker inspect -f '{{.State.Running}}' "$container") == true ]] || return 1
    sleep 0.5
  done
  return 1
}

for attempt in 1 2 3; do
  port=$(free_port)
  docker run -d --name "$container" --network host -e PGPORT="$port" \
    -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=velmora_test \
    postgres:18 -c listen_addresses=127.0.0.1 >/dev/null
  if ready; then break; fi
  docker logs --tail 20 "$container" >&2
  if ((attempt == 3)); then
    echo "test-postgres: PostgreSQL did not start" >&2
    exit 1
  fi
  docker rm -fv "$container" >/dev/null
done
echo "test-postgres: $container listens on 127.0.0.1:$port"

export VELMORA_TEST_PG_URL="postgresql://postgres@127.0.0.1:$port/velmora_test?sslmode=disable"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-4}"

# Its own process group lets cleanup stop cargo and the test binaries together.
set -m
cargo test --locked -p velmora-bridge --features testkit-pg,pg-test-record "$@" &
suite=$!
set +m
code=0
wait "$suite" || code=$?
suite=
exit "$code"
