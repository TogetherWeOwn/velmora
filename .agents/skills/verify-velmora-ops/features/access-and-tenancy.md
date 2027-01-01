# Access and tenancy

Access and tenancy commands let an operator mint keys, widen bucket grants, block invalid narrowing, and permanently revoke keys while verifying every precondition and postcondition.

## Sub-features

- `mint-dry-run` previews `POST /_admin/keys` without creating a key.
- `mint-apply` creates a key, writes its secret only to a mode-0600 file, and confirms it appears in `GET /_admin/keys`.
- `grant-refuse-narrow` fails closed with exit `2` when narrowing an `rw` grant to `ro`.
- `grant-widen` widens an `ro` grant to `rw` and reads it back.
- `revoke-apply` deletes the key and confirms its absence from `GET /_admin/keys`.

## How to get to it (user POV)

- Run `python3 -I workers/s3-bridge/ops/ops_access.py mint-key ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_access.py grant-key ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_access.py revoke-key ...`.

## Driving it with verify_ops.py

Preconditions:

- Isolated stand-in is running and `verify_ops.py doctor --run-dir "$RUN_DIR"` returned exit `0`.
- `$RUN_DIR/env.sh` is sourced and `AKVLseed0001` has `rw` on `bkt-seed`.
- Evidence folder `$EVIDENCE_DIR/access-and-tenancy` exists outside `$RUN_DIR`.

- **Dry-run key mint.** Run `python3 -I workers/s3-bridge/ops/ops_access.py mint-key --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --bucket bkt-seed --perm ro --dry-run > "$EVIDENCE_DIR/access-and-tenancy/mint-dry.json"`. Exit code is `0`, `actions[0].applied` is `false`, and `GET /_admin/keys` still lists only `AKVLseed0001`.
- **Apply key mint.** Run `python3 -I workers/s3-bridge/ops/ops_access.py mint-key --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --bucket bkt-seed --perm ro --out-file "$RUN_DIR/minted.env" > "$EVIDENCE_DIR/access-and-tenancy/mint-apply.json"`. Exit code is `0`, `ok` is `true`, `$RUN_DIR/minted.env` has mode `0600`, and stdout JSON omits the secret value.
- **Refuse grant narrowing.** Run `python3 -I workers/s3-bridge/ops/ops_access.py grant-key --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --key-id AKVLseed0001 --bucket bkt-seed --perm ro > "$EVIDENCE_DIR/access-and-tenancy/narrow-refused.json"`. Exit code is `2` and `pre_checks` records `no_narrowing: false`.
- **Widen minted key grant.** Extract `NEW_KEY` from `mint-apply.json` (`actions[0].data.access_key_id`) and run `python3 -I workers/s3-bridge/ops/ops_access.py grant-key --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --key-id "$NEW_KEY" --bucket bkt-seed --perm rw > "$EVIDENCE_DIR/access-and-tenancy/widen.json"`. Exit code is `0` and `post_checks` confirms `grant_verified: true`.
- **Revoke minted key.** Run `python3 -I workers/s3-bridge/ops/ops_access.py revoke-key --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --key-id "$NEW_KEY" > "$EVIDENCE_DIR/access-and-tenancy/revoke.json"`. Exit code is `0`, `post_checks` confirms `key_absent: true`, and a direct read of `$BASE_URL/_admin/keys` omits `$NEW_KEY`.

## Gotchas

- Never pass a token file with permissions looser than `0600`; `ops_lib.read_secret_file` refuses it with exit `2`.
- Revoking an `APVL` app password without `--confirm-permanent` fails closed with exit `2`.
- Keep `--out-file` inside `$RUN_DIR` so cleanup deletes synthetic key material while leaving `$EVIDENCE_DIR` intact.
