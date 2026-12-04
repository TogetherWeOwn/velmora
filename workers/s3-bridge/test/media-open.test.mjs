import assert from "node:assert/strict";
import { test } from "node:test";
import { openMediaChunk } from "../../../crates/velmora/src/media/worker_open.mjs";

const key = Buffer.alloc(32, 0x4d);
const nonce = Buffer.from("000000000000000000000001", "hex");
const ciphertext = Buffer.from(
  "8fcb4d3717ac0d4a22f33e2a4485885490d85eb272da3ccb9a903e8785467306e424a7",
  "hex",
);

test("native chunk open authenticates ciphertext and tag before writing plaintext", () => {
  const intact = Buffer.from(ciphertext);
  assert.equal(openMediaChunk(key, nonce, intact), true);
  assert.deepEqual(intact.subarray(0, -16), Buffer.from("authenticated chunk"));

  for (const byte of [0, ciphertext.length - 1]) {
    const damaged = Buffer.from(ciphertext);
    damaged[byte] ^= 1;
    const before = Buffer.from(damaged);
    assert.throws(() => openMediaChunk(key, nonce, damaged));
    assert.deepEqual(damaged, before);
  }
});
