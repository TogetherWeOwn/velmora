const algorithm = 'chacha20-poly1305';
let createDecipheriv;

export function openMediaChunk(key, nonce, sealed) {
  if (createDecipheriv === undefined) {
    const crypto = globalThis.process?.getBuiltinModule?.('node:crypto');
    createDecipheriv = crypto?.getCiphers?.().includes(algorithm)
      ? crypto.createDecipheriv
      : null;
  }
  if (!createDecipheriv) return false;

  const end = sealed.length - 16;
  const decipher = createDecipheriv(algorithm, key, nonce, { authTagLength: 16 });
  decipher.setAuthTag(sealed.subarray(end));
  const plain = decipher.update(sealed.subarray(0, end));
  try {
    const final = decipher.final();
    if (plain.length !== end || final.length !== 0) {
      final.fill(0);
      throw new Error('Unexpected AEAD output length');
    }
    // update() can produce plaintext before verification. Only copy it
    // to the caller's buffer after final() authenticated the entire chunk.
    sealed.set(plain);
  } finally {
    plain.fill(0);
  }
  return true;
}
