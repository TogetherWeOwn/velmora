const algorithm = 'chacha20-poly1305';
const tagLength = 16;
let createDecipheriv;

function openChunk(decipherFactory, key, nonce, sealed) {
  const end = sealed.length - tagLength;
  const decipher = decipherFactory(algorithm, key, nonce, { authTagLength: tagLength });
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
}

function nativeBackend() {
  try {
    const crypto = globalThis.process?.getBuiltinModule?.('node:crypto');
    if (!crypto?.getCiphers?.().includes(algorithm)) return null;

    // Known-answer check for the workerd implementation of node:crypto.
    const key = new Uint8Array(32).fill(0x4d);
    const nonce = new Uint8Array(12);
    nonce[11] = 1;
    const sealed = Uint8Array.of(
      0x8f, 0xcb, 0x4d, 0x37, 0x17, 0xac, 0x0d, 0x4a, 0x22, 0xf3, 0x3e, 0x2a,
      0x44, 0x85, 0x88, 0x54, 0x90, 0xd8, 0x5e, 0xb2, 0x72, 0xda, 0x3c, 0xcb,
      0x9a, 0x90, 0x3e, 0x87, 0x85, 0x46, 0x73, 0x06, 0xe4, 0x24, 0xa7,
    );
    const intact = sealed.slice();
    openChunk(crypto.createDecipheriv, key, nonce, intact);
    if (new TextDecoder().decode(intact.subarray(0, -tagLength)) !== 'authenticated chunk') {
      return null;
    }

    sealed[sealed.length - 1] ^= 1;
    try {
      openChunk(crypto.createDecipheriv, key, nonce, sealed);
    } catch {
      return crypto.createDecipheriv;
    }
  } catch {
    // Optional native backend. Rust handles reads if the probe fails.
  }
  return null;
}

export function openMediaChunk(key, nonce, sealed) {
  if (key.length !== 32 || nonce.length !== 12 || sealed.length < tagLength) {
    throw new Error('Invalid media chunk geometry');
  }
  if (createDecipheriv === undefined) createDecipheriv = nativeBackend();
  if (!createDecipheriv) return false;

  openChunk(createDecipheriv, key, nonce, sealed);
  return true;
}
