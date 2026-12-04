//! Workers' native implementation of the media format's per-chunk AEAD.
//! The caller already checked the trusted chunk geometry.

use wasm_bindgen::prelude::*;

#[wasm_bindgen(module = "/src/media/worker_open.mjs")]
extern "C" {
    #[wasm_bindgen(catch, js_name = openMediaChunk)]
    pub(super) fn open_chunk(key: &[u8], nonce: &[u8], sealed: &mut [u8]) -> Result<bool, JsValue>;
}
