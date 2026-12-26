//! SHA-256 for upload payload and extent digests. The S3 Worker can use
//! the runtime's synchronous native hash without buffering the body.

use sha2::{Digest, Sha256};

#[cfg(all(target_arch = "wasm32", feature = "worker-upload-sha256"))]
use crate::ErrorCode;
use crate::Result;

#[cfg(all(target_arch = "wasm32", feature = "worker-upload-sha256"))]
mod worker {
    use js_sys::Uint8Array;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen(inline_js = "
export function newUploadSha256() {
  const crypto = globalThis.process?.getBuiltinModule?.('node:crypto');
  return crypto?.createHash('sha256');
}
")]
    extern "C" {
        pub type NativeSha256;

        #[wasm_bindgen(catch, js_name = newUploadSha256)]
        pub fn new_upload_sha256() -> Result<Option<NativeSha256>, JsValue>;

        // Node's update consumes the borrowed view synchronously.
        #[wasm_bindgen(method, catch, js_name = update)]
        pub fn update(this: &NativeSha256, bytes: &[u8]) -> Result<(), JsValue>;

        #[wasm_bindgen(method, catch)]
        pub fn digest(this: &NativeSha256) -> Result<Uint8Array, JsValue>;
    }
}

/// One running upload digest. The backend is chosen before any bytes
/// arrive. An error after that fails the upload.
pub struct UploadSha256(Backend);

enum Backend {
    Rust(Sha256),
    #[cfg(all(target_arch = "wasm32", feature = "worker-upload-sha256"))]
    Worker(worker::NativeSha256),
}

impl UploadSha256 {
    pub fn new() -> Result<Self> {
        #[cfg(all(target_arch = "wasm32", feature = "worker-upload-sha256"))]
        if let Some(hash) = worker::new_upload_sha256().map_err(|_| ErrorCode::InternalError)? {
            return Ok(Self(Backend::Worker(hash)));
        }
        Ok(Self(Backend::Rust(Sha256::new())))
    }

    pub fn update(&mut self, bytes: &[u8]) -> Result<()> {
        match &mut self.0 {
            Backend::Rust(hash) => {
                hash.update(bytes);
                Ok(())
            }
            #[cfg(all(target_arch = "wasm32", feature = "worker-upload-sha256"))]
            Backend::Worker(hash) => hash.update(bytes).map_err(|_| ErrorCode::InternalError),
        }
    }

    pub fn finish(self) -> Result<[u8; 32]> {
        match self.0 {
            Backend::Rust(hash) => Ok(hash.finalize().into()),
            #[cfg(all(target_arch = "wasm32", feature = "worker-upload-sha256"))]
            Backend::Worker(hash) => {
                let digest = hash.digest().map_err(|_| ErrorCode::InternalError)?;
                let mut out = [0; 32];
                if usize::try_from(digest.length()) != Ok(out.len()) {
                    return Err(ErrorCode::InternalError);
                }
                digest.copy_to(&mut out);
                Ok(out)
            }
        }
    }

    pub fn digest(bytes: &[u8]) -> Result<[u8; 32]> {
        let mut hash = Self::new()?;
        hash.update(bytes)?;
        hash.finish()
    }
}
