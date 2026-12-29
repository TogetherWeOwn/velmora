//! Standalone recovery engine. Not linked into the service.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_lossless,
    )
)]

pub mod catalogue;
pub mod extent;
#[cfg(feature = "recovery-cli")]
pub mod keys;
#[cfg(feature = "recovery-cli")]
pub mod kit;
pub mod manifest;
pub mod measure;
pub mod nzb;
mod object_hash;
pub mod resume;
pub mod source;
