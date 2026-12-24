//! Standalone recovery engine. Not linked into the service.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod catalogue;
pub mod extent;
#[cfg(feature = "recovery-cli")]
pub mod keys;
#[cfg(feature = "recovery-cli")]
pub mod kit;
pub mod nzb;
mod object_hash;
pub mod resume;
pub mod source;
