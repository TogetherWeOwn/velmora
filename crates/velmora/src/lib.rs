#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg(feature = "archive-provider")]
pub mod archive;
pub mod article;
pub mod error;
pub mod media;
pub mod nntp;
pub mod nzb;
pub mod par2;
pub mod pinned_transport;
pub mod rng;
pub mod rs;
pub mod segment_identity;
pub mod socks5;
pub mod transport;
pub mod transports;
pub mod yenc;

pub use error::{Error, Result};
