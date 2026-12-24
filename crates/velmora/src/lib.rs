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
