//! ```no_run
//! # #[tokio::main] async fn main() {
//! let server = velmora_test_nntp::TestNntpServer::spawn_for_test().await;
//! println!("NNTP fixture server on {}", server.addr());
//! # }
//! ```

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

pub mod fixtures;
pub mod server;
pub mod socks5;
pub mod yenc;

pub use fixtures::{default_corpus, generate_wav_bytes, nzb_for, nzb_for_multipart, Article};
pub use server::{ServerConfig, TestNntpServer, UserConfig};
pub use socks5::{ProxyMode, TestSocks5Proxy};
