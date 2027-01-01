//! Responses carry reply codes, timings and redacted header values. Free
//! text from the provider (greeting, capability lines) is returned only
//! after every configured host and account value and every IP-shaped token
//! is replaced. Credentials never reach a response body or a log line.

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

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod discovery;

#[cfg(target_arch = "wasm32")]
mod probe;
