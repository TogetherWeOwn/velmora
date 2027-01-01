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

pub mod articles;
pub mod audit;
#[cfg(test)]
mod bug_cb074345;
pub mod config;
pub mod copy;
pub mod crypto;
pub mod entry;
pub mod fanout;
pub mod fetch;
pub mod gate;
pub mod gc_full;
pub mod hashstate;
pub mod hosts;
pub mod hotctl;
#[cfg(feature = "tenancy-catalogue")]
pub mod idem;
pub mod ingress;
pub mod intents;
pub mod jobs;
pub mod jobtable;
pub mod keepalive;
#[cfg(feature = "tenancy-catalogue")]
pub mod mgmt;
pub mod parity;
#[cfg(feature = "pg")]
pub mod pg;
pub mod plan;
mod pool;
pub mod ports;
pub mod post;
pub mod probe;
pub mod read_only;
pub mod reassign;
pub mod recovery;
pub mod remote;
pub mod replan;
pub mod replay;
pub mod scrub;
pub mod service;
pub mod sql;
pub mod stamp;
#[cfg(feature = "tenancy-catalogue")]
pub mod tenancy;
pub mod trace;
pub mod types;
pub mod verify;

#[cfg(feature = "testkit")]
pub mod meter;
pub mod metrics;
#[cfg(feature = "testkit")]
pub mod testkit;

pub use config::{BridgeConfig, KekRing, REAL_DATA_READY};
pub use ports::*;
pub use types::*;
