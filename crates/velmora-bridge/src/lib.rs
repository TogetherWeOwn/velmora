//! Runtime-agnostic core of the velmora S3 bridge.
//!
//! The service is generic over the ports in [`ports`] (catalogue SQL, blob
//! stores, NNTP, job queue, clock, KEK), so the same code runs in the
//! Cloudflare Worker and in native tests (`testkit` feature).
//!
//! Contract modules (`types`, `ports`, `config`, `testkit`, the migration)
//! are frozen; every other module belongs to one build lane.

pub mod articles;
pub mod audit;
pub mod config;
pub mod copy;
pub mod crypto;
pub mod entry;
pub mod fanout;
pub mod fetch;
pub mod gate;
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
pub mod reassign;
pub mod recovery;
pub mod remote;
pub mod replay;
pub mod scrub;
pub mod service;
pub mod sql;
pub mod stamp;
#[cfg(feature = "tenancy-catalogue")]
pub mod tenancy;
pub mod trace;
pub mod types;
pub mod unit_lease;
pub mod verify;

#[cfg(feature = "testkit")]
pub mod meter;
pub mod metrics;
#[cfg(feature = "testkit")]
pub mod testkit;

pub use config::{BridgeConfig, KekRing, REAL_DATA_READY};
pub use ports::*;
pub use types::*;
