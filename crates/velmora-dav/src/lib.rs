//! WebDAV classes 1, 2 and 3 over S3. The gateway signs S3 calls with
//! the caller's Basic credentials and stores neither credentials nor
//! file data. One `DavState` per bucket holds locks and dead properties.

pub mod handler;
pub mod http;
pub mod ifhdr;
pub mod path;
pub mod props;
pub mod s3;
pub mod sigv4;
pub mod slots;
pub mod state;
pub mod time;
pub mod xml;

pub use handler::{Config, Dav, StatePort};
