//! Per-hop wall time of a PutObject, answered as a `Server-Timing` header
//! to a request that asks for it (`x-kofra-timing: 1`, sent after the
//! request was authenticated). Durations only: no key, bucket, tenant or
//! catalogue content is named, and nothing is written anywhere. A request
//! that does not ask pays one header lookup.
//!
//! The clock is the runtime's, so a hop that does no I/O reads as 0 ms.

use crate::types::{S3Response, UnixMs};

/// The request header that asks for the breakdown.
pub(super) const REQUEST_HEADER: &str = "x-kofra-timing";

/// The laps of one request, in the order they ended.
pub(super) struct Hops {
    /// `None`: nobody asked.
    laps: Option<Vec<(&'static str, i64)>>,
    begun: i64,
    last: i64,
}

impl Hops {
    pub(super) fn begin(asked: bool, now: UnixMs) -> Self {
        Self {
            laps: asked.then(|| Vec::with_capacity(10)),
            begun: now.0,
            last: now.0,
        }
    }

    /// Ends the hop `name`: the time since the previous lap.
    pub(super) fn lap(&mut self, name: &'static str, now: UnixMs) {
        if let Some(laps) = &mut self.laps {
            laps.push((name, now.0.saturating_sub(self.last).max(0)));
            self.last = now.0;
        }
    }

    /// Adds the header to `response`, with the whole handler as `total`.
    pub(super) fn answer(self, response: &mut S3Response, now: UnixMs) {
        let Some(laps) = self.laps else {
            return;
        };
        let total = now.0.saturating_sub(self.begun).max(0);
        let mut value = String::with_capacity(16 * (laps.len() + 1));
        for (name, ms) in laps {
            value.push_str(&format!("{name};dur={ms}, "));
        }
        value.push_str(&format!("total;dur={total}"));
        response.headers.push(("server-timing".to_owned(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> S3Response {
        S3Response {
            status: 200,
            headers: Vec::new(),
            body: crate::types::RespBody::Empty,
        }
    }

    #[test]
    fn nothing_is_added_unless_asked() {
        let mut hops = Hops::begin(false, UnixMs(100));
        hops.lap("a", UnixMs(110));
        let mut response = empty();
        hops.answer(&mut response, UnixMs(120));
        assert!(response.headers.is_empty());
    }

    #[test]
    fn laps_are_the_time_since_the_last() {
        let mut hops = Hops::begin(true, UnixMs(100));
        hops.lap("auth", UnixMs(110));
        hops.lap("blob", UnixMs(210));
        // A clock that went back never reads as a negative duration.
        hops.lap("commit", UnixMs(205));
        let mut response = empty();
        hops.answer(&mut response, UnixMs(260));
        assert_eq!(
            response.headers,
            [(
                "server-timing".to_owned(),
                "auth;dur=10, blob;dur=100, commit;dur=0, total;dur=160".to_owned()
            )]
        );
    }
}
