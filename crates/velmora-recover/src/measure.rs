//! What one restore run did, counted at the article source.

use std::time::Instant;

use crate::extent::{Article, BodySource, FetchError, Placement};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Requests for an article, also those that never reached a provider.
    pub attempts: u64,
    /// The attempts that asked again for an article that had just failed.
    pub retries: u64,
    /// Ciphertext and parity bytes that matched their digest.
    pub article_bytes: u64,
}

pub struct Measured<S> {
    source: S,
    counts: Counts,
    asked: Option<(String, u64)>,
    failed: Option<String>,
    started: Instant,
}

impl<S: BodySource> Measured<S> {
    pub fn start(source: S) -> Self {
        Self {
            source,
            counts: Counts::default(),
            asked: None,
            failed: None,
            started: Instant::now(),
        }
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl<S: BodySource> BodySource for Measured<S> {
    fn attempts(&self) -> usize {
        self.source.attempts()
    }

    async fn body(&mut self, message_id: &str) -> Result<Vec<u8>, FetchError> {
        self.source.body(message_id).await
    }

    // The caller checks the digest and reports a failure here, so the bytes
    // counted for the candidate are taken back.
    fn rejected(&mut self) {
        if let Some((id, bytes)) = self.asked.take() {
            self.counts.article_bytes -= bytes;
            self.failed = Some(id);
        }
        self.source.rejected();
    }

    async fn candidate(
        &mut self,
        article: &Article,
        place: Placement,
    ) -> Result<Vec<u8>, FetchError> {
        self.counts.attempts += 1;
        if self.failed.take().as_ref() == Some(&article.message_id) {
            self.counts.retries += 1;
        }
        let found = self.source.candidate(article, place).await;
        let bytes = found.as_ref().map_or(0, |bytes| bytes.len() as u64);
        self.counts.article_bytes += bytes;
        self.asked = Some((article.message_id.clone(), bytes));
        found
    }
}
