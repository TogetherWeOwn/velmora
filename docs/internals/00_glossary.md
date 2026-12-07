# Glossary

- **Engine** — the `velmora` crate: protocol, codecs, parsers and transports, shared by every consumer.
- **Consumer** — a product that depends on the engine by git `rev`.
- **Provider** — a news server account the engine reads from or posts to.
- **Catalogue** — the database of buckets, objects and where their data lives. PostgreSQL in production, D1 in dev.
- **Hot tier** — the evictable R2 cache bucket that serves fast reads.
- **Safety copy** — pinned copies and recovery records in the R2 safety bucket.
- **Permit** — a slot from the PermitGate Durable Object that limits concurrent provider work.
- **Recovery kit** — the daily self-contained export that can rebuild the catalogue; see [KIT-FORMAT.md](../KIT-FORMAT.md).
- **Archive identity** — the immutable record of where and how an object was stored; see [Archive identities v1](../archive-provider-v1.md).
