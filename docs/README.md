# Velmora docs

## S3 API

- [S3 compatibility](./s3-compatibility.md)
- [Object responses behind the edge](./object-responses.md)
- [Conditional writes](./conditional-writes.md)

## Recovery

- [Recovery kit format](./KIT-FORMAT.md)

## User guide

- [What Velmora is](./user/README.md)
- [Install](./user/install.md)
- [FAQ](./user/faq.md)

---

## Working on Velmora

Start with the [development runbook](./operations/00_development.md),
[contribution policy](../CONTRIBUTING.md), and [trademark policy](../TRADEMARK.md).

Internal docs preserve architectural decisions, trust boundaries, conventions, and cross-cutting
traps that the source alone does not explain. Most code changes do not need an internal
documentation update. Follow the [documentation rules](../AGENTS.md#documentation) before adding
anything.

### Internals (in reading order)

- [00 · Glossary](./internals/00_glossary.md)
- [01 · Architecture](./internals/01_architecture.md)
- [15 · Testing](./internals/15_testing.md)
- [17 · Scripts](./internals/17_scripts.md)
- [Archive identities v1](./archive-provider-v1.md)
- [Preserved SSRF guard and peer-pinned TLS](./transport-preservation.md)

### Runbooks

- [00 · Development and local builds](./operations/00_development.md)
- [S3 Worker operations](../workers/s3-bridge/ops/README.md)
