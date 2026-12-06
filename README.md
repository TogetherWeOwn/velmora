# Velmora

Velmora is the shared Usenet data-plane engine (NNTP client, yEnc, NZB, `velmora.media.v1` encryption, PAR2) and the Kofra storage backend built on it: an S3 API served by the `velmora-s3` Cloudflare Worker, with its console, alerts and telemetry Workers.

## Documentation

- [Architecture](./docs/internals/01_architecture.md)
- [S3 compatibility](./docs/s3-compatibility.md)
- [Recovery kit format](./docs/KIT-FORMAT.md)

[All docs](./docs/README.md) has the full list.

## Contributing

We have limited review capacity. Small, focused fixes are the most likely to be merged. Features need an approved discussion first.

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) before you report a bug or open a pull request.
- Put feature requests in [Ideas](https://github.com/TogetherWeOwn/velmora/discussions/categories/ideas).
- Build from source with the [development runbook](./docs/operations/00_development.md#first-checkout). The [architecture overview](./docs/internals/01_architecture.md) explains how it works.

## License

The source code in this repository is licensed under the [MIT License](./LICENSE).

## Trademarks and forks

The MIT license applies **only to the source code**. It does not grant any rights to TODO(owner): legal entity's trademarks, branding, or trade dress, including the **Velmora** name, wordmark, logos, and application icons.

If you fork, redistribute, or build on Velmora's source code:

- **Use your own branding.** Replace the Velmora name, wordmark, logos, and application icons in any public fork, redistributed build, website, package, or app store listing.
- **Be explicitly clear that your project is unofficial.** Do not use the Velmora name, wordmark, logo, or branding in your own projects without making it unmistakably clear that your project is unofficial and not affiliated with or endorsed by TODO(owner): legal entity

Using our name, wordmark, logo, or branding in a way that suggests official status or affiliation is trademark infringement and unlawful. **Any project indicating or implying that it is an official version of Velmora when it is not will be pursued to the full extent of the law.**

See [TRADEMARK.md](./TRADEMARK.md) for the full trademark and branding policy.
