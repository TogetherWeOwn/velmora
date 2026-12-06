# Install Velmora

Velmora is a Rust library; there is nothing to install on its own. Add it by a full commit SHA on `main`:

```toml
velmora = { git = "https://github.com/TogetherWeOwn/velmora", rev = "<full 40-char commit SHA on main>", default-features = false, features = ["native-tls"] }
```

Use `native-tls` on Linux, macOS and Windows (Rust 1.89 or newer) and `worker-transport` for Cloudflare Workers (Rust 1.91 or newer).
