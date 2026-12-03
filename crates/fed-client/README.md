# cortexkit-fed-client

> [!WARNING]
> **Alpha.** cortexkit-fed-client is in early development and is not yet released for general use.
> Breaking changes will happen between versions, including changes to its settings,
> stored data and interfaces. Pin an exact version if you depend on it.

The client side of the CortexKit federation protocol, for phones and desktop
apps that connect to a user's computers without serving requests. It is built
on [`cortexkit-fed-core`](https://crates.io/crates/cortexkit-fed-core).

## TLS setup

At startup, before creating any TLS clients, the application must install the
AWS-LC rustls provider as its process default. Use rustls 0.23 with the
`aws-lc-rs` and `prefer-post-quantum` features and add this line to `main`:

```rust
let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
```

This makes cloud and relay connections prefer the X25519MLKEM768 hybrid key
exchange while still offering X25519 for older servers. The library does not
install or replace the application's process default.

License: MIT.
