# Callosum

> [!WARNING]
> **Alpha.** Connected Devices (Callosum) is part of the CortexKit alpha, which is open
> to everybody. It works, but expect rough edges and changes between versions.

**Install:** it comes with CortexKit. On macOS and Linux:
`curl -fsSL https://cortexkit.io/install | bash`. On Windows, in PowerShell:
`irm https://cortexkit.io/install/win | iex`.

Callosum is the CortexKit module that pairs your phones and computers and links
them with end-to-end encryption, so your apps, agents, approvals and
notifications work across all of them.

## Crates

- `crates/add-computer` ([`cortexkit-add-computer`](https://crates.io/crates/cortexkit-add-computer)):
  the one-code authenticated exchange and signed statements for adding a computer.

- `crates/fed-core` ([`cortexkit-fed-core`](https://crates.io/crates/cortexkit-fed-core)):
  the protocol core. Noise sessions, the frame codec, pairing codes and
  rendezvous message types, with no network or storage.
- `crates/fed-client` ([`cortexkit-fed-client`](https://crates.io/crates/cortexkit-fed-client)):
  the client side of the protocol, for phones and desktop apps that connect to
  a user's computers without serving requests.
- `crates/fed-module`: the module itself (`ck-callosum`) and its command line.

## Documentation

- [Peer protocol](docs/fed-wire.md)
- [Rendezvous protocol](docs/rdv-wire.md)
- [Notifications and local management operations](docs/push-wire.md)
- [Concurrency limits](docs/concurrency-limits.md)
- [Operator runbook](docs/runbook.md)
- [Development procedures](docs/development.md)
- [Cutting a release](docs/release.md)

Shared test vectors for other implementations are in `test-vectors/`.

## Security

Found a hole? Please report it privately; see [SECURITY.md](SECURITY.md).

## License

MIT.
