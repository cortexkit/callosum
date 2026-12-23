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

## Showing whether the computer is there

`ReconnectingSession::status` says whether the link is connected, and if not,
why. `wait_for_status_change` waits for the next status:

```rust
let mut status = link.status();
while status != LinkStatus::Stopped {
    show(&status);
    status = link.wait_for_status_change(&status).await;
}
```

The library has no texts for people, so give each `AwayReason` your own words.
New reasons can come in later versions, so keep a general text for them.

## Pairing by QR code, and the proof of the genuine app

`qr_pairing::pair_by_qr` pairs with a computer whose code was scanned. A code
can be a fake, so it dials only a computer in the account's signed device list,
which the store's `RegistryStore` must already hold. It reports the four words
that the person types on the computer. After the computer has granted, it asks
the app whether the computer accepted the words, and only a yes saves the
computer's key and returns `Paired`.

A phone app proves that it is a genuine release build with one `proof::AppProof`
hook. Give it to `ClientCoordinator::with_proof`, which uses it in each session
and in remote pairing, and to `QrPairing::proof`. The library computes the
challenge and builds the frames; the app makes the key and signs. Read the
trait's documentation for the hash that each platform needs. The hook replaces
`PairingHooks::attest` and `BatchHooks::attest`.

## Remote pairing in 0.7.0

Single-computer pairing still uses `RemotePairing::start` and `PairingHooks`.
Store backends must migrate the old singleton pairing record to a row keyed by
`PairingRecord::start().target`. Preserve any existing matched receipt under
that key; a saved pending or consumed start still cannot resume after restart.
Implement `RemotePairingStore::pairing_record(target)` and key the begin,
compare-and-replace, and grant transactions by the record's target. A single
`begin_pairing` replaces only that target's record. Implement
`begin_batch_pairing` as an atomic pin, receipt, and revocation check plus
pending-start insertion; an existing pin or receipt returns `false` without
changing it. The grant transaction still publishes the pin (and, when the
backend supports it, the machine ID) and removes only its own receipt. Callers
now pass the target key to `RemotePairing::receipt(target)`; `status` still
takes the exact saved start reference. Exhaustive matches on `PairingStartError`
must handle `NotAdmitted` for an ineligible batch route.

Batch pairing also needs a `RegistryStore` on the same backend and the
account binding, the account value that selects which signed registry mirror
the device checks keys against. For a pinned computer, call
`RemotePairing::run_batch` with the live `OriginSession` from the leaf client
and the local device class. Don't restart the batch on a replacement session.
For a local route the daemon has verified comes from the installed desktop
app, implement `BatchChannel`, validate that the `LocalAppOpenReply` echoes
the fresh request ID for the user's press, and pass that reply to
`run_local_batch`. Forward the capability supplied in each operation's
parameters over the same local route.

Implement `BatchHooks` to present names from the device's registry and local short fingerprints, mark
automatic exclusions as unavailable for selection, and return a `BatchDecision`
for the user's selection. Surface security alerts for key disagreements and
transcript mismatches. Observe `BatchHandle::states()` for local outcomes:
only local `Granted` means a pin landed; `ResultNotReceived` keeps that
target's receipt for Check status even if the confirmer saw a grant.

License: MIT.
