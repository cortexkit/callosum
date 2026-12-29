# cortexkit-fed-client

> [!WARNING]
> **Alpha.** cortexkit-fed-client is part of the CortexKit alpha, which is open to
> everybody. Interfaces and stored data change between versions, so pin an exact version.

The client side of the CortexKit federation protocol, for phones and desktop
apps that connect to a user's computers without serving requests. It is built
on [`cortexkit-fed-core`](https://crates.io/crates/cortexkit-fed-core).

## TLS setup

Your app has nothing to set up. Cloud and relay connections bring the AWS-LC
rustls provider along. They prefer the X25519MLKEM768 hybrid key exchange and
still offer X25519 for older servers. The library neither needs nor changes the
default provider of your process.

These connections also accept the computer's own certificate list, because some
antivirus programs and company networks open encrypted connections and close them
again with a certificate of their own. The library reads that list only when its
built-in list doesn't know the issuer. The check can then hold the thread of the
handshake for up to 3 seconds, once. So don't run the library on the thread that
draws your app.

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

## Which addresses to try

`fed_core::rdv::direct_addresses` makes the list of addresses for a link. It
needs the addresses learned while pairing, the computer's row in the account's
device list and the networks that your device is in now:

```rust,ignore
let networks = tokio::task::spawn_blocking(own_networks).await?;
let addresses = direct_addresses(&learned, row.as_ref(), &networks);
link.update_direct_candidates(addresses);
```

An address in a network that your device isn't in could belong to somebody
else's device. The list has such addresses only if a router or a VPN may lead to
them, and the link tries them last. Make the list again whenever the row or your
device's networks change; an equal list does nothing.

`own_networks` is for apps on macOS, Windows and Linux and needs the feature
`own-networks`. On a phone, take address and prefix of each interface from the
system and make a `PrivateSubnet` of each.

## Pairing by QR code, and the proof of the genuine app

`qr_pairing::pair_by_qr` pairs with a computer whose code was scanned. A code
can be a fake, so it dials only a computer in the account's signed device list,
which the store's `RegistryStore` must already hold. It reports the four words
that the person types on the computer. After the computer has granted, it asks
the app whether the computer accepted the words, and only a yes saves the
computer's key and returns `Paired`.

If the app never got the grant, or the person said no by mistake, only the
computer has the pairing. Pairing again with a new code repairs that: the computer
replaces the pairing it has. The same works for a computer that the app has saved;
the result is then `Proved`, and the computer ends the open session.

Give `QrPairing::relay` the same account connection and signer as
`LeafDialConfig::relay`. The pairing then also works when no address of the
computer can be reached, for example from mobile data to a rented server. Both
devices must be connected to the account. `PairedComputer::address` is then
`RELAY_ADDRESS`, which is no address: don't dial it.

A phone app proves that it is a genuine release build with one `proof::AppProof`
hook. Give it to `ClientCoordinator::with_proof`, which uses it in each session
and in remote pairing, and to `QrPairing::proof`. The library computes the
challenge and builds the frames; the app makes the key and signs. Read the
trait's documentation for the hash that each platform needs. The hook replaces
`PairingHooks::attest` and `BatchHooks::attest`.

## Leaving a computer from a phone

Save the computer-local `pairing_id` while paired. When the person removes the
computer on the phone, hide it from the UI and normal traffic and await
`ReconnectingSession::close`. For up to 30 days, leave the pin in the store
without tombstoning it. Keep the `with_proof` hook that identifies the genuine
phone app, and the existing send log for mutation recovery. Call
`ClientCoordinator::leave_computer` with the original ID and a deadline in
milliseconds. Never look up a replacement ID. The computer checks that the ID
still names the phone's current pairing and that the proof comes from a genuine
release build of the phone app.

This opens and closes one ordinary leaf link for at most one mutation. It
does not retry or remove the local pin. `Confirmed`, `PairingChanged`, and
`RemovedByComputer` report different evidence; only `Confirmed` proves that
the call succeeded. `Unsupported` means the session did not offer the
mutation. `Unknown` does not mean that it is safe to send another call.
Cancel the attempt and await it before expiry, re-pairing, or sign-out. The
app must also serialize these actions across coordinator instances.

## The address of the account service

`fed_core::profile::RendezvousConfig::for_service` makes the whole configuration
of the account connection and its relay from the service's `https` address, which
is all that a person or a settings file has to give your app.

## Proving the account's key when a device joins

When a device joins an account, it gets the account's signing key and believes
everything that key signs from then on. A company network or an antivirus program
that inspects connections could hand it a false one. Give the enrollment client
CortexKit's signed key list, and it takes only a key that this list proves:

```rust,ignore
let client = EnrollmentClient::new(credentials, store, identity, signer, push)
    .with_signing_keys(Arc::new(MyKeyList::new(root)));
```

- **What to hand over:** a `SigningKeyList`. `stored` returns the list that your
  app has, and `refreshed` fetches the newest one from
  `https://rdv.cortexkit.io/.well-known/cortexkit-keys.json` first. Verify it with
  the re-exported `cortexkit_trust` against the root key that is built into your
  app, and keep it in a `KeyListState`, which refuses an older list. An app for a
  test service has the root of the test service, and a release never does.
- **What the new error means:** `EnrollmentError::AccountKeyUnproven`
  (`account_key_unproven`) says that the key wasn't proven. Nothing of the answer
  was saved, and what was saved for joining stays. A new try with `start` or
  `poll`, whichever failed, goes on from there. The `UnprovenReason` is for your log.
- **What to show:** "This device couldn't check that the answer really came from
  CortexKit. Nothing was saved. If you're in a company network, try again from
  another one."

Without `with_signing_keys` nothing changes: the client sends and accepts what it
did before. With it, `EnrollmentClient::install` refuses every response, because
`EnrollmentResponse` can't carry the proof.

## Did the change run?

`ClientCoordinator::call_mutating_with_verdict` returns a verdict with each
answer. If it returns an error instead, `OriginCallError::verdict` says whether
the change certainly didn't run and may be sent again, or whether nobody knows.

A change that isn't answered by its deadline returns `OutcomeUnknown`. The
connection stays, and reads and watches go on. The library asks the computer
what became of the change, and it goes on asking while the computer still works
on it, also after a lost connection or a restart of your app. Changes that have
to wait for this one are sent only when it has ended, and fail unsent if their
own deadline passes first. After a restart of your app, they no longer wait for
changes from before. If the computer doesn't answer a question, the library
connects again and asks then.

After a lost connection, a call waits for its outcome until its own deadline. If
the computer was started again meanwhile, it may not know any more what became
of the change. The cause is then `NobodyKnows`, and only a look at the effect of
the change helps. A computer with an older version says the same of a change
that is still running, and changes that wait for that one are then sent.

`OutcomeUnknown` has a `cause` for your app, such as a passed deadline or a lost
connection, and a `reason` in words for a log.

## Several changes at once

Up to 4 changes to one computer are out at the same time. Each call says with
`ChangeOrder` which earlier changes it waits for: `InTurn(name)` waits for those
with the same name, and `Now` for none. Use the module's name if your app needs
no order across modules, and `Now` for "Stop" and the like. The same name for
every change sends them one after the other.

## Testing your own store

A change runs exactly once only if your app's store keeps the rules in the
documentation of `ClientStore`, `RegistryStore`, `RemotePairingStore` and
`CredentialStore`. The feature `store-tests` adds the module `store_rules`, with
one test for each rule that can be checked from outside. Turn it on in
`[dev-dependencies]` only, tell it how your store is opened, and name the traits
to test:

```rust,ignore
cortexkit_fed_client::store_tests!(RestorableClientStore, MyStoreFiles::new());
cortexkit_fed_client::store_tests!(RegistryStore, MyStoreFiles::new());
```

`RestorableClientStore` is for a store that a backup, a synchronised folder or a
copy can bring back, which is the normal case on a desktop computer. It makes a
new incarnation at every open. Without that, a computer takes a new change of the
restored app for an old one: the app reports that it ran, and nothing happened. Use
`ClientStore` instead only if the system keeps your files out of every backup, as a
phone app can arrange. The documentation of the trait `ClientStore` says how to
tell.

The module's documentation has a full example, and lists the rules that these
tests can't check.

## When a computer is removed from the account

A removal that arrives in `RegistryStore::apply_registry` ends the pairing for
good: the store deletes the computer's key, its machine name and an unfinished
pairing, and keeps the record of changes. If the computer joins the account
again, the person pairs again. If your own device was removed
(`TerminalReason::DeviceRemoved`), your app forgets all its saved computers
before the device joins again.

Each account counts its removals itself. If your app keeps its store when the
person changes the account, a removal ends when the new account names that
computer. The documentation of `apply_registry` says what to save for that, and
`store_rules` tests it.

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
