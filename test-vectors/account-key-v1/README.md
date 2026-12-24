# Proof of an account's signing key (account-key-v1)

For the programs that join a device to an account: Connected Devices, SubcFed and the Rust library.
A joining device gets its account's signing key in the reply and believes everything that key signs
from then on. `cases.json` shows how it checks that the key really came from CortexKit, and which
replies it must refuse.

The two accepted replies are exactly what the push service's real routes sent. Each refused reply is
the first accepted one with only the change that its name says.

**The key list is signed by a public test root, which must never be built into a release.** Its id is
`fleet-test-root-1` and its public half is
`b75f0987501925fdea108243c41869549772979c69bc2a37daf310a7f95d1899`. Anybody can sign
with it. It is the root of `../fleet-keys-v1/`, too.

| Member | Meaning |
| --- | --- |
| `trust` | The id and the public half of that test root. |
| `list` | A key list signed by that root, as text, like the envelopes in `../fleet-keys-v1/`. It has an active and a retired `account-key`, and an active `device-record` key. |
| `cases[].account_id` | The account that the device signed in to. |
| `cases[].reply` | HTTP status, headers and the body's text exactly as sent. |
| `cases[].expected` | `accept`, or `account_key_unproven` with a `reason` in words. The reason explains the sample; a program shows its own text. |

## What a device checks, in this order

The service adds `account_key_certificate` only when the request has the header `CK-Account-Key: 1`.

1. The certificate has exactly `document`, `key_id` and `signature`. In the verified key list, `key_id`
   names a key with the purpose `account-key` and the state `active`. A retired key doesn't count for a
   joining.
2. If that key isn't in the list, or is retired there, the device asks `rdv.cortexkit.io` for the
   newest list once and tries again. In these samples `list` already is the newest one.
3. The signature, before the document is parsed: Ed25519 over
   `UTF-8("ck-account-key/v1") || 0x00 || SHA-256(UTF-8(document))`, with the digest as 32 raw bytes.
4. The document is canonical JSON (RFC 8785) with exactly `account_id`, `format`, `key_id` and
   `public_key`. `format` is `ck-account-key/v1`, `account_id` is the account of the sign-in and of
   the device token, and `key_id` and `public_key` are those of `account_signing_key` in the same reply.

If a check fails, or the certificate is missing, the device keeps nothing of the reply: not the token,
not the key and not the device list.

In "false account key in the reply and in the document", everything fits together except the signature.
A program that forgets to check the signature accepts that reply.

## Recording them again

From `workers/rendezvous`, on the build server:

```sh
UPDATE_ACCOUNT_KEY_SAMPLES=1 bunx --no-install vitest run --config test/held-merge.config.mjs \
  --max-workers=1 --no-isolate test/enroll-flow.integration.ts
```

The clock, the random values and all keys are fixed, so this gives the same bytes. Without the variable,
the same test compares the files with what the routes send now, and checks every verdict with a reader
of its own (`test/account-key-verifier.ts`). Each test key's private half is the SHA-256 of
`CortexKit example only: <purpose>/<key id>` (`scripts/fleet-key-fixtures.mjs`).
