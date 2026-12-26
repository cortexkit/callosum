# Device replacement and removal (`device-replaces`), pre-tag samples from the account service

Pre-tag means: recorded before the release tag of the feature is cut, so it may
still change before release. `replaced_by` goes live not before 28 December 2026.

These files are recorded by the **account service** (`cortexkit-cloud`),
copied byte for byte from its pre-tag `device-replaces` recordings:

- `device-replaces.json`: 14 requests with their replies (`name`, `request` with
  `method`, `path`, `headers` and string `body`, and `reply` with `status`,
  `headers` and string `body`). Nine of them are `PUT /v1/device/replaces`
  requests with their replies, and five are `401 device_removed` replies on the
  two renewal routes.
- `SHA256SUMS`: the account service's own checksum file, unchanged. It covers
  `device-replaces.json`; check it with `shasum -a 256 -c SHA256SUMS` in this
  folder (or `sha256sum -c SHA256SUMS` on Linux).

`replaced_by` on `401 device_removed` is pre-tag here and goes **live not before
28 December 2026**. The two renewal routes are
`POST /v1/device/token/renew/challenge` and `POST /v1/device/token/renew`. Their
`device_removed` object may carry `"replaced_by": {"name": "Studio", "at_ms": "1798286400000"}`
(`at_ms` is a decimal string; `name` can be missing). Only a computer's last token
gets `replaced_by`; an older token and a computer that was merely removed get
`device_removed` without it.

## What is used in this repository now

Only the five `device_removed` replies of the two renewal routes, with and
without `replaced_by`, are replayed here — through the production reply parser
and a real renewal engine in
`crates/fed-runtime/src/rdv_renew.rs` (`device_replaces_pretag_removal_replies_replay_through_production`).

**The requests of `PUT /v1/device/replaces` belong to the new computer's side of
replacement** (the later "Connected Devices on the new computer" work, which
calls `PUT /v1/device/replaces` to say "I take that computer's place" and removes
the old computer, and is not built here). They are **left unused** by this
repository's tests now: none of those PUT requests is sent or replayed,
and nothing here implements the new-computer side. Their `at_ms` values
(`1800000000000` for Studio, `1800003600000` for Spare) still explain the times
inside the `replaced_by` members of the recorded renewal replies.

`test-vectors/scan-vendored-ids.py` pins the SHA-256 of all three files in this
folder (`device-replaces.json`, `SHA256SUMS` and this `README.md`). Because these
are copies from another repository, edit none of them here; replace a copy only
from a newer recording from the account service and update its pins.
