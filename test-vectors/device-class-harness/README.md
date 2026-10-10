# Device-class harness vectors

When callosum opens a local route for a call from a paired device, the route's
bind identity carries a harness string naming the device's operator-declared
class. The daemon attests the principal (`reserved:callosum`). Callosum
supplies the harness:

```
fed-<class>:<fingerprint>
```

- `class` is `phone`, `sim` or `mac`, as the operator declared at pairing (or by
  the one-time `roster set-class` backfill). A device with no declared class is
  stamped `unknown`. The harness is never empty or absent.
- `fingerprint` is the fed-wire §4 fingerprint of the device's 32-byte X25519
  static key: lowercase hex of the first 16 bytes of its SHA-256, 32 characters.

Modules that grant user authority to phones, such as answering asks or consent
cards, require principal `reserved:callosum` and a harness starting with the
exact prefix `fed-phone:`. They refuse everything else: `fed-sim:`, `fed-mac:`,
`fed-unknown:`, and no harness at all.

`harness.jsonl` holds one row per class for a fixed test key that belongs to no
real device: `class` (`null` for an undeclared class), `public_key_hex` and the
exact `harness`. The rows are printed by callosum's production builder
(`print_generated_device_class_harness_vectors` in
`crates/fed-module/src/runtime.rs`, an ignored test), and
`device_class_harness_vectors_match_the_production_builder` fails if the
committed file and the builder ever differ.
