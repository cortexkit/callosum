# A computer whose data was copied

`device-copy.json` pins, in order, what the service answers to two and more computers with one device key and one token
that name their copy in `CK-Device-Copy`. `by` says which computer asks, and `token` whether it has the device's current
token or an older one (absent on a sign-in, which has none). `reply.body` is the exact text of a refusal and null for a
success. `ends_connection_of` names the computer whose open control connection ends with that request, with the close
code and reason. The normal worker test compares the real replies with this file byte for byte.

Regenerate from `workers/rendezvous` with:

```sh
UPDATE_DEVICE_COPY=1 bun x vitest run test/device-copy.test.ts --max-workers=1 --no-isolate
```

SHA-256 of `device-copy.json`:
`262f9b3a6617b13024a010779ab8b9d1de3d8b8491a9275def4ffde8c49c0871`.

## The contract (docs/rendezvous.md)

**A computer whose data was copied.** Migration Assistant, a cloned virtual machine or a copied home folder bring
everything along, also the device key and the token. So two computers can be one device of the account, and they end
each other's connection again and again (`4002 superseded`). CortexKit notices on the new computer that the data was
copied and asks the person. After "This computer replaces the old one" the old one must hear it when it is on again.
For that, a computer says which copy it is with an optional header:

`CK-Device-Copy: v1 <copy, 32 lowercase hex> <counts_since_ms>`

`copy` differs between the two computers. `counts_since_ms` is the time of the person's answer on that computer, or `0`
where nobody was ever asked: decimal digits without a sign or leading zeros, at most 15. The service can't check
either value. The header is read on `GET /v1/ws`, on both steps of the
[token renewal](device-token-renewal-contract.md), on `POST /v1/device/enroll/challenge`, `POST /v1/device/enroll` and
`POST /v1/device/pair/challenge`, and nowhere else: `POST /v1/device/pair` ignores it. Without it, or if it can't be
read, everything is as if it didn't exist.

- **The copy with the greatest `counts_since_ms` counts.** The account keeps it with its number and the time at which
  it took over, and nothing before the first number above 0. A time ahead of the service's clock counts as the present.
- **A copy takes over only after it has proven the device key:** with the `hello`, a renewal or a finished sign-in.
  The other copy's connection ends with `4001 revoked`. That code doesn't say why, so a client asks for a renewal
  challenge before it tells the person anything.
- **Another copy with a smaller number is refused:** 401 on the upgrade and on both renewal steps, with
  `{"error":"device_removed","replaced_by":{"at_ms":"<decimal string>","same_key":true}}`, also when its token is out of
  date by then. A sign-in is 409 with `{"error":"device_replaced","replaced_by":{…}}` and the same members, before
  anything changes. With the same number, or `0` on both sides, nothing is decided.
- The device, its token and its place in the registry stay as they are: they belong to the computer that counts.
  Once the device is removed from the account, nothing about its copies is kept, and either computer may sign in.

This helps the honest case only. Both computers have the same keys, so the old one can still do harm on purpose, or
without the header.

