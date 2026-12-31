# Add-computer service recordings for an approving computer

These are excerpts of the CortexKit account service's `whole-way.json` and
`rendezvous.json` recordings at cortexkit-cloud commit `1dde61cc`, which includes
the cancellation run using a computer's signing key. Both services ran with
synthetic test accounts. The README in the source recording bundle identifies
all names, keys, addresses and accounts as invented. The retained connecting
IPs are all in documentation ranges. `Pine Lake` is a fixture location label.

- `whole-way.json` keeps the approving-computer routes from the same-network
  run and the run taken back by a computer during the wait. Their approval and
  cancellation transcripts and signatures were made by the real services and
  test devices. Exchange messages remain opaque; the exchange fixture used
  different keys from those of the new computer in the service recordings.
- `rendezvous.json` keeps the approving-computer routes from the push service
  using a stand-in for the account service. Its fake approval transcripts are
  not signable. Its incomplete cancel challenge is omitted in favor of the
  real cancel challenge in `whole-way.json`. Two deliberately malformed
  message requests are reference refusals only; the typed client cannot send
  them. `cf-connecting-ip` is supplied by the recording's edge, not the client.

The excerpts omit the new computer's routes and statement or companion-device
routes. Requests with recorded JSON objects are matched as JSON; explicit
retries must also preserve the original request bytes. A test rig supplies its
own Date when the recording has none.
