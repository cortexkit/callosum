# Module secret set-aside v1

These are requests and replies from the Claustrum daemon's real module-secret
route handler. In each recording the caller is `callosum`, attested as acting
for itself rather than relaying another caller. Each case lists its exchanges
in order as `steps`, with `request`
and `reply` in each step. Setup uses synthetic values in a test vault, and a
test stand-in answers the operator question. The quarantined case pins its list
timestamps so the recordings are reproducible.

To regenerate these files and the module-secret wire contract fixture:

```sh
CK_EMIT_MODULE_SECRET_WIRE=1 cargo test --locked -p claustrum-daemon --lib \
  --features credentials-core/test-support module_secret_wire_fixture_and_refusal_table_are_exact
```
