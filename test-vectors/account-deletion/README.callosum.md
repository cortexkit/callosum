# Callosum coverage

`README.md`, `SHA256SUMS`, `account.json` and `rendezvous.json` are byte-for-byte
copies from the `account-deletion-vectors-v1` Git tag in `cortexkit-cloud`. The upstream
manifest and README also name catalog and runner samples not vendored here.

The fed-client tests use the completed sign-in, person and device deletion
routes, rendezvous enrollment and renewal refusals, and signed control notices
and receipt. The machine (computer) routes and inbox, account link, organization
and usage cases are included as context; this library does not own those calls.
