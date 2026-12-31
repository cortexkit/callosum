# Computer approval on an existing computer (v1)

All accounts, names, devices, and keys are synthetic. Do not use any key for
anything other than a test.

- The runtime test generates `ops.json`, which gives the management requests
  and their replies. For the inventory cases only, `reply` shows the fields
  introduced by this version. The phone requests carry the statement bundle as
  a JSON string, not an array.
- `control.json` records two signed notices from the account service contract
  and their client acknowledgements. Each `frame` is the exact JSON text on
  the wire. The two example server frames have different sequence baselines.

The runtime tests `computer_approval_vectors_match_handlers` and
`computer_added_vectors_authenticate_and_get_receipts_without_a_statement_fetch`
check these files through the same receipt and inventory code used in the
service. To record the management examples, run the former test with
`RECORD_COMPUTER_APPROVAL_VECTORS` set to the absolute output path. Use a new
version if the samples change after publication.

Run `sha256sum -c SHA256SUMS` from this directory to verify the recorded files.
