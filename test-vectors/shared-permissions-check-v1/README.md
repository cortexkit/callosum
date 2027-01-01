# Whether a question about keeping this computer's work is open

`cases.json` has the replies of `callosum.shared_permissions_use {"check":true}`, with and
without `account` (Connected Devices 0.1.22 and later). `ck callosum use-shared-permissions
[--account <id>] --check` prints the same reply as one line. The check asks nothing and
changes nothing.

Each `state` comes three times: without an id, with the id of the account that this computer
is about to join or is in, and with the id of another account.

| `state` | What the reply means |
| --- | --- |
| `signed_out_before_a_join` | With the id of the account to join: a yes now lets the work come along. |
| `in_an_account_with_the_work_of_another` | The question is open, with this account's id or without an id. |
| `in_an_account_after_the_yes` | Without an id, `true` is **another** question: this computer waits for the others, and the person could go on without them. With an id, nothing is open. |
| `in_an_account_with_its_own_work` | Nothing is open. |

So a program that only wants to know about the work of a former account names the account.
Connected Devices 0.1.14 to 0.1.21 answered `false` to every id while signed in.

The test in `crates/fed-runtime/src/fleet_carrier/removed_tests.rs` compares the file with
what the program says, and writes it if `WRITE_SHARED_PERMISSIONS_CHECK_VECTORS` is set.
`SHA256SUMS` has the checksums of both files.
