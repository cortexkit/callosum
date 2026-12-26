# Remote providers, version 1.4

[`remote-providers-v1`](../remote-providers-v1/README.md) stays as it is. This version adds
one optional member and one refusal of `callosum.remote_providers_read`, so that a reader can
tell "offers nothing" from "nobody knows yet". `callosum.remote_providers_watch` sends the
same objects.

| Case | What it shows |
| --- | --- |
| `modules-not-known` | `modules_known: false`: this computer doesn't know which modules the other one offers. The other one never sent its list, the stored list wasn't accepted, or its modules couldn't be registered here. `modules` can be empty or incomplete |
| `modules-known-again` | The list is there. `modules_known` is left out, and `version` is higher |
| `not-ready` | Right after a start, until the stored list of each paired computer was looked for, or for 30 seconds at most. Ask again soon |

A missing `modules_known` means that `modules` is what the computer offers here, also if it's
empty. Don't store or decide anything from an entry with `modules_known: false`.

The production code makes `cases.json`; the unit test `remote_providers_vectors` compares it.
Names, fingerprints and box ids are synthetic.
