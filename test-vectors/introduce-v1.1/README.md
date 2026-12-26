# Introductions between computers, version 1.1

[`introduce-v1`](../introduce-v1/README.md) with one change: the `question` of
`permission_set_with_computers` says that phones can confirm things here, too, and not
only desktops. Requests, replies and frames are the same. The question is text for
people; no program goes by it.

A computer introduces two of its paired computers to each other (fed-wire §3.12).
The production code of Connected Devices makes both files. Keys, machine ids, ids,
times and names are synthetic. In every sample "studio" is paired with "server"
and "laptop".

## `frames.json`

`frames` lists the frames that travel on the ordinary session between two
computers when both hellos list `feature`. `header` is the exact JSON text of the
frame's header; none of these frames has a body. A sender writes the members in
the order shown. A receiver accepts any order.

- `valid: true`: every frame type, every `state` and every `reason`.
- `valid: false`: headers that a receiver has to refuse as a protocol violation.

## `operations.json`

Each case has the `request` of a local caller and the `reply`, or the `notice` of a
watch. `question` is the text that the person confirms. A refused request has
`code`, `message` and maybe `detail` in `reply`. Match on `code` and on the words in
`detail`, never on `message`.

### What the page of paired computers shows

These are replies of `callosum.devices_read` on studio. `callosum.devices_watch`
sends the same objects. `left`, `right` and `on` are fingerprints of rows in
`devices`. The order of `left` and `right` means nothing.

| Case | `missing_links` |
| --- | --- |
| `missing_link_not_paired` | server and laptop say that they aren't paired with each other, and no introduction runs. Offer `callosum.introduce` |
| `missing_link_waiting_for_connection` | Both are off. `on` names one of them |
| `missing_link_waiting_for_person` | The person has to answer server's question |
| `missing_link_waiting_for_person_without_a_way_to_ask` | The same entry. Server can't ask anybody at the moment and asks when a device connects |
| `missing_link_waiting_for_account` | Server hasn't got laptop in its account's device list yet |
| `missing_link_waiting_for_update` | Server is connected, but its version doesn't know introductions |
| `missing_link_refused_<reason>` | Server refused, one case for each `reason`. A person can start again with `callosum.introduce` |
| `no_missing_link` | They're paired with each other, so the member is missing |

`introduced_by` is the reply on server after the introduction: laptop's row names
studio. The member names only the computer whose introduction made this pairing.
Never follow it from computer to computer: after an unpairing and a new pairing two
computers can name each other.

### Asking for an introduction, and allowing it

| Case | What it shows |
| --- | --- |
| `introduce` | The person confirmed. The pair is `waiting`; the rest comes with `callosum.devices_watch` |
| `introduce_declined` | The person said no, and nothing changed |
| `introduce_not_paired` | One of the two isn't a computer that is paired here |
| `introduce_bad_request` | The params are malformed |
| `permission_set_with_computers` | `computer: true` lets server add other computers here |
| `permission_set_leaves_computers_unchanged` | Without `computer` that permission stays as it was, and nobody is asked |
| `computer_that_may_add_computers` | `remote_pairing.confirm_classes` of server then contains `computer` |
| `pairing_watch_code_also_pairs` | While the code is on the screen, `also_pairs` names the computers with which the new one is paired as well |
| `pairing_watch_peer_confirmed_also_pairs` | The same after the other side has confirmed |

## Regenerate

From the repository root, on a writable output path:

```sh
mkdir -p vector-generation
INTRODUCE_VECTOR_OUTPUT_DIR="$PWD/vector-generation" cargo test --locked -p fed-module --lib introduce_vectors_match_production
```

Without the variable the test compares its output with the published files. For a
new version, copy the output to a new directory, write `SHA256SUMS`, and update the
pins in `test-vectors/scan-vendored-ids.py`.
