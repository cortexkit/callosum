# Config consent v8.1: restarts, hidden values, edits and settings files

`cases.json` shows what Approvals receives for settings changes other than the
simplest one. The v8.0 folder has only cards whose `apply` part names no module.
Published folders are unchanged. All names, paths, keys and settings are
synthetic.

## What a person would see

- `module_restart`: `/limit` of `example-module` changes from 1 to 4, and the
  module restarts to use it.
- `module_setting_waits_for_core_restart`: the same change, but the new value
  waits until the core service next restarts; approving restarts nothing.
- `core_service_port`: `port` in the core service's own settings file changes
  from 4100 to 4200. The row shows only that member and says so in `reason`.
  There is no setting row, no affected module and no mention of a restart.
- `credential_reference`: `/credential` of `example-module` changes, and both
  the old and the new value are marked as hidden.
- `two_settings_edited`: `/limit` and `/second_limit` of `example-module` change
  in one step, for example from a terminal.
- `project_file_written`: `/limit` of `example-module` changes from 5 to 8 for
  one project, and CortexKit writes it to that project's settings file.
- `workspace_file_accepted`: someone added a settings file to a workspace, and
  approving accepts it as it is. No setting changes, so there is no setting row.
- `project_file_removed`: someone deleted a project's settings file, and
  approving accepts that it's gone. No setting changes here either.
- `project_file_moved`: a project has two folders on this computer, and someone
  moved its settings file from one to the other. The two rows differ in
  `operation` and `folder`.
- `safety_level_locked`: the safety level becomes `locked`, which changes two
  settings of the core service. The plan doesn't say which level it was before.
- `unreadable_settings_replaced`: `/routine_actions` of the core service
  changes. Its settings file can't be read, so the change replaces the file.

## Reading a case

`card.consent_request_params` is the `consent.request` filing. Connected Devices
makes `binding.correlation` and `dedup_key` at random for each card; both are
fixed here. The v8.0 samples leave `dedup_key` out. `daemon_request` is the
`consent/v1` request the filing was made from. `local_statement` is the
`ck-config-consent-local/v1` statement that approves the card, and `answer` has
its exact signed bytes and signature. The public key that checks the signature
is in `local_registered_key`.

A module restart and a wait for the core service use the same members of
`apply.modules[]`. They differ in `transition` (`module_restart` or
`daemon_restart`), `waits_for_daemon_restart` and `explanation`, and in the
`apply` value of the setting row. A change to the core service's own file is
different: `apply.modules` is empty, `apply.review` is
`{"supervisor_reconcile": true}`, and the change is a `policy_changes` row of
kind `subc_jsonc`. The daemon puts the whole file on both sides of its plan
(see `daemon_request`); Connected Devices leaves only the members that differ on
the card, in their original nesting. A member that is on one side only was added
or removed. After such a change is approved, the daemon reports
`restart_required` to whoever applied it and keeps the old port until someone
restarts it. The card doesn't say so.

A hidden value is `{"kind": "redacted", "digest": "sha256:…", "redacted": true}`.
The digest covers the vault reference, such as `{"vault_ref": "…"}`, not the
secret itself. Comparing the two digests shows whether the reference changed. A
secret typed directly into a credential setting never gets a card: the daemon
refuses the file with `value_invalid`.

The members `files`, `safety_level` and `replaces_unreadable_settings` are sent
only to an Approvals that provides `config-plan-files/v1`, as in these samples.
Without it, the daemon's own members are in `other_sections.apply_plan`. In
`files`, the operation `removed` is the daemon's `adopt` with a null
`candidate_digest`. The core service's own settings have the module id `daemon`.

## Where the daemon requests come from

The requests are derived from the daemon's source and published samples at
commit `b9fcb3943eef576b8e056fb661d8e46a548131b5` of the `subconscious`
repository, not recorded from a running daemon.

- The common part is `plan_get_view.plan` in
  `vectors/config-settings-v1/settings-card-open.json`, the daemon's own sample
  of a changed settings file. A test rebuilds that plan and gets the published
  digest. The cases then rename its module from `demo` to `example-module` and
  mark the module's approved settings as active.
- The two module cases change the setting's apply kind. The transition and its
  wording come from `crates/subc-daemon/src/config_gate/apply.rs`.
- `core_service_port` follows `daemon_review` in
  `crates/subc-daemon/src/config_gate/runtime.rs`.
- `two_settings_edited` adds a second setting row and the `edit_plan` member of
  `vectors/config-settings-v1/plan-edit.json`. That member says which settings
  file the daemon writes; the card leaves it out because the rows show the change.
- The four cases with a settings file of a workspace or project follow two
  samples in `vectors/config-settings-v1/`:
  `project-plan-edit-project-remove.json` (a written file) and
  `project-plan-capture.json` (an accepted file). For a deleted file,
  `ProjectFileApproval` in
  `crates/subc-daemon/src/config_store/records/project_files.rs` gives the null
  digest. `crates/subc-daemon/src/config_gate/capture_plan.rs` adds one entry for
  each changed file, which gives the moved file its two entries.
- `safety_level_locked` follows
  `vectors/config-settings-v1/plan-level-stamped.json`, with four of the six
  core service settings already at their new values.
- `unreadable_settings_replaced` adds `replaces_invalid_layer` as in
  `crates/subc-daemon/src/config_gate/mod.rs`. Its sentence is the one in
  `vectors/config-settings-v1/show.file-error.reply.json`.
- `credential_reference` follows `recorded_leaf` in
  `crates/subc-daemon/src/config_gate/review.rs` and `RecordedValue` in
  `crates/subc-config/src/records.rs`.

As in the daemon's samples, `sha256:aaaa…` stands for digests that depend on the
computer that made the plan.

## Regeneration

The test sends each request through the production handler, which files the card
and accepts the signed answer. To regenerate `cases.json` and `SHA256SUMS` from
the repository root, use a writable, untracked output directory:

```sh
CONFIG_CONSENT_VECTOR_OUTPUT_DIR="$PWD/vector-output" cargo test --locked -p fed-module --lib config_consent::tests::restart_and_hidden_config_consent_vectors_match_production -- --exact
```
