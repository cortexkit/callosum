# Cutting a Callosum release

1. Set `CALLOSUM_REQUIRES_CORE` in the Release workflow to the oldest supported
   public core daemon version (`MAJOR.MINOR.PATCH`). The workflow refuses to
   run while it is empty.
2. For every version after 0.1.0, set `version` under `[workspace.package]` in the
   root `Cargo.toml`. All crates that `ck-callosum` is made of take it from there;
   `cortexkit-fed-core` and `cortexkit-fed-client` keep versions of their own. Then
   write what changed for the people who use Callosum in
   `.cortexkit/release-notes/v<version>.md`, as a few Markdown lines. It has to be
   part of the release commit. The release's title and first sentence come from
   `docs/module/callosum.md`, whose public address must answer before step 4.
3. Land the release commit on `master` and wait for its push CI to pass the
   native tests on all five targets and on macOS 15, including the Linux x64 two-daemon loopback
   tests. Run `scripts/e2e-remote.sh` on the same commit. Its suite
   `update_from_public` signs a computer in and pairs a phone with the last public
   version, and then starts this version over the same store and settings.
4. Start the Release workflow by hand on `master` (a `workflow_dispatch` run). It
   requires the commit to be on `origin/master` with these test results, builds and
   signs the packages, and keeps them as the run's artifact `release-assets`. It
   publishes nothing. Install and try exactly these packages.
5. Start it again with `rehearse_publishing`. That does with these packages what the
   tag will do, up to a draft release that only maintainers see, and deletes the draft.
   Do it before the packages are tried: a fault found here needs a new commit, and so
   new packages.
6. Tag that commit `v<version>`, matching the version of the crate `fed-module` (for
   example, `v0.1.0`), and push the tag. The tag builds nothing: it checks the
   packages of that run once more and publishes them. If the commit has more than one
   finished run, name the tested one in the message of an annotated tag, on a line of
   its own: `Tested-Run: <run id>`. If a draft is left after verification
   fails, investigate the failure before rerunning; do not publish it by hand.

The workflow builds only `ck-callosum` on native runners for macOS ARM64, Linux
x64 and ARM64, and Windows x64 and ARM64. It checks that
test features and debug information are absent and that the archived binary
reports the expected version and commit prefix. The build remaps compiler
source paths off the build machine, and the release rejects any archive whose
binary still contains a user home, CI or checkout path. On macOS the shared step
`macos-module-app` packs the program into `Connected Devices.app`, signs it with a
Developer ID Application signature, hardened runtime and the identifier
`io.cortexkit.callosum`, and has Apple notarize it. A separate job then starts the
finished app on macOS 15, the oldest macOS that CortexKit supports. The release
stops if it doesn't start.

Windows builds link the C runtime statically, and the release rejects Visual C++ runtime DLL imports.

The macOS ZIP contains only the app, with the notices inside it. Each of the
others contains exactly two files at its root: the executable and
`THIRD-PARTY-NOTICES.md`. The release workflow generates the notices for each
target from the production Cargo dependencies and the Rust standard library.
Use `licenses/components.json` and its accompanying license texts for
shipped components that do not come from Cargo dependencies or the toolchain.
The workflow checks the notices in the finished ZIP against a fresh copy
before checksumming it.

Each ZIP has a separate SHA-256 checksum file. `release-manifest.json` tells
`ck setup` the minimum core daemon version and the commit prefix that
`--version` must print; setup refuses a download that prints another one. It also
names the database with the migration that a program has to know to open it, from
`scripts/release/stores.json`. When that number rises, `ck upgrade` copies the database
before the update, and `ck upgrade --undo` puts the copy back. A new migration needs its
version there unless `HARMLESS` in `crates/fed-store/src/store/migrations.rs` names it; a
test checks that. The archive of each of the five systems must be present and verified.
The workflow publishes the draft only after downloading and comparing every uploaded asset and rechecking that the
tag still points at the built commit.
