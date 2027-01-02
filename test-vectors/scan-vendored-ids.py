#!/usr/bin/env python3
"""Scan every vendored corpus for module ids that are not on the allowlist.

See docs/development.md for the companion procedure to compare vendored files
with the producer's current corpora. This script checks the copies in this
repository and checks that its own discovery methods can detect a retired ID.

WHAT IT REFUSES, and why each refusal exists:

  * an id in a vendored corpus that is not on the allowlist. An ALLOWLIST
    rather than a denylist of retired names: a denylist passes for any name
    nobody thought to add, so it fails open on precisely the next rename --
    the event that motivates the check.

  * an EMPTY allowlist. Evaluating against one fails every id at once, which
    is maximum noise at the moment of least information; the reader concludes
    the check is broken and disables it, and they are usually right. The check
    has to distinguish "I could not establish the ground truth" from "the
    ground truth says everything is wrong", because the reader cannot.

  * a scan that found NOTHING to inspect. A decoder that silently matches
    nothing reports exactly what a clean corpus reports.

  * a sweep that MISSES an id the walk found. The two sets come from
    deliberately different discovery mechanisms:
        walk  -- tokens matched by a three-segment JWS shape, payload decoded
        sweep -- every base64-looking segment, no token shape at all
    Both derived from one pattern would be a duplicate wearing the costume of
    a cross-check: whatever that pattern missed would be missing from both, so
    the numbers would agree while both were wrong. The sweep assumes strictly
    less, so it must find every id the walk finds; it may find more. Measured,
    the pair diverges where it matters -- an unsigned token (`alg: none`) has
    an empty signature segment, so the walk reports 0 for one and the sweep
    reports 1.

  * a SELF-TEST failure. Before reading any verdict the script plants a
    synthetic carrier of a retired id in both shapes and requires each
    mechanism to find its own. A control that can fail for reasons unrelated
    to what it measures is not a weaker control; it is a second thing that can
    mislead, sitting in the position of maximum trust.

The self-test tokens use REALISTIC segment lengths on purpose. A minimal token
whose header and signature are a few characters long does not match a
token-shaped pattern, so the control fails for its own reasons while looking
like a scanner defect.

Usage:
    python3 test-vectors/scan-vendored-ids.py            # scan, exit 1 on any refusal
    python3 test-vectors/scan-vendored-ids.py --verbose  # also print per-file counts
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys

# Live fleet module ids. A checked-in LITERAL rather than a runtime query:
# asking a running daemon would make the result depend on the machine running
# the scan -- a module not yet deployed, or deliberately disabled, reads as "not
# live" and fails a corpus that is correct -- and CI has no daemon to ask.
#
# The cost of a wrong literal is bounded and self-announcing: the next time the
# producing repository regenerates its signed vectors and this repository
# re-copies them, the scan fails naming the id it did not recognise. That is the
# same event that would update this list, so a stale literal cannot sit unnoticed
# across a rename.
ALLOWED_MODULE_IDS = {
    "claustrum",
    # Pairing vectors show the Spending Tracker's automatic switch.
    "astrocyte",
    # Pairing vectors show Backup and Restore's automatic join switch.
    "engram",
    # Pairing vectors show the switch for hub sign-up and status reads.
    "ckbus",
    # Pairing vectors show the switch for reading progress when the hub moves.
    "entorhinal",
    "insula",
    # Live locally and exercised by this repository's own wire vectors.
    "aft",
    # Provider route binds name Connected Devices as the principal and scope owner.
    "callosum",
    # Remote-provider inventory samples name this live computer module.
    "occipital",
    "prefrontal",
    "alfonso-core",  # Legacy corpora only; excluded from share-v2 below.
    # Synthetic placeholder used by the producer's bounds and malformed vectors.
    # It deliberately tracks nothing real and must not be renamed with the fleet.
    "fixture-module",
}

# Ids appearing in vectors authored by this repository, which stand for a module
# in a test scenario rather than naming a deployed one.
#
# Kept separate from the fleet allowlist because they must NOT be renamed when a
# real fleet module is renamed. Folding the two lists together would also hide a
# missed rename: a corpus containing only these ids would satisfy the
# found-something check while never exercising a live id, so the scan below
# counts live ids separately and refuses that case.
# Membership here is a claim that no live module answers to the name. Verify it
# against the running fleet before adding one: a live id filed here is invisible
# to a rename, which is the failure this scan exists to catch.
#
# This is the one error the scan cannot detect. Every other defect shows up as a
# refusal, but a live id misfiled here just keeps passing -- nothing observes the
# difference between "correctly synthetic" and "live and wrongly excused". The
# check is a human one, made when an entry is added, and there is no mutation
# that would turn it red.
SYNTHETIC_SCENARIO_IDS = {
    "quota",
    "legacy",
    "boundary",
    "shared",
    "mod:alpha",
    # Daemon-supervised test provider for the provider-route-binds-v1 samples.
    "route-sample-probe",
    # Cingulate's config-plan-v1 samples (vendored); their README states
    # every module and project name in them is invented.
    "example-module",
    # Invented module in SUBC's catalog restart samples.
    "sample-reader",
}

# Ids known to have been retired. Used ONLY by the self-test, to prove each
# mechanism can see a planted carrier. The scan proper compares against the
# allowlist, so an id absent from both lists is still refused.
KNOWN_RETIRED_IDS = ("cortexkit-credentials", "ck-quota")

VECTOR_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(VECTOR_ROOT)

# Files copied byte-for-byte from another repository, plus release vectors
# generated here for downstream consumers, with the SHA-256 each must match.
#
# Most files under test-vectors/ are written here: derived vectors, our own
# signing keys and generator scripts. This table lists the copies and explicitly
# published local vectors so the scan notices byte drift at either boundary.
#
# A recorded digest is the only check available to the repository holding a
# copy. The repository that writes a file can regenerate it and compare bytes;
# we only have the file. Without a pinned digest, the source could regenerate its
# file while our tests keep passing against bytes it no longer publishes, and the
# mismatch would surface later as an apparent protocol disagreement.
#
# The paired-devices, peer-keys, peer-keys-watch, computer-pairing-ops,
# device-approval-ops and push-submit release vectors come from production code
# and are pinned for downstream consumers. Their comparison tests remain
# authoritative; update these digests from the generated bytes, not from a
# downstream copy. Other outgoing files, such as rdv-wire/device-record-key.json
# and signing-key.json, are outside these pinned release sets and remain unlisted.
#
# The renewal vectors and device name exchanges are copied from cortexkit-cloud,
# which serves the device-token renewal and device name routes.
VENDORED_FILES: dict[str, dict[str, str]] = {
    **{
        f"test-vectors/computer-add-ops-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated computer-add operation samples)",
            "source_path": (
                "crates/fed-runtime/src/runtime/computer_add/tests.rs"
                if name in ("cases.json", "rows.json")
                else f"test-vectors/computer-add-ops-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "90c128570307f491ef16a83309da1babc335acbd67dd92ef55bbf726e6ecf8f2",
            "SHA256SUMS": "94b9f0d6fb8b482c74a05bfaf3291e062d07f0f17a107069388f543296f233ea",
            "cases.json": "8881ab8e50a208b82efbfb1d2a20705813ff4923c3d0e82af708affd920ddef0",
            "rows.json": "5fba93eea32047a0800693a3a4b89c0d72d0104f9469416aaf979e232760c177",
        }.items()
    },
    **{
        f"test-vectors/add-computer-service-v1/{name}": {
            "sha256": sha256,
            "source_repo": (
                "cortexkit-cloud@1dde61cc (approving-computer recording excerpts)"
                if name.endswith(".json") else "callosum"
            ),
            "source_path": (
                f"recording bundle: {name}" if name.endswith(".json")
                else f"test-vectors/add-computer-service-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "ead22da9d01b95a794edad145960a87ab6a8bcb6c94bed44c7c4b74ec746d7b5",
            "SHA256SUMS": "f464a468ab84240abe1f7447e2c38b8e951247ab3002c526ba6e283ed7a43a81",
            "rendezvous.json": "1538d8ff8f99241d714c2b40917970fa6565a258ce4031b133b8e8e1225466c8",
            "whole-way.json": "3d400101789d4f54b8a232d6e7dc39dccca55b0b421534b9d2afb4f43bfbbc5e",
        }.items()
    },
    **{
        f"test-vectors/add-computer-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated add-computer-v1 samples)",
            "source_path": (
                "crates/add-computer/src/exchange_samples_tests.rs"
                if name == "cases.json"
                else f"test-vectors/add-computer-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "aaf467c9cac2f86d248553f549307f4a0a0b1561eafa493514322f02a5426be0",
            "SHA256SUMS": "fe2f7187eee9668daa107511cd5dc6243bde572632c4cb00cd8470ddb51529be",
            "cases.json": "8238790d17334473ff002e98561e13a5b83b657e37ecfb035d7141567d2032c3",
        }.items()
    },
    **{
        f"test-vectors/own-alfonso-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated own-alfonso-v1 samples)",
            "source_path": {
                "companion.json": "crates/fed-runtime/src/runtime/companion.rs",
                "devices.json": "crates/fed-runtime/src/devices_read.rs",
                "pairing.json": "crates/fed-runtime/src/runtime/remote_pair/kept_yes_tests.rs",
            }.get(name, f"test-vectors/own-alfonso-v1/{name}"),
        }
        for name, sha256 in {
            "README.md": "593bcd876cafa374761791a5f1cffb1afe07900587f146d8451cb490c4e5b7e9",
            "SHA256SUMS": "b7a5232376e26d57afb71b050ce479676593d0766905d9bb44e52c3adeb295b3",
            "companion.json": "2fad87727dbcdfbb2bed03a894c9a55690f5c3f242ffb7dc15adeffa9a33e18d",
            "devices.json": "9b3b1f2cee610c8ed16638348d2de3f3486320ba1d877618752d9cfbea1aca8e",
            "pairing.json": "93509a2adf95c8eb563f8c8995feaaeeb55346372d89b14ee39c21b3bb13b13e",
        }.items()
    },
    **{
        f"test-vectors/key-book-own-removal-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated key-book-own-removal-v1 samples)",
            "source_path": (
                "crates/fed-runtime/src/fleet_carrier/removed_tests.rs"
                if name == "cases.json"
                else f"test-vectors/key-book-own-removal-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "442f301f3ce0bcc53a846c4449df23b781c0f3a2dcdafea25b581ba3b1d547d6",
            "SHA256SUMS": "c9217a5c2afd83351244011851e8a75c7e6cbc9d487fa5f8573b86ee81e21659",
            "cases.json": "49a19f19fd1090a4548c8f99f12a417042ceb724759594c617b5863785c0c4cc",
        }.items()
    },
    **{
        f"test-vectors/shared-permissions-check-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated shared-permissions-check-v1 samples)",
            "source_path": (
                "crates/fed-runtime/src/fleet_carrier/removed_tests.rs"
                if name == "cases.json"
                else f"test-vectors/shared-permissions-check-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "3d54775c675e2f1762aabed439215d949986e17979a402f836ad964ae0db92e5",
            "SHA256SUMS": "de1959c73be2a96b9902f7d8e8891597c3ba3c22b872a4964980dca6422a860d",
            "cases.json": "ecb263151ad1879d289dfb4b14844886144079c3549d6117af31ae11bd6eaf1e",
        }.items()
    },
    **{
        f"test-vectors/computer-update-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated computer-update-v1 samples)",
            "source_path": (
                "crates/fed-runtime/src/computer_update_tests.rs"
                if name == "cases.json"
                else f"test-vectors/computer-update-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "1489fc52fdb441f6b95fd5212208387f9086eba64692a2194fd415bae9765b8e",
            "SHA256SUMS": "0ff5e92d775d8c34e2ccaae9b52cb35673c5b345acaf92d276a4b7c9b4a33d86",
            "cases.json": "b0761877ee79b1d095f0afdd9f65a70081aa2a3cf8b5959b74da2ff5a4795f4a",
        }.items()
    },
    **{
        f"test-vectors/computer-read-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated computer-read-v1 samples)",
            "source_path": (
                "crates/fed-runtime/src/computer_read_tests.rs"
                if name == "cases.json"
                else f"test-vectors/computer-read-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "bd8c9e243f92f274f133ba94c08257fb0c7dfc602d57d7f017f4978f723cce9a",
            "SHA256SUMS": "a6bf787c74d61e981f2b3e072741defc4394e4dbe091e4e003e5506697c959de",
            "cases.json": "72c1419c3ccf392683444ab8b2ab0414a26dd747489a86ea6a0d07b951415fb4",
        }.items()
    },
    **{
        f"test-vectors/catching-up-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated catching-up-v1 samples)",
            "source_path": (
                "crates/fed-runtime/src/runtime/device_reads_tests.rs"
                if name == "cases.json"
                else f"test-vectors/catching-up-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "9f37534381364812356115aa18a7b6c5be6ace9f134813dc6808a6ed74946351",
            "SHA256SUMS": "f13a969cad6b6360180c0a0ab5fc0a3aed264bb56bad889df2bed3660c982d07",
            "cases.json": "e2574c8367c5863d017e0fa126d66f6dfd2cd2a9e3e556da2ce14baf5d163451",
        }.items()
    },
    **{
        f"test-vectors/own-app-state-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated own-app-state-v1 samples)",
            "source_path": (
                "crates/fed-runtime/src/devices_read.rs"
                if name == "cases.json"
                else f"test-vectors/own-app-state-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "711fb11f06e925f3f3e1a688a49b5a6ccb022ac7e697051fae59737c670b383c",
            "SHA256SUMS": "569defb450492e73297bd5ba6bfe45eec9dcfa661e3f0b84cbc5daf821a0ac13",
            "cases.json": "3612cda402ab78a6434aba34b4f23af40f58970cf9df540bc8daecbb87ccee75",
        }.items()
    },
    **{
        f"test-vectors/computer-approval-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (synthetic computer approval vectors)",
            "source_path": f"test-vectors/computer-approval-v1/{name}",
        }
        for name, sha256 in {
            "README.md": "74bf8875a0c72e949994f56331037671fb3a366cb784d7f634bfe3316fa9791f",
            "SHA256SUMS": "fb650f9c9ffa54e500c9db914cacee9cfd421186b6dbf9035b58097664efd276",
            "control.json": "e4cacbb2622f88b8fdd1fee4e9fba7de4a9ab75bce6d33f7dbe3be04d1ff0ca2",
            "ops.json": "884cc455f31410b26e0721956f1a1d0d81626bd1007094d9b87d201427088944",
        }.items()
    },
    **{
        f"test-vectors/computer-link-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (synthetic computer-link-v1 signer sample)",
            "source_path": f"test-vectors/computer-link-v1/{name}",
        }
        for name, sha256 in {
            "README.md": "b1e12762de80001ca174f898432670ef4e541dab41c735c50255c9e7868f84f3",
            "SHA256SUMS": "bf269378a6efcf342a343840a007a23d1d16bbe2ef1569fbd36d993dec1c3708",
            "cases.json": "bba1c7796e36346bf9be6c579b8df49dfa2cfd5fd104db5970bac36c8e7610fe",
        }.items()
    },
    **{
        f"crates/fed-runtime/tests/fixtures/computer-link-v1/{name}": {
            "sha256": sha256,
            "source_repo": "CortexKit-scratch/shared-cloud" if name == "samples.json" else "callosum",
            "source_path": (
                "shared-cloud/computer-link-v1/samples.json"
                if name == "samples.json"
                else f"crates/fed-runtime/tests/fixtures/computer-link-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "fc6fd508aabf570a3f4826af21dee76f20fd40a9917e6c80feb6d34f515749d7",
            "SHA256SUMS": "674ea95b3ea1d9375c371dc525d3e7c1a15b26bfa43c0e2256b36036dda9ec27",
            "samples.json": "4fa489bc469ece12a1150ea090c81d31c6a2068517a503fdb2de913549e5bfac",
        }.items()
    },
    **{
        f"test-vectors/account-devices-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated account-devices-v1 samples)",
            "source_path": (
                "crates/fed-module/src/account_devices_vectors_tests.rs"
                if name == "cases.json"
                else f"test-vectors/account-devices-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "9abd7da30c3dc37faa7a73f0d9d5b474a9b6e3d9cbe0b31f8daa5c0c3ca57001",
            "SHA256SUMS": "bf1dc5fee227f7fa5a5e9e396a06c99efc599638234728bd9a228b4b506a0502",
            "cases.json": "3ee3558fa2f6f578db7ae5ded051643357591ee6e0e0b121ce4cf15ce6ef25f4",
        }.items()
    },
    **{
        f"test-vectors/replacement-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated replacement-v1 samples)",
            "source_path": (
                f"test-vectors/replacement-v1/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-module/src/replacement_vectors_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "40e0642cdcea59ce01bab9211d5cac2d3bc637a3ba4569e5bc662f99074a4c6e",
            "SHA256SUMS": "d7f8175e4846be2c100fcd3940192ce264eb2be94779fadf2ee8989c7aee2655",
            "cases.json": "0b3170707e8260fad733fd76d0fdb2d4164c47703e2b5473ed349d8362331af9",
        }.items()
    },
    **{
        f"test-vectors/device-replaces-v1/{name}": {
            "sha256": sha256,
            "source_repo": (
                "callosum (provenance README for account service samples)"
                if name == "README.md"
                else "cortexkit-cloud (account service, tag device-replaces-v1)"
            ),
            "source_path": f"test-vectors/device-replaces-v1/{name}",
        }
        for name, sha256 in {
            "README.md": "55ccd21c3ef0f6a3493a86f46abb71ed3601fdf2efd2f6ce248a1b89dcd2056d",
            "SHA256SUMS": "a11509311850db347e52a5d9790d83b4184e3320f0a6497cc5f9278e5c86316f",
            "device-replaces.json": "a5764fc9018ed31ae2f6b8732969e0d5728966915e5bc5f03f78e751834137cd",
        }.items()
    },
    **{
        f"test-vectors/device-copy-v1/{name}": {
            "sha256": sha256,
            "source_repo": "cortexkit-cloud (account service, tag device-copy-v1)",
            "source_path": f"test-vectors/device-copy-v1/{name}",
        }
        for name, sha256 in {
            "README.md": "38adfe01e20a80830b3a81960fecb6bf2dbeb47e5c0a73a2f7c687852528612a",
            "SHA256SUMS": "970ccd561b249dfee0727e1efb7616f980be20594db3d2e6bd5721bc081800da",
            "device-copy.json": "262f9b3a6617b13024a010779ab8b9d1de3d8b8491a9275def4ffde8c49c0871",
        }.items()
    },
    **{
        f"test-vectors/join-copy-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (join copy command samples)",
            "source_path": f"test-vectors/join-copy-v1/{name}",
        }
        for name, sha256 in {
            "README.md": "1b694db44927d278d047e63d7cf8965abcd13626e698c134836178f5a7d31698",
            "SHA256SUMS": "a001450519c8bf93976cff23792e92ded416dda076bde1bcbb01b22d2b6de6c9",
            "cases.json": "435d273236afabcd8933aba8c51f0d36d7276a8353d79942f383ad8c0175e5e4",
        }.items()
    },
    **{
        f"test-vectors/returned-computer-card-v2/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated returned-computer-card-v2 vectors)",
            "source_path": (
                f"test-vectors/returned-computer-card-v2/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-runtime/src/fleet_carrier/returned_card_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "a0393cfa83066eed9b00755a4e2a30c6d667a6d0c6fa1afa807fda5ef5a8f814",
            "SHA256SUMS": "529e7a6da4a3e23258bfb00905fb595ad3deabb2a72efb6c1288b59f8f0a050e",
            "cases.json": "2d41ea7e23de77471e7abb2cf7f15247ff979d928c6e886c2ee99af1d70060d3",
        }.items()
    },
    **{
        f"test-vectors/restore-status-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated restore-status-v1 vectors)",
            "source_path": (
                f"test-vectors/restore-status-v1/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-runtime/src/runtime/catalog_device_class_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "4d1c482dd17c506c3c2658d848e773dfb0f0101631ab698ed973797e4bd8fa02",
            "SHA256SUMS": "583e8ff4ddc5b70549453abb41dccd772c9828e83387d6d3368638f27e649437",
            "cases.json": "b22e099086db5c9fc7a9f74f04fe9cae11e48b57be0cee81877c535a7d6937af",
        }.items()
    },
    **{
        f"test-vectors/consent-requester-callosum-v1/{name}": {
            "sha256": sha256,
            "source_repo": "cingulate (Approvals, tag consent-requester-callosum-v1)",
            "source_path": f"test-vectors/consent-requester-callosum-v1/{name}",
        }
        for name, sha256 in {
            "README.md": "4263e0c609009d49e60115a51acfaf12007fa585af08c40da89f370ac84a923c",
            "SHA256SUMS": "3d949269347a9389b91b334f29a68846556c36d431c8d57f5e530399fdcf3f91",
            "filing.json": "0b985719b753626fb5f85c0faf28d128e06536a3060b45d8641142c24b38942b",
            "no.json": "625391f7196e645674a1afe9f7ebce60222e8de0e8c08bbd7e71caad8e1fce6b",
            "refused.json": "15d723a83a4c48edd4cdcc0293b968195fb05b6d7f28dcdc73096b0c500832ac",
            "withdrawn.json": "27ca71e612cfb06c4c333d33d85c35f91a48c6ecc20598381aa35dbf3d05d936",
            "yes.json": "78715843d42e424bb12a02d47972f157eedfd2ab95d7767a2d6196a59f97b752",
        }.items()
    },
    **{
        f"test-vectors/android-approval-key-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated android-approval-key-v1 vectors)",
            "source_path": (
                f"test-vectors/android-approval-key-v1/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-runtime/src/consent_key_android_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "3f940ff2f4f6dbaafd89d4caeb99e5105260d87db0f27a01a1331fab9c4ea03a",
            "SHA256SUMS": "9076b988a6cbe686b4a7863ec0e849fc8cc07955d27a74979a0506098fe5f6bb",
            "cases.json": "953b9cc20deea4073ee6b74e2af2cfc0a3934208e18b3725a2ba176cf097cb2f",
        }.items()
    },
    **{
        f"test-vectors/android-proof-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated android-proof-v1 vectors)",
            "source_path": (
                f"test-vectors/android-proof-v1/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-runtime/src/runtime/android_proof_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "b5004711a845aa7095719a827db8749217212e17b70516fa7026c3c7a2153ade",
            "SHA256SUMS": "ce4f7ad677ae19a40dc2773786cef628df1dd8435a23e114b3d241484e428983",
            "devices-rows.json": "c419fce91ce26172d5394195481f4446213add804ceffc1bdcb3e38f3040b0c5",
            "frames.json": "184821dccb4acf957cb5ce1f3a5a054688b4cb09dad29e32f76414404109ca0d",
            "own-proof-read.json": "3eb63e83033743848088309f0c574ba7c8c67dc98090be435b552c407b02d94c",
        }.items()
    },
    **{
        f"test-vectors/android-proof-v1.1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated android-proof-v1.1 vectors)",
            "source_path": (
                f"test-vectors/android-proof-v1.1/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-runtime/src/runtime/android_proof_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "74e423fa6dcee1c644c36109f9542b2807f44ebd607b2add95380f28017ec068",
            "SHA256SUMS": "f4224b6b3c4e997e4398127f4e37081fd7dd0524cb4b2f505ea67983097fe94c",
            "own-proof-read.json": "09ee21c7e8fddea5e8c5103c0d5c04cfafec6c727a935dc57cfca99d3c8fec36",
        }.items()
    },
    **{
        f"test-vectors/android-proof-v1.2/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated android-proof-v1.2 vectors)",
            "source_path": (
                f"test-vectors/android-proof-v1.2/{name}"
                if name in ("README.md", "SHA256SUMS")
                else "crates/fed-runtime/src/runtime/android_proof_tests.rs"
            ),
        }
        for name, sha256 in {
            "README.md": "470a2795a8194073cc4062ae325b13b9e00f60992ad1193fffcf2d9ea4880e10",
            "SHA256SUMS": "ff63a4c054792ac59be8f1ad68aad2106de53ee325d977cc87953eee64d7c07d",
            "own-proof-read.json": "fbe4741e309cb339f9b3a200eabe84ce65bd70c1400c2b7db2aedad711e50c67",
        }.items()
    },
    **{
        f"test-vectors/android-key-attestation-v1/{name}": {
            "sha256": digest,
            "source_repo": (
                "callosum (android-key-attestation-v1 vectors)"
                if name in ("README.md", "SHA256SUMS")
                else "android/keyattestation (a933713)"
            ),
            "source_path": (
                f"test-vectors/android-key-attestation-v1/{name}"
                if name in ("README.md", "SHA256SUMS")
                else name.replace("chains/", "testdata/", 1)
            ),
        }
        for name, digest in {
            "SHA256SUMS": "a288e41772644ae83d475455193f35ad5ce0a38e174baad3aae7bbdd13fed744",
            "LICENSE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
            "README.md": "f5e7851f49ad9977a58ca0f1d70970b145a5d1e43921d8424b322cf9c4af8ac2",
            "chains/akita/sdk34/SB_RSA_NONE.json": "335f1da0b64bba2125b334d04069bfab52bcb8bfa37aa702db0132bb8c0294dc",
            "chains/akita/sdk34/SB_RSA_NONE.pem": "6f91be6f1a3e3cbf173812888b0ad6d28dad3ba02df7f644b8653d409ad824a6",
            "chains/akita/sdk34/TEE_EC_NONE.json": "f07de8201fa0a87c9ea490a525986eb1adc0c4bdd532052f80f1b694a1c54a94",
            "chains/akita/sdk34/TEE_EC_NONE.pem": "9de2ca8e1cefe445d614c799b6d79babb044910ab4bdd0dd124fdf9d99cf8ff5",
            "chains/akita/sdk34/TEE_RSA_BASE+IMEI.json": "3235f8634723394956a01edb550e496fedbbc7f19a0bd96bb1faa909305bbeb4",
            "chains/akita/sdk34/TEE_RSA_BASE+IMEI.pem": "42117a40759139dec10a7aae3b60ac5e40455d78c92fc788b3a54b784dba3331",
            "chains/akita/sdk34/TEE_RSA_NONE.json": "a667e5f8bc9051da9b79f609e0b6c52b7a30e6c10529f0f72028a225044dcc9c",
            "chains/akita/sdk34/TEE_RSA_NONE.pem": "e68a3d9e5f30eb398daae383cd21c7e061535034df1abb266d0b05491b477171",
            "chains/akita/sdk34/TEE_RSA_NONE_USERAUTH.json": "401e9ed55593684297fd5ddfbe4902d3d0ec6e23d6ab38ab0a58584b5af7d54b",
            "chains/akita/sdk34/TEE_RSA_NONE_USERAUTH.pem": "b408ada2683e3bbaffd199d063f675ad6a36e9ee43112b20dc870c3f2af85200",
            "chains/allow_while_on_body.pem": "932100175fb4ef082063ec3bf9b02fb66571a6deab9deefbfb8fc66bb79daa44",
            "chains/blueline/sdk28/SB_RSA_NONE.json": "a2c2c675d07759a26dc5cffe2a7c569591edccee071a24c9c47c39bd7f61d3d0",
            "chains/blueline/sdk28/SB_RSA_NONE.pem": "8287049b40e6698feb8050d95f2fa6effbeb60aae26b06f9cca320d3b8bc7939",
            "chains/blueline/sdk28/SB_RSA_NONE_USERAUTH.json": "91d4395ac8703b191e6ded4a289c3722c8fe6aac031e0ed1990ba6fd18e1afbd",
            "chains/blueline/sdk28/SB_RSA_NONE_USERAUTH.pem": "268dade1456f2cf8f8b7ed1df1284d300f0f4972dee049153005b5a45c13f130",
            "chains/blueline/sdk28/TEE_EC_NONE.json": "81b4beffa9387f0094163cf60bcf7409892b0c7465646145248f6d904a2c655e",
            "chains/blueline/sdk28/TEE_EC_NONE.pem": "3f37e6a91eaa0fc581bfa16e853407fb2d810a9b03ce84884726737a6e899a3f",
            "chains/blueline/sdk28/TEE_RSA_BASE+IMEI.json": "e6e63b747c2ab7134d5aae78826d39db02d0bbaa5c72907a28a61ff6b8173ff2",
            "chains/blueline/sdk28/TEE_RSA_BASE+IMEI.pem": "582fbcfc623e1479da28a5aa3b581e0083258f31ea65e95e42746d0440c05d95",
            "chains/blueline/sdk28/TEE_RSA_NONE.json": "4d29caa2ffc13e233d471f833d8d0951f2f7183d3c19e2c3d6566bc2a71950b1",
            "chains/blueline/sdk28/TEE_RSA_NONE.pem": "4836e5fbb10dfc18a8df679794634abe7efcd45ecc6dc017382e16317bcdc1a3",
            "chains/caiman/sdk36/SB_EC_RKP.json": "3747ae3e892cf348ed3508c64150712c3df8b248525e7e556da8897776ba8b3c",
            "chains/caiman/sdk36/SB_EC_RKP.pem": "10f5cfd3259272de52a300a0b01e0ae26b8b1f16b859c2fda1e68336e41220d2",
            "chains/caiman/sdk36/TEE_EC_RKP.json": "e57a296d341c74a37ec51c96a0cbd08748172c21b355c4023b3f4ccdd3b6f2cb",
            "chains/caiman/sdk36/TEE_EC_RKP.pem": "6194cd75cea7bb635d898be13cb72880771f7192f90fa9507279c95c86a395ec",
            "chains/frankel/sdk37/TEE_EC_2026.json": "ef9af73800fa04ae977161f87dbe35bc1ec7318673eb4a798b311dc3d570766d",
            "chains/frankel/sdk37/TEE_EC_2026.pem": "70493c767e72fb5725a045071164aeb93425bcff2b4003ce534a7530e1488708",
            "chains/invalid/malformed_rot_device_locked.pem": "24e848f2f6e0800fbc3cf4aba1a8d8353bb2180377a2b45ac97354d0991c8975",
            "chains/invalid/negative_certificates_issued.pem": "ba99c5cf5b6a949526d8d4444293ac5ad80c8874f1a762dfac2b2da44acea4ca",
            "chains/invalid/out_of_bounds_certificates_issued.pem": "3a24e478320dc82c47408e5498afb098a23bab263ff4675109dc34d9dcfb2c37",
            "chains/invalid/tags_not_in_ascending_order.pem": "1c197efacf1e0ca712ca5bf6d697930a5b9fb05ac7744053afcb8522890a16a3",
            "chains/marlin/sdk29/TEE_EC_NONE.json": "b5095bf622a91883c47444072e060e3c54e4982ceb9b8d0c3dc4c9a02ccb93ef",
            "chains/marlin/sdk29/TEE_EC_NONE.pem": "231bd6d0d7fdd1b5fa58f8fb1d2f465977ec93b6f78ef173a0a615c9cf0c49dc",
            "chains/marlin/sdk29/TEE_RSA_NONE.json": "e9a458f4ae1f8124f02e2bb9ec885d2d1db2f2ad11a87ed3e4d9348cb7a55c02",
            "chains/marlin/sdk29/TEE_RSA_NONE.pem": "b72d9b3a2713d5ef6d844da7dd04aa7ccd2a114e5bbbf5b4c8e0bc8122825975",
            "chains/p256_sha384_intermediate.pem": "4c631e06fcb39c0d34d92ff7e2b83dd5386f762fb0bed59fc3c3851a6707dab8",
            "chains/sony-xperia10-iii/sdk33/TEE_EC.json": "2c5a581958a9f1adbaed572793e89058bb5eba41c25ed4a588d0171febbd9f2d",
            "chains/sony-xperia10-iii/sdk33/TEE_EC.pem": "1409326a4f1c7d1da760beefedd3757e73ad2cef9c48746d5d69fe67e8819f58",
            "chains/tegu/sdk36/SB_EC_2026_ROOT.json": "121099611577e38bb85a6de3ee9d9dc96e0b641d3884690f892f87fa01dc1700",
            "chains/tegu/sdk36/SB_EC_2026_ROOT.pem": "8aefd4c50eb6b7de6ab16695a7a09eeb700ac126a92a3a05266fbb22c41c5a3d",
            "chains/tegu/sdk36/TEE_EC_2026_ROOT.json": "57decfd8f3561c7d8c0f059e6fa9e1e09b519db278b6c6ec025d7f063fd6dd55",
            "chains/tegu/sdk36/TEE_EC_2026_ROOT.pem": "a24573979cf2f031cb0f7a68169c4975a327493122bad2e1283991f3bb33cff6",
            "chains/tegu/sdk37/TEE_MAX_USAGE_COUNT.json": "35e27afa809a90a62350d2c3ac2a5f486f03e4eb02351edbd06f9fe2b17470fd",
            "chains/tegu/sdk37/TEE_MAX_USAGE_COUNT.pem": "9ab96f6a39862879681a098b622265a2c709207f201e52053c685bc1ee9325a0",
            "chains/tegu/sdk37/TEE_TRUSTED_CONF.json": "8897951b5a3524a6dd7cfbf8945ef355236eef3ae50b997f7a327d28a8705c07",
            "chains/tegu/sdk37/TEE_TRUSTED_CONF.pem": "1ca07a7661c63570475d08910903ba406d9673bb0e38780e00aa61cd3a5a269f",
            "chains/tokay/sdk37/TEE_MLDSA_FACTORY.json": "4cb78852d288e784606fe844375938eb736d5bbed37f7ff58540e631b186baee",
            "chains/tokay/sdk37/TEE_MLDSA_FACTORY.pem": "6d8579dd3a0bad3cee89b3c312a31275654116f644f856235fb8255774ae796d",
            "chains/tokay/sdk37/TEE_MLDSA_RKP.json": "164fcb9ec20ab933f17467518bba34aa22022b1298d23db62a5c117fe3fa6a78",
            "chains/tokay/sdk37/TEE_MLDSA_RKP.pem": "b0dd61d791d94c8bc50225abdbb6d068c7339e3bf020cb7fcdcdee13b7522d76",
            "chains/walleye/sdk27/TEE_EC_NONE.json": "8aeb49c3d6b6b8871a6f70706e173b8c258051f26bf98338d3b222d5575799be",
            "chains/walleye/sdk27/TEE_EC_NONE.pem": "b1648bd6aa54ebb6031600b08dffd6b8bc42297159812d7b0f66148ef293d60a",
        }.items()
    },
    "test-vectors/catalog-state-v1/catalog-list.running.reply.json": {
        "sha256": "5d671e615e3b9a41074e4ac65db06b728f317f0318f62ea6cfbdba45a8597f01",
        "source_repo": "subconscious (cbb95ed5)",
        "source_path": "vectors/catalog-state-v1/catalog-list.running.reply.json",
    },
    "test-vectors/catalog-state-v1/catalog-list.accepting.reply.json": {
        "sha256": "e26660e4aaf4a76e9d8fd79bd49b11f6a5c285d27e1d03038c2f8278ecedef92",
        "source_repo": "subconscious (cbb95ed5)",
        "source_path": "vectors/catalog-state-v1/catalog-list.accepting.reply.json",
    },
    "test-vectors/catalog-state-v1/catalog-list.warming.reply.json": {
        "sha256": "eae3f6cf353846b02d6f024d8ece16222ad0f2d4f4f0e050406548a388f8fec1",
        "source_repo": "subconscious (cbb95ed5)",
        "source_path": "vectors/catalog-state-v1/catalog-list.warming.reply.json",
    },
    "test-vectors/catalog-state-v1/catalog-list.replaced.reply.json": {
        "sha256": "0bec9d58690695a324c9e3000d66d0904ebd4181ca5850687abfef17ca7b740b",
        "source_repo": "subconscious (cbb95ed5)",
        "source_path": "vectors/catalog-state-v1/catalog-list.replaced.reply.json",
    },
    "test-vectors/local-caller-outcomes-v2/README.md": {
        "sha256": "ede1ddde3c21356cccc1cad1d6a9e285039a1767914c795f479865955466a595",
        "source_repo": "callosum (local-caller-outcomes-v2 vectors)",
        "source_path": "test-vectors/local-caller-outcomes-v2/README.md",
    },
    "test-vectors/local-caller-outcomes-v2/SHA256SUMS": {
        "sha256": "7a43faa06ef5a78b4a2eda12bb13aae7875e09b46c456bc892efdcfdcf682ab8",
        "source_repo": "callosum (local-caller-outcomes-v2 vectors)",
        "source_path": "test-vectors/local-caller-outcomes-v2/SHA256SUMS",
    },
    "test-vectors/local-caller-outcomes-v2/cases.json": {
        "sha256": "d14c72c61324869d4e87f1fad6b8b0d59b5a4c806d5c3a391341a7ce882be06b",
        "source_repo": "callosum (production-generated local-caller-outcomes-v2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/local_caller_outcomes_tests.rs",
    },
    "test-vectors/provider-route-binds-v1/README.md": {
        "sha256": "9400dcbc467911eb369ae373fcef53ddad2000fa8aa4343525c78fa86fd5554d",
        "source_repo": "callosum (provider-route-binds-v1 vectors)",
        "source_path": "test-vectors/provider-route-binds-v1/README.md",
    },
    "test-vectors/provider-route-binds-v1/SHA256SUMS": {
        "sha256": "05745d40a54ecf762cb38767f5ba174971d6efb80d74bdb2b80de8ea1cbd7f20",
        "source_repo": "callosum (provider-route-binds-v1 vectors)",
        "source_path": "test-vectors/provider-route-binds-v1/SHA256SUMS",
    },
    "test-vectors/provider-route-binds-v1/cases.json": {
        "sha256": "c797d2f48854bc60b3cac80a753d8325e2712b6df9a1c41f3f8e1f6d1b9679da",
        "source_repo": "callosum (daemon-recorded provider-route-binds-v1 vectors)",
        "source_path": "crates/fed-module/tests/it/provider_route_binds.rs",
    },
    "test-vectors/push-submit-v3.3/README.md": {
        "sha256": "193f413997437ca897cb9b59b2b02f1275b7b01488c4ec6d878e2f28d94c1ddc",
        "source_repo": "callosum (push-submit-vectors-v3.3)",
        "source_path": "test-vectors/push-submit-v3.3/README.md",
    },
    "test-vectors/push-submit-v3.3/SHA256SUMS": {
        "sha256": "e2bd838f68460c49284da452e9d89b8b0c8f366d96d85d8e1f5485509a4adee6",
        "source_repo": "callosum (push-submit-vectors-v3.3)",
        "source_path": "test-vectors/push-submit-v3.3/SHA256SUMS",
    },
    "test-vectors/push-submit-v3.3/cases.json": {
        "sha256": "3a587af0fe0e9945754a3e3181f7bfd64b231b0f9d6087206f82c29ef2d8bbfe",
        "source_repo": "callosum (production-generated push-submit-vectors-v3.3)",
        "source_path": "crates/fed-module/src/push_submit.rs",
    },
    "test-vectors/push-submit-v3.5/README.md": {
        "sha256": "dc2ad9160e4bb56cb53a480dce8bb89eeadb4e99bb2e860425bef8585a20ba58",
        "source_repo": "callosum (push-submit-vectors-v3.5)",
        "source_path": "test-vectors/push-submit-v3.5/README.md",
    },
    "test-vectors/push-submit-v3.5/SHA256SUMS": {
        "sha256": "a624e368a86c18b1379fd01c30ab9936e9ec23c2e848ea5fac66aef8ae66b4ca",
        "source_repo": "callosum (push-submit-vectors-v3.5)",
        "source_path": "test-vectors/push-submit-v3.5/SHA256SUMS",
    },
    "test-vectors/push-submit-v3.5/cases.json": {
        "sha256": "7295fb87b14033a8890da4f09c70d54a2f5dfdf057ce595b10bfb94ee67a5758",
        "source_repo": "callosum (production-generated push-submit-vectors-v3.5)",
        "source_path": "crates/fed-module/src/push_submit.rs",
    },
    "test-vectors/fleet-computers-v1/README.md": {
        "sha256": "56e253db07d5e44662d472c46c560507a153e38c258b0ce5d461fce1d9f5d222",
        "source_repo": "callosum (fleet-computers-v1 vectors)",
        "source_path": "test-vectors/fleet-computers-v1/README.md",
    },
    "test-vectors/fleet-computers-v1/SHA256SUMS": {
        "sha256": "e1b76ba31240a5d552b25cd4a89c419f2a00a6c394515c0872ab3e377cf52e4b",
        "source_repo": "callosum (fleet-computers-v1 vectors)",
        "source_path": "test-vectors/fleet-computers-v1/SHA256SUMS",
    },
    "test-vectors/fleet-computers-v1/cases.json": {
        "sha256": "8df379e6501c9b89916f8c6093029bd2d977e751e9415b7c210bed5e1dcf0271",
        "source_repo": "callosum (production-generated fleet-computers-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/service_reads_tests.rs",
    },
    "test-vectors/fleet-record-status-v1/README.md": {
        "sha256": "ec9d33fbfedd33d9e17373ad9493a233f3de7367ba10ec8a527738f46eade460",
        "source_repo": "callosum (fleet-record-status-v1 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1/README.md",
    },
    "test-vectors/fleet-record-status-v1/SHA256SUMS": {
        "sha256": "0767056b1a6df819560d7deb4fa9f4e930d575ea9f219e13ad9f79c669184d6a",
        "source_repo": "callosum (fleet-record-status-v1 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1/SHA256SUMS",
    },
    "test-vectors/fleet-record-status-v1/cases.json": {
        "sha256": "6ac1028547d2ab1c79d2075d3961b1773296f8c793659064955ca008251e0c99",
        "source_repo": "callosum (production-generated fleet-record-status-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/status_vectors_tests.rs",
    },
    "test-vectors/fleet-record-status-v1.1/README.md": {
        "sha256": "eb16b57929f5b04ec44289d87f06e5904b57cb4ee6bc72b85ea34fd72808e8ae",
        "source_repo": "callosum (fleet-record-status-v1.1 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1.1/README.md",
    },
    "test-vectors/fleet-record-status-v1.1/SHA256SUMS": {
        "sha256": "03a56c27c4f70c64a032a2e8f562b8fc26b7875551a199c9ae272ed01956134d",
        "source_repo": "callosum (fleet-record-status-v1.1 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1.1/SHA256SUMS",
    },
    "test-vectors/fleet-record-status-v1.1/cases.json": {
        "sha256": "5f76b8fc6ba380a5d6f6eeec778666b3c9cf9bbc8da6ab499b5af99b1639aee0",
        "source_repo": "callosum (production-generated fleet-record-status-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/status_vectors_tests.rs",
    },
    "test-vectors/fleet-record-status-v1.2/README.md": {
        "sha256": "54aa629da9d8718583a2737b4c2ad3fcf45d7ac7b5afd8eb698a02876f5834cc",
        "source_repo": "callosum (fleet-record-status-v1.2 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1.2/README.md",
    },
    "test-vectors/fleet-record-status-v1.2/SHA256SUMS": {
        "sha256": "47a82632930604ab553afde1043eb2fd04d0eca6dddf43246e17514cb7f0f9e3",
        "source_repo": "callosum (fleet-record-status-v1.2 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1.2/SHA256SUMS",
    },
    "test-vectors/fleet-record-status-v1.2/cases.json": {
        "sha256": "5d5b7dbd34a95e3f7ff4eb2b903b88f473cbafc110cbb1334d8c3243e1b5d305",
        "source_repo": "callosum (production-generated fleet-record-status-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/status_vectors_tests.rs",
    },
    "test-vectors/fleet-record-status-v1.3/README.md": {
        "sha256": "9f2a592c50339efa598252497ed1745a76350beea1ebe2d920ed34b9f5f7f40d",
        "source_repo": "callosum (fleet-record-status-v1.3 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1.3/README.md",
    },
    "test-vectors/fleet-record-status-v1.3/SHA256SUMS": {
        "sha256": "5e0a3e03e44e6914276604f3390b890bf03cd932bef45812cf6e5e12b545ad23",
        "source_repo": "callosum (fleet-record-status-v1.3 vectors)",
        "source_path": "test-vectors/fleet-record-status-v1.3/SHA256SUMS",
    },
    "test-vectors/fleet-record-status-v1.3/cases.json": {
        "sha256": "0e05ddba2512ca32ac834a338b6fb173f5e82743a35786adafb7a23fae1de9a4",
        "source_repo": "callosum (production-generated fleet-record-status-v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/status_vectors_tests.rs",
    },
    "test-vectors/fleet-status-for-guards-v1/README.md": {
        "sha256": "9289f20e5dffb72e8b8c00bd40980a77439788d59e206d7b3141f8f4a41ba71b",
        "source_repo": "callosum (fleet-status-for-guards-v1 vectors)",
        "source_path": "test-vectors/fleet-status-for-guards-v1/README.md",
    },
    "test-vectors/fleet-status-for-guards-v1/SHA256SUMS": {
        "sha256": "691da91b85522adaa7d2d02abd1ac221b3cd2cf5cb6bd275c64f6bba67f7e953",
        "source_repo": "callosum (fleet-status-for-guards-v1 vectors)",
        "source_path": "test-vectors/fleet-status-for-guards-v1/SHA256SUMS",
    },
    "test-vectors/fleet-status-for-guards-v1/cases.json": {
        "sha256": "395d75ba20037224235bc40b8565cca3443194bd4fd37c2808185897c95d0afd",
        "source_repo": "callosum (production-generated fleet-status-for-guards-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/status_vectors_tests.rs",
    },
    "test-vectors/fleet-record-shown-v1/README.md": {
        "sha256": "4e7f067db316bc1370f3b858161d61a5e80ee5bd6d04a6a6d59d555798fbd8d4",
        "source_repo": "callosum (fleet-record-shown-v1 vectors)",
        "source_path": "test-vectors/fleet-record-shown-v1/README.md",
    },
    "test-vectors/fleet-record-shown-v1/SHA256SUMS": {
        "sha256": "d1efb536ccf7a8fa75b65bb1e928c5e556a432cf0aee80cef8f60a1853b1af29",
        "source_repo": "callosum (fleet-record-shown-v1 vectors)",
        "source_path": "test-vectors/fleet-record-shown-v1/SHA256SUMS",
    },
    "test-vectors/fleet-record-shown-v1/cases.json": {
        "sha256": "d1e57ca80d8af09ab03abcf1085f2721e4bc602bb4df770e3264772eb25392e3",
        "source_repo": "callosum (production-generated fleet-record-shown-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/shown_tests.rs",
    },
    "crates/fed-module/tests/fixtures/subc-config-settings-v1-v1.30/README.md": {
        "sha256": "215c7fbe4bf8ab433ed4ba91673181ee10899fba5e1f47f04b6ad428811a9749",
        "source_repo": "callosum (fixture provenance)",
        "source_path": "crates/fed-module/tests/fixtures/subc-config-settings-v1-v1.30/README.md",
    },
    "crates/fed-module/tests/fixtures/subc-config-settings-v1-v1.30/SHA256SUMS": {
        "sha256": "f42cd90bb55ad280e2705c4b48c80879d0dbafd3dc86633657867f670388ac2a",
        "source_repo": "callosum (fixture checksum subset)",
        "source_path": "crates/fed-module/tests/fixtures/subc-config-settings-v1-v1.30/SHA256SUMS",
    },
    **{
        f"crates/fed-module/tests/fixtures/subc-config-settings-v1-v1.30/{name}.json": {
            "sha256": digest,
            "source_repo": "subconscious@552c4f92de59097d8b58b7c9055462443844a188 (config-settings-v1-v1.30)",
            "source_path": f"vectors/config-settings-v1/{name}.json",
        }
        for name, digest in (
            ("fleet-bound-h-fleet-lower-plan", "f4869c7ab5b17a1638edd796399d2f9377268a9d420febc04647a5d8c48a983c"),
            ("fleet-bound-i-fleet-raise-plan", "b125f05cae6809dde69e857d2147a68db554aeda8ad4b68e62b77cf4093a79e3"),
            ("fleet-deliver-applied", "a1e9f7db401cb455893bd5e5cbcbabd09e0dd275866981d2e32146e91b2efc8d"),
            ("fleet-deliver-clear", "c771d11f144e40f8b4930a516df830416f86ff26364b8692851bbad900128e30"),
            ("fleet-deliver-module-missing", "bfa68863da272ac9be867a209731edb05af8becf6cb13f8fe0336b5c1dacb87d"),
            ("fleet-deliver-overridden", "0bbb1aeb080ff8f58c1a99582e6d08662fff36827e1bba3dfce79f3687c6c792"),
            ("fleet-deliver-removed-signer", "40d71292abfce30e3e7fa2b0d0af8d2739dd25a1fc83ba5cc12af60be7d17727"),
            ("fleet-deliver-stale-generation", "c1418f1bded874ae7c13751ecf8d36d8f8d8c7239ff3c02f7bcc3c00850a82e8"),
            ("fleet-deliver-unmarked-subject", "eadda5f0939c483cbb53938a858aba4db734b9bb0b9e5ad88b8fd52301248acb"),
            ("fleet-plan", "c6ed781a4945329627557777bc75e9ffd503ec2da77cd71c890d87ea58960ce0"),
        )
    },
    "test-vectors/fleet-deny-v1/README.md": {
        "sha256": "dfb15fc6d3248ff71c7ef81785c484e70b9ad95c4eb0f06ae718731104ea0a70",
        "source_repo": "callosum (fleet-deny-v1 vectors)",
        "source_path": "test-vectors/fleet-deny-v1/README.md",
    },
    "test-vectors/fleet-deny-v1/SHA256SUMS": {
        "sha256": "c1e17b6f6d33fd5a5791296f38242ae40c26ac919f3747786f72b5476ad0f6b6",
        "source_repo": "callosum (fleet-deny-v1 vectors)",
        "source_path": "test-vectors/fleet-deny-v1/SHA256SUMS",
    },
    "test-vectors/fleet-deny-v1/cases.json": {
        "sha256": "51b7c20284ededfcb5686044c1e9733e154dc888e01d1bd20dd79e8f21bee95a",
        "source_repo": "callosum (production-generated fleet-deny-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/deny_samples_tests.rs",
    },
    "test-vectors/fleet-revoke-sign-v1/README.md": {
        "sha256": "da7228c85a97f67953a2294b480e538e379a49d238eabbd6a824f47378606472",
        "source_repo": "callosum (fleet-revoke-sign-v1 vectors)",
        "source_path": "test-vectors/fleet-revoke-sign-v1/README.md",
    },
    "test-vectors/fleet-revoke-sign-v1/SHA256SUMS": {
        "sha256": "e2c577ee918648f0d39f625168cb4b024bd274e2ad572c8bd7849e7aee65771e",
        "source_repo": "callosum (fleet-revoke-sign-v1 vectors)",
        "source_path": "test-vectors/fleet-revoke-sign-v1/SHA256SUMS",
    },
    "test-vectors/fleet-revoke-sign-v1/cases.json": {
        "sha256": "782068d6ef6a87fb8ad124a3e4e688d0d2c3c356266ce65db7a3fc835318333e",
        "source_repo": "callosum (production-generated fleet-revoke-sign-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/status_vectors_tests.rs",
    },
    "test-vectors/fleet-share-relay-v2/README.md": {
        "sha256": "4f31e0b7acf6df6b58dfa7bd29088311acc30588b673c22e94a72e3f4dac5634",
        "source_repo": "callosum (fleet-share-relay-v2 vectors)",
        "source_path": "test-vectors/fleet-share-relay-v2/README.md",
    },
    "test-vectors/fleet-share-relay-v2/SHA256SUMS": {
        "sha256": "45165b697eb1caa82270887f367d845417db978afa4f05034370c4a246950d09",
        "source_repo": "callosum (fleet-share-relay-v2 vectors)",
        "source_path": "test-vectors/fleet-share-relay-v2/SHA256SUMS",
    },
    "test-vectors/fleet-share-relay-v2/cases.json": {
        "sha256": "abfdcccb9daa1a20320e525316575a03e10dd56fb215498b7f46e70cc488711a",
        "source_repo": "callosum (daemon-recorded fleet-share-relay-v2 vectors)",
        "source_path": "crates/fed-module/tests/it/fleet_share_relay.rs",
    },
    "test-vectors/call-origin-v1/README.md": {
        "sha256": "8d2bc117e78ed96cbfeb3437b64dd5eaba3fef6f766f22b65cadc0b02654af08",
        "source_repo": "callosum (call-origin-v1 vectors)",
        "source_path": "test-vectors/call-origin-v1/README.md",
    },
    "test-vectors/call-origin-v1/SHA256SUMS": {
        "sha256": "527ed7145376414c73add3c20a3d4d6b5d99d30988c2caa7fec6c1eab2783216",
        "source_repo": "callosum (call-origin-v1 vectors)",
        "source_path": "test-vectors/call-origin-v1/SHA256SUMS",
    },
    "test-vectors/call-origin-v1/calls.jsonl": {
        "sha256": "87ff9c767604864cc6bdd7183df320fe4bd9cfa1b5858381790d2351f0ada67b",
        "source_repo": "callosum (production-generated call-origin-v1 vectors)",
        "source_path": "crates/fed-base/src/claims.rs:call_origin_vectors_match_production_builders",
    },
    **{
        f"test-vectors/remote-pairing-batch-v1/{name}": {
            "sha256": digest,
            "source_repo": "callosum (remote-pairing-batch-v1 vectors)",
            "source_path": (
                "crates/fed-core/src/remote_pair_batch_tests.rs"
                if name.endswith(".json")
                else f"test-vectors/remote-pairing-batch-v1/{name}"
            ),
        }
        for name, digest in {
            "README.md": "4fe6ecc1c8b01f8fea15dc88f1a8c286ca6521628b0e0346e9a4830539e71763",
            "SHA256SUMS": "9ac44aaed4441fdf6d67a4ecf915681e62d95762d22cc24032a13a3dfd4e451e",
            "already-paired-01-offered.json": "d2c7475a821751adcbad4f077e0b5ad26027f1ff282437c0eb731deb91439b41",
            "already-paired-02-excluded.json": "9f3d5bb1b74ec0487d744d066528bd2f6d7217bc734bea7249a15b9320719af8",
            "channel-loss-01-pairing.json": "12c3298bb96b3dae4894e6a296afd3f253a50d00f1f44ada2139652564ce8e1d",
            "channel-loss-02-disconnected.json": "2e8344f2a92dfaf0b32fa51aecc2483e96d39aabb02e6f8ceebaa0d7769df595",
            "channel-loss-03-ended.json": "e625de93c25a68d56b5fef418173d59e681ff190b17c4674a87ac63970651813",
            "declined-01-partial.json": "cdfaa6f17a1cd4e49a97b5b5eb0167078e6de0192c36b83c0d85f29b4f20129e",
            "declined-02-not-now.json": "b56892f66a19881c0c16911d07cf1b9fdb9ae9824bdc3a88576d645792a5b4c2",
            "early-grant-01-opened.json": "2c80ddee90120605f2ea74e84c3d4655be1faebd04893fc269a7ebfe862f705b",
            "early-grant-02-ignored.json": "47a3d6161b59cc7fc9a5598f6f12172ff2489393b987668571f71c2e4b1ead92",
            "lost-grant.json": "cb74cff090b6b7f6588baf2f0d357c9036757e19e4e94b54b081c34f00f9d7d8",
            "mismatch-01-opened.json": "8212bb0cd97cf89088d6a5032cd34202ebf784d4c5963478729587415b59864c",
            "mismatch-02-isolated.json": "07acdce0a183b6d5795adc81d2ff524c4894c3ba024be33647356ed3605edbf4",
            "mismatch-03-completed.json": "dde27a18737c4e3e02af6f209dffafccf4f7427c476234d77d05ae8a6e3537ba",
            "not-granted.json": "5eedb8007ad29f45355a08c289717f233c3dae43904609953eec4416fbf25c43",
            "operations.json": "280043d59cf1682f6463f71b198baf2e434f4649696ea490bd9c215e3c193782",
            "prompt-01-confirming.json": "dd03551bf248e26f6e51ef4eb2521f6c231364ffdde2383d5c3ac184e071cb8c",
            "prompt-02-declined.json": "6006ed6606b5be5f4ab7a1d4c3ac0403d132c2acb65a6dd9c41001f648667e8c",
            "registry-01-offered.json": "b56e1dca57f2889cd067f6ea6f73070c2d7672d1095d03625c475fa96d5d2c1d",
            "registry-02-excluded.json": "349d556538ccda734abff829d89ae185759ea7038213f305b6d2ca12282cf11a",
            "relay-01-offered.json": "df4d4fde1e783ce7e1f1e7e2405a47b5b2953c1d0333ba8c8deba4d92f837dd7",
            "relay-02-ready.json": "069ea938635893e1020c21f8e3a6609369925240a726692c4e8121d11e96fff7",
            "relay-03-opened.json": "a7c0ad06cf00568145eed48cbbd8fdc855a07d8f8ba7918637a97e99eb516d7d",
            "relay-04-matched.json": "92d1716cdb7287517e87ebea110ea900827c8e5a60ca29e905715575905a1e59",
            "relay-05-granted.json": "8f946be5c9ec17cd9f7a5dc3555f77dbff3a5e9cf9a1865a480db9d7c5662f05",
            "result-unknown.json": "d5811e917291e7273933573b39d2abc6f8f06cc4f3e54a193a3e6c55c04a7150",
            "wrong-session-01-opened.json": "3fe5ec68587c4da871ff57fdc6894f58aa6b47bc7fdf0534d088934b0d42676f",
            "wrong-session-02-ignored.json": "e721ec6c247b4c0d032afe6ee0e3c3931a3f215923c1b09b8f6851152c64440c",
            "wrong-session-03-stale.json": "bd26a8f49c57ab4c829512f077c5ebea93d8846745f588ee96e2e1d4a7567f2b",
            "wrong-session-04-matched.json": "ca66880bc3d45177fac0fc448bdf1ea5eeb924042c3bf5437deb5c9846ad9cfa",
        }.items()
    },
    "test-vectors/pairing-qr-open-refusals-v1/README.md": {
        "sha256": "2fdaff1492fc2559e2262d635733a9aeff3854a94702c2ec85005ddda0ffaa6e",
        "source_repo": "callosum (production-generated pairing-qr-open-refusals-v1 vectors)",
        "source_path": "test-vectors/pairing-qr-open-refusals-v1/README.md",
    },
    "test-vectors/pairing-qr-open-refusals-v1/SHA256SUMS": {
        "sha256": "a2369790fff92312e3fc26af3c8b13efe5454172efdc1bfae9bd4c63884cef69",
        "source_repo": "callosum (production-generated pairing-qr-open-refusals-v1 vectors)",
        "source_path": "test-vectors/pairing-qr-open-refusals-v1/SHA256SUMS",
    },
    "test-vectors/pairing-qr-open-refusals-v1/cases.json": {
        "sha256": "d8e2910c566b54e635940bd17824abda72d8fafa6e76a10aace9ef2e38fb09e5",
        "source_repo": "callosum (production-generated pairing-qr-open-refusals-v1 vectors)",
        "source_path": "test-vectors/pairing-qr-open-refusals-v1/cases.json",
    },
    "test-vectors/pairing-qr-ops-v1/README.md": {
        "sha256": "0e4f13b6a494696e1abbe9eadb315c5d4d8f68536080d37bad1d3d29de0671a5",
        "source_repo": "callosum (production-generated pairing-qr-ops-v1 vectors)",
        "source_path": "test-vectors/pairing-qr-ops-v1/README.md",
    },
    "test-vectors/pairing-qr-ops-v1/SHA256SUMS": {
        "sha256": "5203573170bd36bbb7031bae915649d423fc8bf1a9ba5b4fec9148af398c2c49",
        "source_repo": "callosum (production-generated pairing-qr-ops-v1 vectors)",
        "source_path": "test-vectors/pairing-qr-ops-v1/SHA256SUMS",
    },
    "test-vectors/pairing-qr-ops-v1/ops.json": {
        "sha256": "31f61bda31f2cdcb9fe4e3b94b8dafd8ea7c74cee46805f21b766db9f9a82664",
        "source_repo": "callosum (production-generated pairing-qr-ops-v1 vectors)",
        "source_path": "test-vectors/pairing-qr-ops-v1/ops.json",
    },
    "test-vectors/pairing-qr-ops-v3/README.md": {
        "sha256": "b35eabfdf6a07e59c66a258b848d1104426e7ef85ba3fa3f8f2f8bab97bb31ca",
        "source_repo": "callosum (production-generated pairing-qr-ops-v3 vectors)",
        "source_path": "test-vectors/pairing-qr-ops-v3/README.md",
    },
    "test-vectors/pairing-qr-ops-v3/SHA256SUMS": {
        "sha256": "055644ddfcc4dd9b8ea1b5fed0d837a09a9794ccf80d86ff3d1bcd68758f4ca4",
        "source_repo": "callosum (production-generated pairing-qr-ops-v3 vectors)",
        "source_path": "test-vectors/pairing-qr-ops-v3/SHA256SUMS",
    },
    "test-vectors/pairing-qr-ops-v3/ops.json": {
        "sha256": "cee3be262206eab81e4aa77736ccf8a9d0172e8ec8d0e6b355d6c759d0d5f361",
        "source_repo": "callosum (production-generated pairing-qr-ops-v3 vectors)",
        "source_path": "test-vectors/pairing-qr-ops-v3/ops.json",
    },
    "test-vectors/pairing-qr-watch-v2/README.md": {
        "sha256": "e436e4e14ab047c3997bcf32f3c69a0fb379f5209963969f5c0168117c5907ec",
        "source_repo": "callosum (production-generated pairing-qr-watch-v2 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v2/README.md",
    },
    "test-vectors/pairing-qr-watch-v2/SHA256SUMS": {
        "sha256": "761d72b2555e3d5f1c333af053182d30674509b05423503721ea0e35e49cd551",
        "source_repo": "callosum (production-generated pairing-qr-watch-v2 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v2/SHA256SUMS",
    },
    "test-vectors/pairing-qr-watch-v2/events.json": {
        "sha256": "5f3f0817ff0ced73d3eaa47b6014a7368c730946d18e736246a11703c34556fc",
        "source_repo": "callosum (production-generated pairing-qr-watch-v2 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v2/events.json",
    },
    "test-vectors/pairing-qr-watch-v4/README.md": {
        "sha256": "22dcbc24d618e45a86c94be64d80f60aca8294cc65f297a7c3f1e2cd7536bb0e",
        "source_repo": "callosum (production-generated pairing-qr-watch-v4 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v4/README.md",
    },
    "test-vectors/pairing-qr-watch-v4/SHA256SUMS": {
        "sha256": "88786afaf2431b5a765e1ec57adf7aee5edb284d26ec36f0786d6b025e6f5b2e",
        "source_repo": "callosum (production-generated pairing-qr-watch-v4 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v4/SHA256SUMS",
    },
    "test-vectors/pairing-qr-watch-v4/confirm.json": {
        "sha256": "06252d9510433c5310c7a34fb1fa9b3b9f80bac7d494b664dea8b760fb1d165d",
        "source_repo": "callosum (production-generated pairing-qr-watch-v4 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v4/confirm.json",
    },
    "test-vectors/pairing-qr-watch-v4/events.json": {
        "sha256": "ba5ef312be6a92fbadbe9e4f1b633cb5a15bf192e82eb3282ded16e09305fa59",
        "source_repo": "callosum (production-generated pairing-qr-watch-v4 vectors)",
        "source_path": "test-vectors/pairing-qr-watch-v4/events.json",
    },
    "test-vectors/fed-pairing-relay-v1/README.md": {
        "sha256": "4ed2ab33f7d98234e5d53557eb9f2db474ef9f50bf40214e7811b59d12e7c9ed",
        "source_repo": "callosum (production-generated fed-pairing-relay-v1 vectors)",
        "source_path": "test-vectors/fed-pairing-relay-v1/README.md",
    },
    "test-vectors/fed-pairing-relay-v1/SHA256SUMS": {
        "sha256": "f2647d9466638789f0cf43f9897fbf3a302265e1b53cb2035e97041161e3ac71",
        "source_repo": "callosum (production-generated fed-pairing-relay-v1 vectors)",
        "source_path": "test-vectors/fed-pairing-relay-v1/SHA256SUMS",
    },
    "test-vectors/fed-pairing-relay-v1/transcripts.json": {
        "sha256": "30ffb6b3bb11172c0f26e8383988780b4a67937882b42dc957d850234dab3425",
        "source_repo": "callosum (production-generated fed-pairing-relay-v1 vectors)",
        "source_path": "test-vectors/fed-pairing-relay-v1/transcripts.json",
    },
    "test-vectors/remote-pairing-ops-v1/README.md": {
        "sha256": "661483549c221f23ccfb0f9f367d9ee4e8013b8802c66fe3f93188b90e1a7314",
        "source_repo": "callosum (production-generated remote-pairing-ops-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-ops-v1/README.md",
    },
    "test-vectors/remote-pairing-ops-v1/SHA256SUMS": {
        "sha256": "02498374cb2775e4da09e5c5482d7c8d9a69dfc58a70316b7346eda304dc9b45",
        "source_repo": "callosum (production-generated remote-pairing-ops-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-ops-v1/SHA256SUMS",
    },
    "test-vectors/remote-pairing-ops-v1/ops.json": {
        "sha256": "e69080fdc8f1e9de679f9e4f897e2f4d56068a7b70eefbf899450cae6eed6a67",
        "source_repo": "callosum (production-generated remote-pairing-ops-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-ops-v1/ops.json",
    },
    "test-vectors/remote-pairing-ops-v3/README.md": {
        "sha256": "1996eae02adddb31d78ce2b8b1c37e930b359cda12d1daf74fa9eb4586627dcd",
        "source_repo": "callosum (remote-pairing-ops-v3 vectors)",
        "source_path": "test-vectors/remote-pairing-ops-v3/README.md",
    },
    "test-vectors/remote-pairing-ops-v3/SHA256SUMS": {
        "sha256": "a7d76df36166e04184c6e1043b21b04f80a3dbeddc215a94c977dada12e912f0",
        "source_repo": "callosum (remote-pairing-ops-v3 vectors)",
        "source_path": "test-vectors/remote-pairing-ops-v3/SHA256SUMS",
    },
    "test-vectors/remote-pairing-ops-v3/ops.json": {
        "sha256": "4acba0b001d5e896051b25e102d1b83cedb4437df70744b573b8130eda7c25a7",
        "source_repo": "callosum (production-generated remote-pairing-ops-v3 vectors)",
        "source_path": "crates/fed-runtime/src/remote_pairing_tests.rs:remote_pairing_ops_vectors_are_built_by_the_handlers",
    },
    "test-vectors/remote-pairing-v1/README.md": {
        "sha256": "24b4ab95b149c7913470c1606fbdc34046350528baade237801135bff784e03b",
        "source_repo": "callosum (remote-pairing-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-v1/README.md",
    },
    "test-vectors/remote-pairing-v1/SHA256SUMS": {
        "sha256": "e53ab4dd96da5ccd7fdd7ed53b31209563867e329364c3b60f6f680bf2ce0cb2",
        "source_repo": "callosum (remote-pairing-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-v1/SHA256SUMS",
    },
    "test-vectors/remote-pairing-v1/cases.json": {
        "sha256": "4965c0cdaa364e84b8c7168ec99e44324c1a3b59d53860f1fd8826a66e7b716c",
        "source_repo": "callosum (production-generated remote-pairing-v1 vectors)",
        "source_path": "crates/fed-core/src/remote_pair_tests.rs",
    },
    "test-vectors/remote-pairing-v1/check.py": {
        "sha256": "1bf6342526271f723612613cfad682e09fe50b41e032fd8ee86e53c5c97a9484",
        "source_repo": "callosum (remote-pairing-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-v1/check.py",
    },
    "test-vectors/remote-pairing-v1/state-machine.json": {
        "sha256": "c2edb112f5b0a0b200160dd7b696ff68d1798f415a3164dc8589913df19f724a",
        "source_repo": "callosum (remote-pairing-v1 vectors)",
        "source_path": "test-vectors/remote-pairing-v1/state-machine.json",
    },
    "test-vectors/remote-pairing-v2/README.md": {
        "sha256": "ab927cc98076c40e1ca8c220c3d8eec1b8e634ec82930ff2083a85f706b57e56",
        "source_repo": "callosum (remote-pairing-v2 vectors)",
        "source_path": "test-vectors/remote-pairing-v2/README.md",
    },
    "test-vectors/remote-pairing-v2/SHA256SUMS": {
        "sha256": "9f9f5218fb824686a89eed6e68873354de22d88a5af02266a20678ab66fcdee6",
        "source_repo": "callosum (remote-pairing-v2 vectors)",
        "source_path": "test-vectors/remote-pairing-v2/SHA256SUMS",
    },
    "test-vectors/remote-pairing-v2/cases.json": {
        "sha256": "81207f44cc93175878a2cd1702c556fae4e3cda39c5130cf9e750e3b33bca3d5",
        "source_repo": "callosum (production-generated remote-pairing-v2 vectors)",
        "source_path": "crates/fed-core/src/remote_pair_tests.rs",
    },
    "test-vectors/device-class-harness/harness-v3.jsonl": {
        "sha256": "326c701830c8879c802c4177ebf2f4a6c2767868943e55faaa1f3886d08de013",
        "source_repo": "callosum (device-class-harness-vectors-v3.0)",
        "source_path": "crates/fed-runtime/src/runtime/tests_01_tests.rs",
    },
    "test-vectors/device-class-harness/SHA256SUMS": {
        "sha256": "6bfc8dbe3b7eb792eb38682e20ed2d76d5c7398014e38a3828e37dbc5b890426",
        "source_repo": "callosum (device-class-harness-vectors-v3.0)",
        "source_path": "test-vectors/device-class-harness/SHA256SUMS",
    },
    "test-vectors/remote-providers-v1/README.md": {
        "sha256": "dc06fc13cbff88f1e9d83de6fbf81f65a9ae66b6a9b102f2fdaf57b4a718f911",
        "source_repo": "callosum (production-generated remote-providers-v1 vectors)",
        "source_path": "test-vectors/remote-providers-v1/README.md",
    },
    "test-vectors/remote-providers-v1/SHA256SUMS": {
        "sha256": "e5d86784621925c80b712f8ff8abb0e474e9d97568cd94336508ce8c289db553",
        "source_repo": "callosum (production-generated remote-providers-v1 vectors)",
        "source_path": "test-vectors/remote-providers-v1/SHA256SUMS",
    },
    "test-vectors/remote-providers-v1/cases.json": {
        "sha256": "a38289224bee4a287c755661f434ed0e49f0d6a8c47c324bc374f7655efe88ba",
        "source_repo": "callosum (production-generated remote-providers-v1 vectors)",
        "source_path": "crates/fed-runtime/src/remote_providers_tests.rs",
    },
    "test-vectors/remote-providers-v1/cases-v1.1.json": {
        "sha256": "c95ed903ca4217be07f8dac0732818c997496979d9dfd7109c95c7a35dd25cd5",
        "source_repo": "callosum (production-generated remote-providers v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/remote_providers_tests.rs",
    },
    "test-vectors/remote-providers-v1/cases-v1.2.json": {
        "sha256": "cbf157bd62baf87dfe8d8e32faa3f2d409e29ae69f3e3fa4fecfde1bfa55b333",
        "source_repo": "callosum (production-generated remote-providers v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/remote_providers_tests.rs",
    },
    "test-vectors/remote-providers-v1/cases-v1.3.json": {
        "sha256": "e86023bae153c0b828fa56e2dcad848ada445a487a43aed4cd9c28556e848071",
        "source_repo": "callosum (production-generated remote-providers v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/remote_providers_tests.rs",
    },
    "test-vectors/remote-providers-v1.4/README.md": {
        "sha256": "99a46725f4aac570c4d93800e12a56f45b570f236d6847c9314d89bf7dae802c",
        "source_repo": "callosum (production-generated remote-providers v1.4 vectors)",
        "source_path": "test-vectors/remote-providers-v1.4/README.md",
    },
    "test-vectors/remote-providers-v1.4/SHA256SUMS": {
        "sha256": "06cb86559d3ef4d13be61d5875411f55d9ed0142836f503413d7db02ed89bd0d",
        "source_repo": "callosum (production-generated remote-providers v1.4 vectors)",
        "source_path": "test-vectors/remote-providers-v1.4/SHA256SUMS",
    },
    "test-vectors/remote-providers-v1.4/cases.json": {
        "sha256": "5d41474ca60418320888a424d09c8a618bbffb26feb777febeac5092f4d50c74",
        "source_repo": "callosum (production-generated remote-providers v1.4 vectors)",
        "source_path": "crates/fed-runtime/src/remote_providers_tests.rs",
    },
    "test-vectors/push-targets/README.md": {
        "sha256": "ae340d842450db4b2de2f15c0d06f187a369ba74e23da105a3c9624ecd1ebfdf",
        "source_repo": "callosum (production-generated push-targets vectors)",
        "source_path": "test-vectors/push-targets/README.md",
    },
    "test-vectors/push-targets/SHA256SUMS": {
        "sha256": "8cf777bba3861a9bb0c4e0074e990e7572e5f099c4b3cc1203347ea246038ecc",
        "source_repo": "callosum (production-generated push-targets vectors)",
        "source_path": "test-vectors/push-targets/SHA256SUMS",
    },
    "test-vectors/push-targets/cases.json": {
        "sha256": "c0aba50ae6d8b1ebf65a7ec6a76964f842a17778880d9566f93b02f5d7825e24",
        "source_repo": "callosum (production-generated push-targets vectors)",
        "source_path": "crates/fed-module/src/push_targets.rs",
    },
    "test-vectors/push-targets/cases-v1.2.json": {
        "sha256": "8aa5e7e637bef2b3371c299c9ff483579d0cd170737dee83165fafa9da91c17b",
        "source_repo": "callosum (production-generated push-targets v1.2 vectors)",
        "source_path": "crates/fed-module/src/push_targets.rs",
    },
    "test-vectors/push-targets-v2/README.md": {
        "sha256": "ba84588fa7f77a9af29acdabb9ef3caa27a3be6a3752cc2164720502e4dc58a1",
        "source_repo": "callosum (push-targets-v2)",
        "source_path": "test-vectors/push-targets-v2/README.md",
    },
    "test-vectors/push-targets-v2/SHA256SUMS": {
        "sha256": "20ac217ea5da233e5c4b9a580f3616bfdae4ee1595c23e68e8b21388c9c523bd",
        "source_repo": "callosum (push-targets-v2)",
        "source_path": "test-vectors/push-targets-v2/SHA256SUMS",
    },
    "test-vectors/push-targets-v2/cases.json": {
        "sha256": "e71205659a4d503b6c62eac7d1a4ce90d16d792a87e89592a44f553a1e9f5955",
        "source_repo": "callosum (production-generated push-targets-v2)",
        "source_path": "crates/fed-module/src/push_targets.rs",
    },
    "test-vectors/push-fcm-v1.1/README.md": {
        "sha256": "12573749e2c46c0676f945f1552a959597d831968de9ecb513457ee848c23889",
        "source_repo": "callosum (push-fcm-v1.1 samples)",
        "source_path": "test-vectors/push-fcm-v1.1/README.md",
    },
    "test-vectors/push-fcm-v1.1/SHA256SUMS": {
        "sha256": "f0985872542dc7f4a7f9d6823dfa51468f56e08df8fafd0febda78799b15f425",
        "source_repo": "callosum (push-fcm-v1.1 samples)",
        "source_path": "test-vectors/push-fcm-v1.1/README.md",
    },
    "test-vectors/push-fcm-v1.1/reader.json": {
        "sha256": "cf72df26cb96b4927f7eea6da82ab69888bf76ff03ff52b1ca279d4f1ded5c60",
        "source_repo": "callosum (push-fcm-v1.1 samples)",
        "source_path": "test-vectors/push-fcm-v1.1/README.md",
    },
    "test-vectors/push-fcm-v1/README.md": {
        "sha256": "b3e162755e0bb79e09c1333f0909aec9dbad5348d9925246ca957d06844e016f",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/push-fcm-v1/SHA256SUMS": {
        "sha256": "b28d1df55a9556a5481bfc1207c38f41dc96277b6a88ce2a80ebfcc19b55c614",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/push-fcm-v1/answers.json": {
        "sha256": "d4cd04ffca1fef6b4ab0c411e3a3334d12a1b5150f5533bcfda00de477ffa0aa",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/push-fcm-v1/generate.py": {
        "sha256": "6fcdc85403ad1b2b780a93bf231230651f7a5f26b86eb69d324bb93e96b37035",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/push-fcm-v1/messages.json": {
        "sha256": "d93b5e9ac7ebc95d62d0f27c5db9b222a1b8374bef86f32b96bb0f82bba7d8ea",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/push-fcm-v1/reader.json": {
        "sha256": "4e234b62e145233d6c2c2789d081c4fbaf12df7fdc10d795a84924a5289ae5fc",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/push-fcm-v1/routes.json": {
        "sha256": "3b5dccb23c7d37719c7099b724b627d2922c05956c67f80f7720f3950c1816f3",
        "source_repo": "callosum (push-fcm-v1 samples)",
        "source_path": "test-vectors/push-fcm-v1/generate.py",
    },
    "test-vectors/devices-local-network-v1/README.md": {
        "sha256": "b6b05001a56652efe15b0a958a7ac6c32bfb67967b7a0ac3ff4c64626d0d2eea",
        "source_repo": "callosum (devices-local-network-v1 vectors)",
        "source_path": "test-vectors/devices-local-network-v1/README.md",
    },
    "test-vectors/devices-local-network-v1/SHA256SUMS": {
        "sha256": "b5f37e5ccf0b2d7031dff3a8620bf6f95d5140d5ec2935e7c64c90f65e69eba4",
        "source_repo": "callosum (devices-local-network-v1 vectors)",
        "source_path": "test-vectors/devices-local-network-v1/SHA256SUMS",
    },
    "test-vectors/devices-local-network-v1/cases.json": {
        "sha256": "d1c729c6f8ae06f6641eba71af6ebffffcbcb8a80b5505305602f391c4fff546",
        "source_repo": "callosum (production-generated devices-local-network-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:devices_local_network_vectors_match_production",
    },
    "test-vectors/devices-local-network-v1.1/README.md": {
        "sha256": "69b4d4e6ffbf1d82acf5d4f36b92eec36923d66f4cd05860547b2176e3f979f0",
        "source_repo": "callosum (devices-local-network-v1.1 vectors)",
        "source_path": "test-vectors/devices-local-network-v1.1/README.md",
    },
    "test-vectors/devices-local-network-v1.1/SHA256SUMS": {
        "sha256": "7be3086873e3f0fb26854db52055811cf2cd34050f6f4d8db19e265f1516368f",
        "source_repo": "callosum (devices-local-network-v1.1 vectors)",
        "source_path": "test-vectors/devices-local-network-v1.1/SHA256SUMS",
    },
    "test-vectors/devices-local-network-v1.1/cases.json": {
        "sha256": "8e2f0f7a8ddf98f35e3882e1f206c82fbe075b013a11f49a73d3b2e1861aeacd",
        "source_repo": "callosum (production-generated devices-local-network-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:devices_local_network_name_vectors_match_production",
    },
    "test-vectors/devices-identity-in-use-v1/README.md": {
        "sha256": "75846887d61f6f29cbfb8203ea98b5ef7c19e064f0fcbf7f428fffb174d86cbc",
        "source_repo": "callosum (devices-identity-in-use-v1 vectors)",
        "source_path": "test-vectors/devices-identity-in-use-v1/README.md",
    },
    "test-vectors/devices-identity-in-use-v1/SHA256SUMS": {
        "sha256": "121c35e1ac853ddd9139a051a50a6816eae423cae8673250b3311b673ba55507",
        "source_repo": "callosum (devices-identity-in-use-v1 vectors)",
        "source_path": "test-vectors/devices-identity-in-use-v1/SHA256SUMS",
    },
    "test-vectors/devices-identity-in-use-v1/cases.json": {
        "sha256": "c38d5a7aeb238f6f90163347bd16da6f9f65ecbc18757023cc352eabe0b13773",
        "source_repo": "callosum (production-generated devices-identity-in-use-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:devices_identity_in_use_vectors_match_production",
    },
    "test-vectors/devices-computer-returned-v1/README.md": {
        "sha256": "f36b7999ab2de2e3553c520bf2043cd32819a4342ff9bb84c4aba962f7a1a0ea",
        "source_repo": "callosum (devices-computer-returned-v1 vectors)",
        "source_path": "test-vectors/devices-computer-returned-v1/README.md",
    },
    "test-vectors/devices-computer-returned-v1/SHA256SUMS": {
        "sha256": "096c1c7197a62729e67ed4075f0506f2f6f59cd9e62ff6be15d96cd5fc4ceb3f",
        "source_repo": "callosum (devices-computer-returned-v1 vectors)",
        "source_path": "test-vectors/devices-computer-returned-v1/SHA256SUMS",
    },
    "test-vectors/devices-computer-returned-v1/cases.json": {
        "sha256": "c14c42e644b619d5c9035b9fd7d3cb7b103321e059f78876d5132bb07b0c5894",
        "source_repo": "callosum (production-generated devices-computer-returned-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:a_computer_that_returned_names_the_ones_to_be_paired_again",
    },
    "test-vectors/app-version-v1/README.md": {
        "sha256": "e72839753d2ecc5c8de9d82768445a7bc3c3da0007053dcd53570d6023237b0a",
        "source_repo": "callosum (app-version-v1 vectors)",
        "source_path": "test-vectors/app-version-v1/README.md",
    },
    "test-vectors/app-version-v1/SHA256SUMS": {
        "sha256": "bc6199ca5d0d6e2c348ce11cb49811095e6b4bb7300cdac217748b6970a6c193",
        "source_repo": "callosum (app-version-v1 vectors)",
        "source_path": "test-vectors/app-version-v1/SHA256SUMS",
    },
    "test-vectors/app-version-v1/devices-read.json": {
        "sha256": "293af1cbabe537654e654ddce877d8f6733030723c66e73ed6fb631960baa065",
        "source_repo": "callosum (production-generated app-version-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:app_version_row_vectors_match_production",
    },
    "test-vectors/app-version-v1/hello.json": {
        "sha256": "c3a3d0e3d8220524d6cc209eb7aa2921fe1871943dd27a2c9f9090aa10d7b8c4",
        "source_repo": "callosum (production-generated app-version-v1 vectors)",
        "source_path": "crates/fed-core/src/session/app_version_tests.rs:app_version_hello_vectors_match_production",
    },
    "test-vectors/catalog-provides-v1/README.md": {
        "sha256": "dd62b53e5acee5ff5940c86bef448448836059d3d9dcdc3420ada17798d71d56",
        "source_repo": "callosum (catalog-provides-v1 vectors)",
        "source_path": "test-vectors/catalog-provides-v1/README.md",
    },
    "test-vectors/catalog-provides-v1/SHA256SUMS": {
        "sha256": "421ee3568787c8f9bab2f6800a145edd1a2ac9971537b6cc91fad1d588a7282a",
        "source_repo": "callosum (catalog-provides-v1 vectors)",
        "source_path": "test-vectors/catalog-provides-v1/SHA256SUMS",
    },
    "test-vectors/catalog-provides-v1/cases.json": {
        "sha256": "deec0d314c411c3e8cddf45d65f6044b1271198afc0336fff86ce7e0e89de46b",
        "source_repo": "callosum (catalog-provides-v1 vectors)",
        "source_path": "crates/fed-core/src/catalog.rs:catalog_provides_vectors_match_production",
    },
    "test-vectors/account-read-v1/README.md": {
        "sha256": "5ab6b16c55332daaa3326fa258eb551ac04857f23ca7515ca4896eead2509f44",
        "source_repo": "callosum (production-generated account-read-v1 vectors)",
        "source_path": "test-vectors/account-read-v1/README.md",
    },
    "test-vectors/account-read-v1/SHA256SUMS": {
        "sha256": "88f2904421f66e438aa2c5f78309c92bd11b4ddabadecd564df04dd5a5fd5f16",
        "source_repo": "callosum (production-generated account-read-v1 vectors)",
        "source_path": "test-vectors/account-read-v1/SHA256SUMS",
    },
    "test-vectors/account-read-v1/cases.json": {
        "sha256": "89526ec20ef2263fe5a6634eb0d0cadf23c7b96305e23af94ab431dbba897913",
        "source_repo": "callosum (production-generated account-read-v1 vectors)",
        "source_path": "crates/fed-module/src/main.rs:account_read_samples_match_production",
    },
    "test-vectors/identity-read-v1/README.md": {
        "sha256": "e6784e590af88457aace6ee7e22f63f025485bae5400c9a0fd58a2337608b7ce",
        "source_repo": "callosum (production-generated identity-read-v1 vectors)",
        "source_path": "test-vectors/identity-read-v1/README.md",
    },
    "test-vectors/identity-read-v1/SHA256SUMS": {
        "sha256": "50ee9e957861feb66c7c16d2ffd3e9da08e63261a923cfde0fc6b86384724b41",
        "source_repo": "callosum (production-generated identity-read-v1 vectors)",
        "source_path": "test-vectors/identity-read-v1/SHA256SUMS",
    },
    "test-vectors/identity-read-v1/cases.json": {
        "sha256": "868d080f69ebd2fd6bd2edaf3f69ec9f47a3f1114f1f1b9d7596233976cf270b",
        "source_repo": "callosum (production-generated identity-read-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_read.rs:identity_read_vectors_match_production",
    },
    "test-vectors/echo-v1/README.md": {
        "sha256": "7b21918fd4c260214e476d95b6e7a753678b68dc16a23cfe54188fd4b621147d",
        "source_repo": "callosum (production-generated echo-v1 vectors)",
        "source_path": "test-vectors/echo-v1/README.md",
    },
    "test-vectors/echo-v1/SHA256SUMS": {
        "sha256": "405f15610e6cf85a7b6f7d260eec03a923e05cc0245be845093fc247b6ce6369",
        "source_repo": "callosum (production-generated echo-v1 vectors)",
        "source_path": "test-vectors/echo-v1/SHA256SUMS",
    },
    "test-vectors/echo-v1/exchanges.json": {
        "sha256": "eb67d0b2c25c110ea7e30f00e712c4c7309f129cee64f845f25efffd04ed4e84",
        "source_repo": "callosum (production-generated echo-v1 vectors)",
        "source_path": "crates/fed-core/src/session_echo_tests.rs",
    },
    "test-vectors/echo-v1/frames.json": {
        "sha256": "859de32c5a680ed1be36281c8c852bf7bee44671cb8eb2a472696a25a1cb0e8a",
        "source_repo": "callosum (production-generated echo-v1 vectors)",
        "source_path": "crates/fed-core/src/session_echo_tests.rs",
    },
    "test-vectors/link-kem-v1/README.md": {
        "sha256": "2a4a74d3c3e83dfdfca9dbd75382f38cfd74da0a159bda8bf647eb5c239f488e",
        "source_repo": "callosum (production-generated link-kem-v1 vectors)",
        "source_path": "test-vectors/link-kem-v1/README.md",
    },
    "test-vectors/link-kem-v1/SHA256SUMS": {
        "sha256": "b7d104003637fd8d5b8ba7b8cb0c5d23f0c75f987455bc45c3bc3bf25d7a7600",
        "source_repo": "callosum (production-generated link-kem-v1 vectors)",
        "source_path": "test-vectors/link-kem-v1/SHA256SUMS",
    },
    "test-vectors/link-kem-v1/exchange.json": {
        "sha256": "a48a71b5316540a557be02bf03ba2cb7367a0b47a32a9093a8b186e07b010e0c",
        "source_repo": "callosum (production-generated link-kem-v1 vectors)",
        "source_path": "crates/fed-core/src/session/link_kem_tests.rs",
    },
    "test-vectors/link-kem-v1/members.json": {
        "sha256": "6bb00304e0248d5bb951b539927b5eb7c8e8ea7bea0cbb2ea149086730b3ee8e",
        "source_repo": "callosum (production-generated link-kem-v1 vectors)",
        "source_path": "crates/fed-core/src/session/link_kem_tests.rs",
    },
    "test-vectors/fed-pairing-v1.2/README.md": {
        "sha256": "8f75afc308b5bc08336644d702a32388b2fc76fba1cc787c029c96936e940fd5",
        "source_repo": "callosum (production-generated fed-pairing-v1.2 vectors)",
        "source_path": "test-vectors/fed-pairing-v1.2/README.md",
    },
    "test-vectors/fed-pairing-v1.2/SHA256SUMS": {
        "sha256": "3525edd64619b1116c6974c1234ba444a9677fb07635455c06c663a676ac4f24",
        "source_repo": "callosum (production-generated fed-pairing-v1.2 vectors)",
        "source_path": "test-vectors/fed-pairing-v1.2/SHA256SUMS",
    },
    "test-vectors/fed-pairing-v1.2/frames.json": {
        "sha256": "da11b610dc2040132fa6c330f6c790c0eb0d8d4c39b416070af454777924c1d3",
        "source_repo": "callosum (production-generated fed-pairing-v1.2 vectors)",
        "source_path": "crates/fed-core/src/transport.rs:ordinary_session_pairing_frame_vectors",
    },
    "test-vectors/effect-status-running-v1/README.md": {
        "sha256": "71755fb8fb22df117cd8edc908a5126bbb43c483fa723be1f41c079e2c4916d8",
        "source_repo": "callosum (production-generated effect-status-running-v1 vectors)",
        "source_path": "test-vectors/effect-status-running-v1/README.md",
    },
    "test-vectors/effect-status-running-v1/SHA256SUMS": {
        "sha256": "bd7323001683bbd95a39ec23be94d46fcbbd179f5edd2234e11b45706f64acf9",
        "source_repo": "callosum (production-generated effect-status-running-v1 vectors)",
        "source_path": "test-vectors/effect-status-running-v1/SHA256SUMS",
    },
    "test-vectors/effect-status-running-v1/read.json": {
        "sha256": "cdca033d217652ed5a5e61b38e92769b94a44c4eb21204da6fd5c04c07af6c17",
        "source_repo": "callosum (production-generated effect-status-running-v1 vectors)",
        "source_path": "crates/fed-core/tests/it/effect_status_running.rs",
    },
    "test-vectors/effect-status-running-v1/written.json": {
        "sha256": "736fe4053d38497212f33e44cf22d7e7dfe91435c4911ad9ded6c38051c7da1a",
        "source_repo": "callosum (production-generated effect-status-running-v1 vectors)",
        "source_path": "crates/fed-core/tests/it/effect_status_running.rs",
    },
    "test-vectors/leaf-bridge-away-v1/README.md": {
        "sha256": "a4d9e76722cc070f4caac88c825918c718517e3c17c4a8f0094906d238a5a8e9",
        "source_repo": "callosum (production-generated leaf-bridge-away-v1 vectors)",
        "source_path": "test-vectors/leaf-bridge-away-v1/README.md",
    },
    "test-vectors/leaf-bridge-away-v1/SHA256SUMS": {
        "sha256": "31cdb50b3aeb1c966c1e057912d1cddc27b9b46793d0f4605eaf89c6a0f07bd4",
        "source_repo": "callosum (production-generated leaf-bridge-away-v1 vectors)",
        "source_path": "test-vectors/leaf-bridge-away-v1/SHA256SUMS",
    },
    "test-vectors/leaf-bridge-away-v1/refusals.json": {
        "sha256": "8c1f03318d4b11e3723ca12880fc7ab3ec592b7aa045e88ae1430cd1a7af59a1",
        "source_repo": "callosum (production-generated leaf-bridge-away-v1 vectors)",
        "source_path": "crates/fed-runtime/src/leaf_bridge_tests.rs",
    },
    "test-vectors/leaf-bridge-v1/README.md": {
        "sha256": "abe6725475e6d01431cd6768ffd2b2a1f54f95877dcd1e4394a1a37b1690b8b6",
        "source_repo": "callosum (production-generated leaf-bridge-v1 vectors)",
        "source_path": "test-vectors/leaf-bridge-v1/README.md",
    },
    "test-vectors/leaf-bridge-v1/SHA256SUMS": {
        "sha256": "68d8c6492685a28b3b2ccd3fd5ba5d201a95a303498b3b5eaf4dd64cffa004a5",
        "source_repo": "callosum (production-generated leaf-bridge-v1 vectors)",
        "source_path": "test-vectors/leaf-bridge-v1/SHA256SUMS",
    },
    "test-vectors/leaf-bridge-v1/frames.json": {
        "sha256": "6dbabda022701aa7df19a4ec0a1e5d5842b229d62a80662900b428dc218cd200",
        "source_repo": "callosum (production-generated leaf-bridge-v1 vectors)",
        "source_path": "crates/fed-core/src/session_bridge_tests.rs",
    },
    "test-vectors/leaf-bridge-v1/hellos.json": {
        "sha256": "ac8eddf694d345aa6ac6c4c7223d76897b5d137d269619f917c4f9d1ede0cc28",
        "source_repo": "callosum (production-generated leaf-bridge-v1 vectors)",
        "source_path": "crates/fed-core/src/session_bridge_tests.rs",
    },
    "test-vectors/leaf-bridge-v1/ops.json": {
        "sha256": "b319da347d9a96a9b60c7e4a412c089330d724d85e70b2aa1f0e344dce9afec3",
        "source_repo": "callosum (production-generated leaf-bridge-v1 vectors)",
        "source_path": "crates/fed-runtime/src/leaf_bridge_tests.rs",
    },
    "test-vectors/leaf-bridge-v1/pre_ready.json": {
        "sha256": "fcb40f88911bef05eb891ebffe045630dbfc4d0fd6d97befffa7138cc013c630",
        "source_repo": "callosum (production-generated leaf-bridge-v1 vectors)",
        "source_path": "crates/fed-core/src/session_bridge_tests.rs",
    },
    "test-vectors/hub-conflicts-v1/README.md": {
        "sha256": "0a31b5dc1a989fb8e4add46f6c164971783d92bf3df913ac8c65c02aec09cada",
        "source_repo": "callosum (hub-conflicts-v1 vectors)",
        "source_path": "test-vectors/hub-conflicts-v1/README.md",
    },
    "test-vectors/hub-conflicts-v1/SHA256SUMS": {
        "sha256": "ae4118486f46a32b5ef92e1383abb66a34d81cef1c2b8e50b3bc65eb0ef0c0c1",
        "source_repo": "callosum (hub-conflicts-v1 vectors)",
        "source_path": "test-vectors/hub-conflicts-v1/SHA256SUMS",
    },
    "test-vectors/hub-conflicts-v1/cases.json": {
        "sha256": "b2dece0e750a8a9b2a506301ecaa656148a8647e6390b47b849359620c7be44f",
        "source_repo": "callosum (production-generated hub-conflicts-v1 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_conflict_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-conflicts-v1/cases-v1.1.json": {
        "sha256": "6d14658584375a08b58ba0434729d6a1098252db2ec4ca3f2f4fedb5e9d16102",
        "source_repo": "callosum (production-generated hub-conflicts-v1 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_conflict_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-conflicts-v1/cases-v1.2.json": {
        "sha256": "d77f72ab6efb1d5f84f5ec3a43df13c46cb8f1c6140dc5881baa259fff8a485c",
        "source_repo": "callosum (production-generated hub-conflicts-v1 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_join_time_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-conflicts-v1.3/README.md": {
        "sha256": "05772eb995ec89fc97197054573dbbecde984368e5809fd9fdf45aa07d4784e1",
        "source_repo": "callosum (hub-conflicts-v1.3 vectors)",
        "source_path": "test-vectors/hub-conflicts-v1.3/README.md",
    },
    "test-vectors/hub-conflicts-v1.3/SHA256SUMS": {
        "sha256": "6851f5c9941f2ab1c97375d68e55b91f3869f7706d1ad72761cea7361638e583",
        "source_repo": "callosum (hub-conflicts-v1.3 vectors)",
        "source_path": "test-vectors/hub-conflicts-v1.3/SHA256SUMS",
    },
    "test-vectors/hub-conflicts-v1.3/cases-v1.3.json": {
        "sha256": "24fdd92ca619cee7995485934ee1279b83d2303277857b07683d18a52aba2da5",
        "source_repo": "callosum (hub-conflicts-v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_conflict_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-v1/README.md": {
        "sha256": "66748ab0128ca81805032c468c7d56180a0dbeabc5e2a3d49af9af250b6d2d92",
        "source_repo": "callosum (production-generated hub-v1 vectors)",
        "source_path": "test-vectors/hub-v1/README.md",
    },
    "test-vectors/hub-v1/SHA256SUMS": {
        "sha256": "5036db49b54f422e1b451393556b78b81334075cdd99c7513ef1570bda5c965e",
        "source_repo": "callosum (production-generated hub-v1 vectors)",
        "source_path": "test-vectors/hub-v1/SHA256SUMS",
    },
    "test-vectors/hub-v1/cases.json": {
        "sha256": "5c54c11821614b0b57264d2aff5dc5dbbd3619635dcd42701b08a77770b82546",
        "source_repo": "callosum (production-generated hub-v1 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs",
    },
    "test-vectors/hub-v1/cases-v1.1.json": {
        "sha256": "bc88071e8088fa3e7eaa83092ff33e0c10862bc1ca93539a5b5c6cea5662b6fd",
        "source_repo": "callosum (production-generated hub-v1 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs",
    },
    "test-vectors/hub-leave-v1/README.md": {
        "sha256": "09b5f1480557ba0e352c34ffdd8c410c36e34987570a96116d097ed5ae81a3a5",
        "source_repo": "callosum (hub-leave-v1 vectors)",
        "source_path": "test-vectors/hub-leave-v1/README.md",
    },
    "test-vectors/hub-leave-v1/SHA256SUMS": {
        "sha256": "dd8d09fb6a14e4f04d93c767663bd9965c03c062e21d85b2d43da6dce896808f",
        "source_repo": "callosum (hub-leave-v1 vectors)",
        "source_path": "test-vectors/hub-leave-v1/SHA256SUMS",
    },
    "test-vectors/hub-leave-v1/cases.json": {
        "sha256": "eaef82ab02b7f8649439a518cefff4cff99cf3ee14caa0767a0e62fb1262d924",
        "source_repo": "callosum (production-generated hub-leave-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/hub_leave_vectors_tests.rs:hub_leave_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-set-v1/README.md": {
        "sha256": "ba9fca54e4458177ab3f6f0132e6152b603f624214bcdf24b160334295f02d8f",
        "source_repo": "callosum (hub-set-v1 vectors)",
        "source_path": "test-vectors/hub-set-v1/README.md",
    },
    "test-vectors/hub-set-v1/SHA256SUMS": {
        "sha256": "ea33be8dab64d9803041badb3a8752f0778494b25c4caef085436cec6096daff",
        "source_repo": "callosum (hub-set-v1 vectors)",
        "source_path": "test-vectors/hub-set-v1/SHA256SUMS",
    },
    "test-vectors/hub-set-v1/cases.json": {
        "sha256": "530e8c05fa62c73f91573d818059b677f576aef4f1f12f62cc546e735da3eb00",
        "source_repo": "callosum (production-generated hub-set-v1 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_set_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-set-v2/README.md": {
        "sha256": "c4936b1cede5520d3bc7b7d246f6fa62bcd3a6910af73176c3aa0be3dc1335a9",
        "source_repo": "callosum (hub-set-v2 vectors)",
        "source_path": "test-vectors/hub-set-v2/README.md",
    },
    "test-vectors/hub-set-v2/SHA256SUMS": {
        "sha256": "be7e874c7cb5465cc1b89fa90043efbac26dfe6062355e8ece89a1b8635fc451",
        "source_repo": "callosum (hub-set-v2 vectors)",
        "source_path": "test-vectors/hub-set-v2/SHA256SUMS",
    },
    "test-vectors/hub-set-v2/cases.json": {
        "sha256": "dfa414ba3f788cdbeaeeed353b3a4d1716feff94833ccdb6d2dd6dc785d0d7f2",
        "source_repo": "callosum (production-generated hub-set-v2 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_set_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-set-v4/README.md": {
        "sha256": "cf8779fd92210f815bd298cece3446362fa033f40f72d319d76424e773b737e4",
        "source_repo": "callosum (hub-set-v4 vectors)",
        "source_path": "test-vectors/hub-set-v4/README.md",
    },
    "test-vectors/hub-set-v4/SHA256SUMS": {
        "sha256": "41b039f02dcd6f761351d641294303d4fd2897b46f7abb7a38d9e1cae2c17953",
        "source_repo": "callosum (hub-set-v4 vectors)",
        "source_path": "test-vectors/hub-set-v4/SHA256SUMS",
    },
    "test-vectors/hub-set-v4/cases.json": {
        "sha256": "893632cf87c84714769cc0a2f22353b03a1db910746ea47fa48010bd7bb955a5",
        "source_repo": "callosum (production-generated hub-set-v4 vectors)",
        "source_path": "crates/fed-runtime/src/hub_tests.rs:hub_set_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-set-v5/README.md": {
        "sha256": "6247b2ad6270fd58d407e11a8fbec6b5aa635274a4335bd593a1e569d6e93640",
        "source_repo": "callosum (hub-set-v5 vectors)",
        "source_path": "test-vectors/hub-set-v5/README.md",
    },
    "test-vectors/hub-set-v5/SHA256SUMS": {
        "sha256": "ae8ad6774d9832784d708670553c68b077260a645e0c06f4a3307e52b03e8ad7",
        "source_repo": "callosum (hub-set-v5 vectors)",
        "source_path": "test-vectors/hub-set-v5/SHA256SUMS",
    },
    "test-vectors/hub-set-v5/cases.json": {
        "sha256": "eb4f573ff128d2e8e9f2d68d3e10728555d20214c5ccd70d602cccb671a061ec",
        "source_repo": "callosum (production-generated hub-set-v5 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/hub_selection_vectors_tests.rs:hub_selection_vectors_active_and_detached_match_published_samples",
    },
    "test-vectors/entorhinal-hub-move-v1.3/README.md": {
        "sha256": "2cb8badf75743e90b29381ace04f48f1e6855d80c73d2ef6556f1d1a34bcf2ab",
        "source_repo": "callosum (attribution of the entorhinal hub-move-v1.3 samples)",
        "source_path": "test-vectors/entorhinal-hub-move-v1.3/README.md",
    },
    "test-vectors/entorhinal-hub-move-v1.3/SHA256SUMS": {
        "sha256": "097c68c7edb038dc123665116fa3e2b17b433bf824ec7579da12eaa3a8467c45",
        "source_repo": "callosum (attribution of the entorhinal hub-move-v1.3 samples)",
        "source_path": "test-vectors/entorhinal-hub-move-v1.3/SHA256SUMS",
    },
    "test-vectors/entorhinal-hub-move-v1.3/admit-move.json": {
        "sha256": "371ad952b77a466afe0e7a70d45bf2b0b96f9be88b9921e30127a0ecf00c2537",
        "source_repo": "entorhinal (hub-move-v1.3 samples)",
        "source_path": "test-vectors/hub-move-v1/admit-move.json",
    },
    "test-vectors/entorhinal-hub-move-v1.3/cancel-move.json": {
        "sha256": "e9fe915f351d64a9531f20ecb9787311a982e22bc69db15c50470a9713935edb",
        "source_repo": "entorhinal (hub-move-v1.3 samples)",
        "source_path": "test-vectors/hub-move-v1/cancel-move.json",
    },
    "test-vectors/hub-move-v1/README.md": {
        "sha256": "2e2af4b814d85da778a2dbcbf5ae9cf5e67996a107dbd9ac296cbb3125b51f68",
        "source_repo": "callosum (hub-move-v1 vectors)",
        "source_path": "test-vectors/hub-move-v1/README.md",
    },
    "test-vectors/hub-move-v1/SHA256SUMS": {
        "sha256": "3bc3af6786f35266de89de79d5157fd033dec418bb4bbe4a70113bd429c88755",
        "source_repo": "callosum (hub-move-v1 vectors)",
        "source_path": "test-vectors/hub-move-v1/SHA256SUMS",
    },
    "test-vectors/hub-move-v1/cases.json": {
        "sha256": "b3e7fb4d442918b09e0f9b3f661f470bfd3c107e0afa8eea1b45ca520e6099c6",
        "source_repo": "callosum (production-generated hub-move-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/hub_move_tests.rs:hub_move_vectors_production_matches_published_samples",
    },
    "test-vectors/hub-move-v2/README.md": {
        "sha256": "8129f56fcb1f4a9ae7dfca6c3af3bd531777198b953209a631cda0208fe96950",
        "source_repo": "callosum (hub-move-v2 vectors)",
        "source_path": "test-vectors/hub-move-v2/README.md",
    },
    "test-vectors/hub-move-v2/SHA256SUMS": {
        "sha256": "7aa81d9aaf736e1cde8fc3a298dae1c9c5f9cbabdd39f2e5f3e32d5ba7fc1c91",
        "source_repo": "callosum (hub-move-v2 vectors)",
        "source_path": "test-vectors/hub-move-v2/SHA256SUMS",
    },
    "test-vectors/hub-move-v2/cases.json": {
        "sha256": "8496845158e2c518ba5c383271f98b55ef4769ca6989814849b154c1b74aa250",
        "source_repo": "callosum (production-generated hub-move-v2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/hub_selection_vectors_tests.rs:hub_selection_vectors_active_and_detached_match_published_samples",
    },
    "test-vectors/hub-own-lists-v1-pretag/README.md": {
        "sha256": "3584a703d7208ebe2ac2e5518b5d08b343115e18d81b12c22f93b373671bce1c",
        "source_repo": "callosum (hub-own-lists-v1-pretag vectors)",
        "source_path": "test-vectors/hub-own-lists-v1-pretag/README.md",
    },
    "test-vectors/hub-own-lists-v1-pretag/SHA256SUMS": {
        "sha256": "757478920b0431d81cbe021fd85e4e2209b7dc0774178229119d096f52ea0846",
        "source_repo": "callosum (hub-own-lists-v1-pretag vectors)",
        "source_path": "test-vectors/hub-own-lists-v1-pretag/SHA256SUMS",
    },
    "test-vectors/hub-own-lists-v1-pretag/cases.json": {
        "sha256": "9b42e8a4eef39a57c2ba688bc9e2a88476a398541a0eda0ec08f0c66e9167f29",
        "source_repo": "callosum (production-generated hub-own-lists-v1-pretag vectors)",
        "source_path": "crates/fed-runtime/src/runtime/hub_leave_vectors_tests.rs:hub_own_lists_vectors_production_matches_pretag_samples",
    },
    "test-vectors/presence-v1/README.md": {
        "sha256": "28f0c7f8753b815b906be7adb4f5df222b1c9809611f60870f9dc42cb9935029",
        "source_repo": "callosum (presence-v1 vectors)",
        "source_path": "test-vectors/presence-v1/README.md",
    },
    "test-vectors/presence-v1/SHA256SUMS": {
        "sha256": "d351852549462da2ce4eb3f5390bf6716fe2d8681b937499e2970a7e48db6d06",
        "source_repo": "callosum (presence-v1 vectors)",
        "source_path": "test-vectors/presence-v1/SHA256SUMS",
    },
    "test-vectors/presence-v1/cases.json": {
        "sha256": "2127d6455c0f382796295ad94af37884c16fcbb18d443e1a8a6d228091fdd663",
        "source_repo": "callosum (production-generated presence-v1 vectors)",
        "source_path": "crates/fed-runtime/src/presence_tests.rs:presence_vectors_production_matches_published_samples",
    },
    "test-vectors/presence-any-v1/README.md": {
        "sha256": "254f42d8aa42fae62254fe960f58d315ceb3280e9d687644a39eb48245e157f9",
        "source_repo": "callosum (presence-any-v1 vectors)",
        "source_path": "test-vectors/presence-any-v1/README.md",
    },
    "test-vectors/presence-any-v1/SHA256SUMS": {
        "sha256": "b396e647ecc0095469dbc7e2324ab5530d8a78e799448dfee743d47a4d1a991c",
        "source_repo": "callosum (presence-any-v1 vectors)",
        "source_path": "test-vectors/presence-any-v1/SHA256SUMS",
    },
    "test-vectors/presence-any-v1/cases.json": {
        "sha256": "95d10e22583767bc35404b7aa4da61b004fd318dad9f9c722c948204e05423bd",
        "source_repo": "callosum (production-generated presence-any-v1 vectors)",
        "source_path": "crates/fed-runtime/src/presence_tests.rs:presence_any_vectors_match_production",
    },
    "test-vectors/presence-any-v1.1/README.md": {
        "sha256": "54c2cd53b713a07da977fac68e91fc82bfc8cc3272bef117ee20f458bcc23498",
        "source_repo": "callosum (presence-any-v1.1 vectors)",
        "source_path": "test-vectors/presence-any-v1.1/README.md",
    },
    "test-vectors/presence-any-v1.1/SHA256SUMS": {
        "sha256": "f561c5eb7e27c0cb4fa26869c50f9d1b92edd94aaa020d830f931c579f0ef9f5",
        "source_repo": "callosum (presence-any-v1.1 vectors)",
        "source_path": "test-vectors/presence-any-v1.1/SHA256SUMS",
    },
    "test-vectors/presence-any-v1.1/cases.json": {
        "sha256": "59f49577e10851969239badaae215b2f76dab2f15859b91a79908943b03e7d9f",
        "source_repo": "callosum (production-generated presence-any-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/presence_tests.rs:presence_hold_vectors_match_production",
    },
    "test-vectors/presence-marks-v1/README.md": {
        "sha256": "04da5c809faca9c41a09a43900ff4f8e148d4e37af0ae2a92bba9861bce81da6",
        "source_repo": "callosum (presence-marks-v1 vectors)",
        "source_path": "test-vectors/presence-marks-v1/README.md",
    },
    "test-vectors/presence-marks-v1/SHA256SUMS": {
        "sha256": "a7171b78b99a9504d496e0881e626b875a5e4bf9b04b5a8612e9f38632529978",
        "source_repo": "callosum (presence-marks-v1 vectors)",
        "source_path": "test-vectors/presence-marks-v1/SHA256SUMS",
    },
    "test-vectors/presence-marks-v1/cases.json": {
        "sha256": "daf63fe5337771af55fdf2f79f2b7ffd98d571849e3c003f0ba32c3b4db4c2cf",
        "source_repo": "callosum (production-generated presence-marks-v1 vectors)",
        "source_path": "crates/fed-runtime/src/presence_tests.rs:presence_marks_vectors_match_production",
    },
    "test-vectors/presence-words-v1/README.md": {
        "sha256": "d10d837ea739389b00ce560fd60835eb900478c33d16d219ebb27fc670539fee",
        "source_repo": "callosum (presence-words-v1 vectors)",
        "source_path": "test-vectors/presence-words-v1/README.md",
    },
    "test-vectors/presence-words-v1/SHA256SUMS": {
        "sha256": "b0764cda1cf13dcef3035d64fb4e67e0927a88ab4954ec2259c6b620e2adee4a",
        "source_repo": "callosum (presence-words-v1 vectors)",
        "source_path": "test-vectors/presence-words-v1/SHA256SUMS",
    },
    "test-vectors/presence-words-v1/cases.json": {
        "sha256": "dfd7e4a0095bff7508500b122d7299f64a341a5d979eb0dbebeea19a857d8a0a",
        "source_repo": "callosum (production-generated presence-words-v1 vectors)",
        "source_path": "crates/fed-runtime/src/presence_tests.rs:presence_words_vectors_match_production",
    },
    "test-vectors/presence-result-v1/README.md": {
        "sha256": "0fe28a2b4b5a6bcf29682930558ac6757bf0781c2de4642e737d70406798f870",
        "source_repo": "callosum (presence-result-v1 vectors)",
        "source_path": "test-vectors/presence-result-v1/README.md",
    },
    "test-vectors/presence-result-v1/SHA256SUMS": {
        "sha256": "482efb09339a788462cc41ffa36649e252389312d7f299119d5a6ff162d27d8b",
        "source_repo": "callosum (presence-result-v1 vectors)",
        "source_path": "test-vectors/presence-result-v1/SHA256SUMS",
    },
    "test-vectors/presence-result-v1/cases.json": {
        "sha256": "040c5fc42c801d1ca41e31b078e696ebffda0d282ae4062a1489b069f528e46b",
        "source_repo": "callosum (production-generated presence-result-v1 vectors)",
        "source_path": "crates/fed-runtime/src/presence_result_tests.rs:presence_result_vectors_match_production",
    },
    "test-vectors/device-names-v1/README.md": {
        "sha256": "fd2316405562592cd0ff2c893f1741996e0d278e35d962ba1a42e31cce469b17",
        "source_repo": "callosum (device-names-v1 vectors)",
        "source_path": "test-vectors/device-names-v1/README.md",
    },
    "test-vectors/device-names-v1/SHA256SUMS": {
        "sha256": "b56a2d986e1b65d89098c003ffad2372cf09333cbb2bc9b1320f01ef7be4888c",
        "source_repo": "callosum (device-names-v1 vectors)",
        "source_path": "test-vectors/device-names-v1/SHA256SUMS",
    },
    "test-vectors/device-names-v1/cases.json": {
        "sha256": "7428a5ab22b389270a43aa5708c2e4e39046f615eede7f652d7c7a83a1908da6",
        "source_repo": "callosum (production-generated device-names-v1 vectors)",
        "source_path": "crates/fed-runtime/src/device_names_tests.rs:device_names_vectors_match_production",
    },
    "test-vectors/presence-review-vectors-v1.0/README.md": {
        "sha256": "a7c12ff77151a97712d8fc62509a9eb585d39b5ce7570e8fb7ce926171e57622",
        "source_repo": "callosum (presence-review-vectors-v1.0)",
        "source_path": "test-vectors/presence-review-vectors-v1.0/README.md",
    },
    "test-vectors/presence-review-vectors-v1.0/SHA256SUMS": {
        "sha256": "b479a8d4808e1ba0de3f3a6fa8923f5b6b4454c1e9becf1c01b2e6066aec9278",
        "source_repo": "callosum (presence-review-vectors-v1.0)",
        "source_path": "test-vectors/presence-review-vectors-v1.0/SHA256SUMS",
    },
    "test-vectors/presence-review-vectors-v1.0/cases.json": {
        "sha256": "d9642d182c4d6b09663810253f0710939f654d130de2318ed4b1ef3bc502520e",
        "source_repo": "callosum (production-generated presence-review-vectors-v1.0)",
        "source_path": "crates/fed-runtime/src/presence_tests.rs:presence_review_device_vectors_match_production",
    },
    "test-vectors/config-consent-v4/README.md": {
        "sha256": "fd56a403a727618ff290ceec0c559a2150b1e7c5e095d81c914c5b1734320704",
        "source_repo": "callosum (production-generated config-consent-v4 vectors)",
        "source_path": "test-vectors/config-consent-v4/README.md",
    },
    "test-vectors/config-consent-v4/SHA256SUMS": {
        "sha256": "7c432fab72a980d9767be7c05ef9101b3b74dbbb10f4124ace18fe7592b3adea",
        "source_repo": "callosum (production-generated config-consent-v4 vectors)",
        "source_path": "test-vectors/config-consent-v4/SHA256SUMS",
    },
    "test-vectors/config-consent-v4/filings.json": {
        "sha256": "28b9466273099fcfc0bb0cbd548e347719f33f34f5c6367eeba9eefa97d24618",
        "source_repo": "callosum (production-generated config-consent-v4 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent.rs",
    },
    "test-vectors/config-consent-v4/key-operations.json": {
        "sha256": "50679f981257192a47fd67ab85c47038f38669f0ded380d7669e7af5dd09c5d0",
        "source_repo": "callosum (production-generated config-consent-v4 vectors)",
        "source_path": "test-vectors/config-consent-v3/key-operations.json",
    },
    "test-vectors/config-consent-v4/statements.json": {
        "sha256": "2bfa6d626040105c71639b9b0caf2e1c07c2da9622e829b0a53d876954706ee8",
        "source_repo": "callosum (production-generated config-consent-v4 vectors)",
        "source_path": "test-vectors/config-consent-v3/statements.json",
    },
    "test-vectors/config-consent-v5/README.md": {
        "sha256": "d6221fb482c581ae43a020f3f754d1ddd3ae04bbbcda01941a90f2db1881883e",
        "source_repo": "callosum (production-generated config-consent-v5 vectors)",
        "source_path": "test-vectors/config-consent-v5/README.md",
    },
    "test-vectors/config-consent-v5/SHA256SUMS": {
        "sha256": "980d089bb838fac3fc85efd78f654198353f213bf420fb8927bd9017798617c8",
        "source_repo": "callosum (production-generated config-consent-v5 vectors)",
        "source_path": "test-vectors/config-consent-v5/SHA256SUMS",
    },
    "test-vectors/config-consent-v5/filings.json": {
        "sha256": "92aaf6f5d5c2261238a0f6832c10e752d9a3abb4ea6580afe3865e1092f6a33d",
        "source_repo": "callosum (production-generated config-consent-v5 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent.rs",
    },
    "test-vectors/config-consent-v5/display.json": {
        "sha256": "c7c1618efbcee4a5562b84f73e4348dc359d7612f0655e1ed0a3756aa3b4a33d",
        "source_repo": "callosum (production-generated config-consent-v5 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-v5/key-operations.json": {
        "sha256": "50679f981257192a47fd67ab85c47038f38669f0ded380d7669e7af5dd09c5d0",
        "source_repo": "callosum (production-generated config-consent-v5 vectors)",
        "source_path": "test-vectors/config-consent-v4/key-operations.json",
    },
    "test-vectors/config-consent-v5/statements.json": {
        "sha256": "2bfa6d626040105c71639b9b0caf2e1c07c2da9622e829b0a53d876954706ee8",
        "source_repo": "callosum (production-generated config-consent-v5 vectors)",
        "source_path": "test-vectors/config-consent-v4/statements.json",
    },
    "test-vectors/config-plan-files-v1/file-moved-between-folders.json": {
        "sha256": "9d9814381666c4d693a65aca953413874cf82686a2940710da272f310fcdefe1",
        "source_repo": "cingulate (tag config-plan-files-v1.1)",
        "source_path": "test-vectors/config-plan-files-v1/file-moved-between-folders.json",
    },
    "test-vectors/config-plan-files-v1/files-only.json": {
        "sha256": "e9d72fd586bcdb22f2aca3bae0f730e2744367906bab96b7614a288321c444be",
        "source_repo": "cingulate (tag config-plan-files-v1.1)",
        "source_path": "test-vectors/config-plan-files-v1/files-only.json",
    },
    "test-vectors/config-plan-files-v1/phone-approve.json": {
        "sha256": "3c9ff6be199d8b93f728b724e6717a334c96f645e2877905a90e75e6b64f2956",
        "source_repo": "cingulate (tag config-plan-files-v1.1)",
        "source_path": "test-vectors/config-plan-files-v1/phone-approve.json",
    },
    "test-vectors/config-plan-files-v1/refused-filings.json": {
        "sha256": "5adae87bf38c535290eec6e060092821b8432ccb631aa37ee1f76afeb14cabfe",
        "source_repo": "cingulate (tag config-plan-files-v1.1)",
        "source_path": "test-vectors/config-plan-files-v1/refused-filings.json",
    },
    "test-vectors/config-plan-files-v1/replaces-unreadable-settings-only.json": {
        "sha256": "9d51f643d8280285151ad0775bc797f77eed15ec842ad70d28ebc257a17a4505",
        "source_repo": "cingulate (tag config-plan-files-v1.1)",
        "source_path": "test-vectors/config-plan-files-v1/replaces-unreadable-settings-only.json",
    },
    "test-vectors/config-plan-v3/README.md": {
        "sha256": "9ba206adfbd7717e810f24b9347677843429ca6981d652c04b7e2a0d32d3ea00",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/README.md",
    },
    "test-vectors/config-plan-v3/SHA256SUMS": {
        "sha256": "a0319a68321337c78ed842f18cfeb0cb450e8cd077648d1b6de4cc474a193be3",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/SHA256SUMS",
    },
    "test-vectors/config-plan-v3/approve.json": {
        "sha256": "717a2b4006951bc8ee45fd70f8ee3ac7fd01a4a8dab86cfc27424fc8204d5d5a",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/approve.json",
    },
    "test-vectors/config-plan-v3/change-all-sections.json": {
        "sha256": "9ff21f4976204398e3f5680f0f07baf8dd48b50ca49d3b7806bc2bbf67711d8a",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/change-all-sections.json",
    },
    "test-vectors/config-plan-v3/decline.json": {
        "sha256": "3ee2a767f4aec543906219d0127df9bba099cd504e4ac0f1d09b79f63f2833c5",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/decline.json",
    },
    "test-vectors/config-plan-v3/empty-manifest.json": {
        "sha256": "0c63ca91b2953c502d80dcf6f0274e8633df92c062e1ef9507bf6958601d7631",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/empty-manifest.json",
    },
    "test-vectors/config-plan-v3/empty-plan.json": {
        "sha256": "ae41732adf191a4790ce8d9113c9cac5383681fce941b31744650a016d0d9a71",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/empty-plan.json",
    },
    "test-vectors/config-plan-v3/expiry.json": {
        "sha256": "157167b355a804e6b88aac12e5edbb1c92a320f7da8fe1836ba83e4fd6a880ec",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/expiry.json",
    },
    "test-vectors/config-plan-v3/false-program-flag.json": {
        "sha256": "390dc3bc894b9286144f4098777ab369712b49fd8771f457c727ef09365c7d5c",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/false-program-flag.json",
    },
    "test-vectors/config-plan-v3/filing.json": {
        "sha256": "fac937e791814a0f99992e6522738f1acac1a4a60e559c827b41c31db6bdc537",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/filing.json",
    },
    "test-vectors/config-plan-v3/flag-only.json": {
        "sha256": "a7fdefade513db97174a8de07c9a73e15b54da3eeebc3bcd0f8a274a55e3a19c",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/flag-only.json",
    },
    "test-vectors/config-plan-v3/layer-file-only.json": {
        "sha256": "50610352a27ff3e7048828da39d12618f9f09cb2ccbecc781c244a310e59db11",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/layer-file-only.json",
    },
    "test-vectors/config-plan-v3/malformed-layer-file-old.json": {
        "sha256": "fda412e6a33da79334406644c20792439f84ecc968fb2feedc0472d08c41c770",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/malformed-layer-file-old.json",
    },
    "test-vectors/config-plan-v3/missing-apply.json": {
        "sha256": "830fde1c6fe0ac964bfd892f5af33f86ddccc40eab7a1a97fd4722fba474ad79",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/missing-apply.json",
    },
    "test-vectors/config-plan-v3/missing-programs.json": {
        "sha256": "cf7ef907b04affe84ca414adb35542e1bbfd648457cb948725974f6064198742",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/missing-programs.json",
    },
    "test-vectors/config-plan-v3/missing-statement.json": {
        "sha256": "c4e5a6df9211e6c4690fc2c5e0688bdd8ae378fddaa6bed1fbbeb06bdddd75ab",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/missing-statement.json",
    },
    "test-vectors/config-plan-v3/over-cap-list.json": {
        "sha256": "8515849903cf3f4e5d24c7936896a7b57a9510eadc0299793fb7ab35302d5f90",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/over-cap-list.json",
    },
    "test-vectors/config-plan-v3/person-notices-two-rounds.json": {
        "sha256": "f55a9d9ae3de6fa97f066528533a7787812b0ac472cb561157dd58fcbfddbc70",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/person-notices-two-rounds.json",
    },
    "test-vectors/config-plan-v3/phone-get.json": {
        "sha256": "d5de1ad89e61b5f19a2e950e65b1d5bfd243eb3735847a6c004788b52f795692",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/phone-get.json",
    },
    "test-vectors/config-plan-v3/phone-list.json": {
        "sha256": "ccc9dfebab37d47cacf6f781ca058392b5d8dfebfac38d680217e048847e81a1",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/phone-list.json",
    },
    "test-vectors/config-plan-v3/phone-reopened.json": {
        "sha256": "90cd9e9ac31ae076c2e958cb227b530a88d929b91deb36dbb0af5d8179145d62",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/phone-reopened.json",
    },
    "test-vectors/config-plan-v3/program-only.json": {
        "sha256": "59c71d13c5ad3bdbef16173cf238a796a1918a7fe600dfe0c9801e7241f33bd2",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/program-only.json",
    },
    "test-vectors/config-plan-v3/report-unverified.json": {
        "sha256": "61c9e47f8f37ae5710733429fbfba8938f3eb52e9b25f1b2d2a690f857b1821f",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/report-unverified.json",
    },
    "test-vectors/config-plan-v3/requester-await.json": {
        "sha256": "611c93c114481fa4a84bbd7dea8c90606371d12872902c3108556a4d21d46535",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/requester-await.json",
    },
    "test-vectors/config-plan-v3/requester-get.json": {
        "sha256": "19dab806ee61c1c61e60a5784977587cedc8dd5684a4fb1eff0a5c84fa5bda70",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/requester-get.json",
    },
    "test-vectors/config-plan-v3/rollback-programs-on-change.json": {
        "sha256": "ba75f6d0bf006fdf0195e661a0b259e141d324d91fc433c25a43b16403a4caa9",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/rollback-programs-on-change.json",
    },
    "test-vectors/config-plan-v3/rollback.json": {
        "sha256": "073b68004b6d494d14f1d9a530b7d97cc58c029b1e83031cb7a4d51e5e051296",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/rollback.json",
    },
    "test-vectors/config-plan-v3/route-rebind.json": {
        "sha256": "59da2c6dca97cb077ca5a42dce8a69c4b0e4beaee58ddf4735e329c284b67f81",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/route-rebind.json",
    },
    "test-vectors/config-plan-v3/second-answer.json": {
        "sha256": "1e54fe6386229b37205e910ba003d006b44a9279e0fb5eec1d431460ed41788b",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/second-answer.json",
    },
    "test-vectors/config-plan-v3/stale-round.json": {
        "sha256": "9d77b8aab848531a2009b2acc34800188ea2f42184924ca2b42a50a4840f1f7d",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/stale-round.json",
    },
    "test-vectors/config-plan-v3/statement-reused.json": {
        "sha256": "7d70429f24e11685ee2ec826619931db18ae236d746616439149a8f7f50b8958",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/statement-reused.json",
    },
    "test-vectors/config-plan-v3/unknown-transition.json": {
        "sha256": "1c3d0c76ffd45fc8dcff38fb3b9f83eda06306118be58099c38db05e89466fdc",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/unknown-transition.json",
    },
    "test-vectors/config-plan-v3/withdraw.json": {
        "sha256": "3712fa189137ec74f1395cd412ccf6a5552af128f65781dd3196d3e62e123350",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/withdraw.json",
    },
    "test-vectors/config-plan-v3/wrong-filer.json": {
        "sha256": "534929fe02a3e2b7a7b88e72496454babd74bc97d31d18d791f0743f22ec4f26",
        "source_repo": "cingulate@2685ae5648023f520b577cee9136275a816e543d (config-plan-vectors-v3)",
        "source_path": "test-vectors/config-plan-v3/wrong-filer.json",
    },
    "test-vectors/config-plan-v2/README.md": {
        "sha256": "9d6355b27da6db50334047adcb34f0d0ab59bff989790c84e83ca54922cff4b2",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/README.md",
    },
    "test-vectors/config-plan-v2/SHA256SUMS": {
        "sha256": "493f853aa668ff337f29eff1499daeaee28e4d9572d9d15825fb93270e484298",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/SHA256SUMS",
    },
    "test-vectors/config-plan-v2/approve.json": {
        "sha256": "9c2af0b8dfcda3f1e26540773116f94ed358b817d8cea8f0c02de6efa5a3104d",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/approve.json",
    },
    "test-vectors/config-plan-v2/change-all-sections.json": {
        "sha256": "526fab87194200954e956de3d6106c5507edd12f0455d301150466f0b2484a44",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/change-all-sections.json",
    },
    "test-vectors/config-plan-v2/decline.json": {
        "sha256": "d39c9ff39f23dfa265a77ef3a4214500a257ffc1205544ca38c546d8455f09be",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/decline.json",
    },
    "test-vectors/config-plan-v2/empty-plan.json": {
        "sha256": "229597289401547c5a188cf9965fcbc5f1c2f2072bdc1b8640ed5866c4247ba2",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/empty-plan.json",
    },
    "test-vectors/config-plan-v2/expiry.json": {
        "sha256": "7ee394affef527100579f75bc161900f343cfe44fe97afbf109a3fde63550032",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/expiry.json",
    },
    "test-vectors/config-plan-v2/filing.json": {
        "sha256": "a82136fd627ccac8aad005048a2b99daba6eb3bed3adb923a02619cdcbe29f21",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/filing.json",
    },
    "test-vectors/config-plan-v2/layer-file-only.json": {
        "sha256": "b62b75bb76e4e26769676cfb65668a02e05ba1fd919a9b6c8970ec86fab4cfec",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/layer-file-only.json",
    },
    "test-vectors/config-plan-v2/malformed-layer-file-old.json": {
        "sha256": "11001e1f9ddf50f3ff5ba1f9aa7a0898088f2479a8013a024120d1bcbcd36ab5",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/malformed-layer-file-old.json",
    },
    "test-vectors/config-plan-v2/missing-apply.json": {
        "sha256": "fa386e6f870ece003269f84bec4268964c41251de60a2017db4c28244ec7f512",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/missing-apply.json",
    },
    "test-vectors/config-plan-v2/missing-statement.json": {
        "sha256": "b0721d67f3d9b36737330be3e62f3e31c351a29c02d3c078df012e9c765fd9bf",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/missing-statement.json",
    },
    "test-vectors/config-plan-v2/over-cap-list.json": {
        "sha256": "5ec16634053e63b884f7183fb4c11cd7dcc7e81e5fdd449d3601915c28db754f",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/over-cap-list.json",
    },
    "test-vectors/config-plan-v2/person-notices-two-rounds.json": {
        "sha256": "7cfcb3cfd27234c112c95fea5099c50b601e2a885ed0b2601a7a4b950f2ea959",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/person-notices-two-rounds.json",
    },
    "test-vectors/config-plan-v2/phone-get.json": {
        "sha256": "c6f33f17014665f50fb037b486d91277df262d09e6c23123c43fed5b0dae2ebc",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/phone-get.json",
    },
    "test-vectors/config-plan-v2/phone-list.json": {
        "sha256": "e175802703038fe0d969e5437371b3b8d007bcba3b7a7bba5c01733c3bfacd35",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/phone-list.json",
    },
    "test-vectors/config-plan-v2/phone-reopened.json": {
        "sha256": "c9a21aaa365e6087fe33a10bd806c65d76cf24a990decfd8fad104e9fd0ede11",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/phone-reopened.json",
    },
    "test-vectors/config-plan-v2/program-only.json": {
        "sha256": "a3497b3089c86da3e2ff2ae91140e24df4a8c8c0285259dbb9778dc756b88ea2",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/program-only.json",
    },
    "test-vectors/config-plan-v2/report-unverified.json": {
        "sha256": "19efd1868e2af4ebd341563fc86fb1f09642271af0fb7e5e8c56c07a2216ae22",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/report-unverified.json",
    },
    "test-vectors/config-plan-v2/requester-await.json": {
        "sha256": "6c8f95a6fcc2ae72f13dbb92a3022f038256fda54a89ef146cd064e4556fff57",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/requester-await.json",
    },
    "test-vectors/config-plan-v2/requester-get.json": {
        "sha256": "000980098ac096dc11c99d52407f48cf9470f1a46570ad1231adccfb2259a906",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/requester-get.json",
    },
    "test-vectors/config-plan-v2/rollback.json": {
        "sha256": "19dd02955e0d31eb7baef5f392c6ce6b5590a4eaa03beffac7384cd71ed91d20",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/rollback.json",
    },
    "test-vectors/config-plan-v2/second-answer.json": {
        "sha256": "7eadeb4ec59e5bee3a96ddc4acd8704a113e87106d96f1526cd3cf4782ae77aa",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/second-answer.json",
    },
    "test-vectors/config-plan-v2/stale-round.json": {
        "sha256": "58b252131856724bdb188c2ac58be971f0b53bbe00b3c32f3762a86d8ab31a4c",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/stale-round.json",
    },
    "test-vectors/config-plan-v2/statement-reused.json": {
        "sha256": "ac2e7e1db9497600512d60f0720d6f0e18e0671a8c05a3dcbc4a2b5ee22e5db2",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/statement-reused.json",
    },
    "test-vectors/config-plan-v2/unknown-transition.json": {
        "sha256": "d09448db6c0d75c280f92703e6c79e2e3617253340de6190bc9785a490b8aa95",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/unknown-transition.json",
    },
    "test-vectors/config-plan-v2/withdraw.json": {
        "sha256": "9a9cd40918c2e9274439f2e69da48ee4873764cee3cd4ec71e6aaef56ea63110",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/withdraw.json",
    },
    "test-vectors/config-plan-v2/wrong-filer.json": {
        "sha256": "0394132c9aa94ce7f0ff1fff29f1cf4f035118fee47a25cac1ddc81df3ce51ff",
        "source_repo": "cingulate@8db69f272990fbc42013c4037c971461085e0c5a (config-plan-vectors-v2)",
        "source_path": "test-vectors/config-plan-v2/wrong-filer.json",
    },
    "test-vectors/config-consent-v3/README.md": {
        "sha256": "df47edaba167f4fe42c498e7956a5da5f25bbea6f62f21f8a5d9717ad12e9236",
        "source_repo": "callosum (production-generated config-consent-v3 vectors)",
        "source_path": "test-vectors/config-consent-v3/README.md",
    },
    "test-vectors/config-consent-v3/SHA256SUMS": {
        "sha256": "139c022cd61dab9bb931ad75193b09d8559fc01f97b2ef232c02291a89553272",
        "source_repo": "callosum (production-generated config-consent-v3 vectors)",
        "source_path": "crates/fed-runtime/src/consent_statement.rs",
    },
    "test-vectors/config-consent-v3/filings.json": {
        "sha256": "2f41c428a4726bc14e4e6d947f4f760428a0c9988ddec944407335c9c01233cf",
        "source_repo": "callosum (production-generated config-consent-v3 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent.rs",
    },
    "test-vectors/config-consent-v3/key-operations.json": {
        "sha256": "50679f981257192a47fd67ab85c47038f38669f0ded380d7669e7af5dd09c5d0",
        "source_repo": "callosum (production-generated config-consent-v3 vectors)",
        "source_path": "crates/fed-runtime/src/consent_key.rs",
    },
    "test-vectors/config-consent-v3/statements.json": {
        "sha256": "2bfa6d626040105c71639b9b0caf2e1c07c2da9622e829b0a53d876954706ee8",
        "source_repo": "callosum (production-generated config-consent-v3 vectors)",
        "source_path": "crates/fed-runtime/src/consent_statement.rs",
    },
    "test-vectors/config-consent-v2/README.md": {
        "sha256": "55671c17ad165d4ad715250d258bb26cbf9df86e33703c214a5c0ea8c7253874",
        "source_repo": "callosum (production-generated config-consent-v2 statement vectors)",
        "source_path": "test-vectors/config-consent-v2/README.md",
    },
    "test-vectors/config-consent-v2/SHA256SUMS": {
        "sha256": "8fd35fc9ecdc707bc3c6c1055bbae380826b0afcb512576a9423c3e4c15a8b04",
        "source_repo": "callosum (production-generated config-consent-v2 statement vectors)",
        "source_path": "crates/fed-runtime/src/consent_statement.rs",
    },
    "test-vectors/config-consent-v2/key-operations.json": {
        "sha256": "45db63ea70082525fb6b0540ca59106def5a4aa36a524f31b5590a97330667b5",
        "source_repo": "callosum (production-generated config-consent-v2 key-operation vectors)",
        "source_path": "crates/fed-runtime/src/consent_key.rs",
    },
    "test-vectors/config-consent-v2/statements.json": {
        "sha256": "0697e48170b4e743cf62d058a520e35852d2ebc8df0c4e7d05980177313ef44b",
        "source_repo": "callosum (production-generated config-consent-v2 statement vectors)",
        "source_path": "crates/fed-runtime/src/consent_statement.rs",
    },
    "test-vectors/config-plan-v1/README.md": {
        "sha256": "11b2ad3b3e815f2591b32343dd5db09d6402cd1b49124c7138f2a014f4afb3c0",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/README.md",
    },
    "test-vectors/config-plan-v1/SHA256SUMS": {
        "sha256": "7050c048711e1ce5a7816a50338d24de1864dff8d7968501bf6c7cd811658fd3",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/SHA256SUMS",
    },
    "test-vectors/config-plan-v1/approve.json": {
        "sha256": "f891946b610bee159bca64500a9aacfeed555e4d3d02a67c2a85b8c24f810637",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/approve.json",
    },
    "test-vectors/config-plan-v1/decline.json": {
        "sha256": "09281ab6b63daa4dac5aca42413a033850f2e2b01ac30c8cc09aef71d3344df6",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/decline.json",
    },
    "test-vectors/config-plan-v1/expiry.json": {
        "sha256": "b114bdbc94922642d233970d57f60524b3c3ec190cad745b4149dc9c00a8c746",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/expiry.json",
    },
    "test-vectors/config-plan-v1/filing.json": {
        "sha256": "e4461a749a2b3f88dadb9a644c3807f736b9cb89a286ac589889c65b00c51e46",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/filing.json",
    },
    "test-vectors/config-plan-v1/missing-statement.json": {
        "sha256": "4c5b3369ee47fe21288ae40e169c45dedb41c8dd7a8e3812d565cca00fc500cf",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/missing-statement.json",
    },
    "test-vectors/config-plan-v1/person-notices-two-rounds.json": {
        "sha256": "63881f4a66ce920aa771f1251bbf812006954f43fb1bcd6935038fca52d5e572",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/person-notices-two-rounds.json",
    },
    "test-vectors/config-plan-v1/phone-get.json": {
        "sha256": "a6d14b7c742e7322f29b8747a9a326f342cd2590f4bbe2dc4740745a0cd7bceb",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/phone-get.json",
    },
    "test-vectors/config-plan-v1/phone-list.json": {
        "sha256": "5e4b6c64806df4a9815132d868c24fa032a83bd5e296cf822e4809eadadfea0d",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/phone-list.json",
    },
    "test-vectors/config-plan-v1/phone-reopened.json": {
        "sha256": "bcc8b5d8b43bff3b4a6a7d659aba28926aa0b7475e4118d968b5742ccf26a13d",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/phone-reopened.json",
    },
    "test-vectors/config-plan-v1/report-unverified.json": {
        "sha256": "8e007df7e99aece985a20b4c923f18f62951254beb9dcdaac592c9bff7a33abd",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/report-unverified.json",
    },
    "test-vectors/config-plan-v1/requester-await.json": {
        "sha256": "d988a722c3126721ebc751ebbbba2b3c4b5d19124cdff26095d60a34bfb0072c",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/requester-await.json",
    },
    "test-vectors/config-plan-v1/requester-get.json": {
        "sha256": "9b0e8357cab2b7f53ad2221177fe475c8170030231e37bb16716b1d0d6537619",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/requester-get.json",
    },
    "test-vectors/config-plan-v1/second-answer.json": {
        "sha256": "83703396b8b5c59ab2380604a8c39491484e1f8592b074f9cedb91219116376c",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/second-answer.json",
    },
    "test-vectors/config-plan-v1/withdraw.json": {
        "sha256": "ac8d7451ffdc56cca4ea3264c5ac58158bfe9ff42850dec1f64d16929ce1c349",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/withdraw.json",
    },
    "test-vectors/config-plan-v1/wrong-filer.json": {
        "sha256": "7aa6e9330ae2cacb4b18d68359461999a836ffe1fce06a18a546c5e2353370fa",
        "source_repo": "cingulate@482799a7 (config-plan-v1)",
        "source_path": "test-vectors/config-plan-v1/wrong-filer.json",
    },
    "test-vectors/consent-v1/consent_v1_request.json": {
        "sha256": "1d90ffbd9d5a282eddb394d1def9b6639012ef8fbee1d07439fda8b95f2a4550",
        "source_repo": "subconscious@9d1b575d95ed0bf1814223911d34cd5085709441 (subc-protocol-v0.37.0)",
        "source_path": "crates/subc-protocol/tests/golden/config_gate/consent_v1_request.json",
    },
    "test-vectors/consent-v1/consent_v1_response_approved.json": {
        "sha256": "172646e54cb08e15af5e9a06364b920c8df040c96a743a9fd57dc523d54bde16",
        "source_repo": "subconscious@9d1b575d95ed0bf1814223911d34cd5085709441 (subc-protocol-v0.37.0)",
        "source_path": "crates/subc-protocol/tests/golden/config_gate/consent_v1_response_approved.json",
    },
    "test-vectors/consent-v1/consent_v1_response_declined.json": {
        "sha256": "0befa0b24b71dde09cd50827972a2efcfc6474172e8275dca3d3e0adcfecddb3",
        "source_repo": "subconscious@9d1b575d95ed0bf1814223911d34cd5085709441 (subc-protocol-v0.37.0)",
        "source_path": "crates/subc-protocol/tests/golden/config_gate/consent_v1_response_declined.json",
    },
    "test-vectors/consent-v1/consent_v1_response_unknown.json": {
        "sha256": "f09c06a7cffb225446b342d6c555f4b504462e8d49f25bf3690a2f134a36758a",
        "source_repo": "subconscious@9d1b575d95ed0bf1814223911d34cd5085709441 (subc-protocol-v0.37.0)",
        "source_path": "crates/subc-protocol/tests/golden/config_gate/consent_v1_response_unknown.json",
    },
    "test-vectors/fed-deferred-tools-v2/README.md": {
        "sha256": "e15148dae6aae0b020da9abb4e331e7212911adaafef57f10bf6a950dea8959c",
        "source_repo": "callosum (fed-deferred-tools-v2, awaiting release tag)",
        "source_path": "test-vectors/fed-deferred-tools-v2/README.md",
    },
    "test-vectors/fed-deferred-tools-v2/SHA256SUMS": {
        "sha256": "d7abfbd20b21b5ec69786c01ff0900ba2538391a062679d453bb0c72cabaa092",
        "source_repo": "callosum (fed-deferred-tools-v2, awaiting release tag)",
        "source_path": "test-vectors/fed-deferred-tools-v2/SHA256SUMS",
    },
    "test-vectors/fed-deferred-tools-v2/tools.jsonl": {
        "sha256": "2a3dc583501a52a3c3c33ff728dac3b170661b5df58bd78589494c437d1a9fa1",
        "source_repo": "callosum (fed-deferred-tools-v2, awaiting release tag)",
        "source_path": "crates/fed-module/src/runtime/deferred_tools.rs",
    },
    "test-vectors/fed-deferred-v1/README.md": {
        "sha256": "f0c82da7d809b83d4da3dd9f2b5d0085ae3e511c31110b39eaa4426f2798859a",
        "source_repo": "callosum (fed-deferred-v1, awaiting release tag)",
        "source_path": "test-vectors/fed-deferred-v1/README.md",
    },
    "test-vectors/fed-deferred-v1/SHA256SUMS": {
        "sha256": "1379318d80183a222fba548501eff7bfe6f7223add1595e34217c379b6919bd0",
        "source_repo": "callosum (fed-deferred-v1, awaiting release tag)",
        "source_path": "test-vectors/fed-deferred-v1/SHA256SUMS",
    },
    "test-vectors/fed-deferred-v1/deferred.jsonl": {
        "sha256": "5322bd4505ed18e557abbcdd9eaa66a1d11f0f629055f81f488bf46b96a6e265",
        "source_repo": "callosum (fed-deferred-v1, awaiting release tag)",
        "source_path": "crates/fed-core/src/catalog.rs",
    },
    "test-vectors/fed-reexport-watch-v2/README.md": {
        "sha256": "8b35a9176041977d07eb7915b556b7b352f6af43198c784bd487edea270dfed7",
        "source_repo": "callosum (fed-reexport-watch-v2)",
        "source_path": "test-vectors/fed-reexport-watch-v2/README.md",
    },
    "test-vectors/fed-reexport-watch-v2/SHA256SUMS": {
        "sha256": "70c776d7b087ff991238d366a16cdc785f847b8fb00386ee4dcdaf3276bcc8c0",
        "source_repo": "callosum (fed-reexport-watch-v2)",
        "source_path": "test-vectors/fed-reexport-watch-v2/SHA256SUMS",
    },
    "test-vectors/fed-reexport-watch-v2/local.json": {
        "sha256": "09cf795a9e153af18853b56520e6e05fbd9cc8b1a365d5e0b050be2bec4d20d1",
        "source_repo": "callosum (fed-reexport-watch-v2)",
        "source_path": "crates/fed-runtime/src/runtime/origin_watch_tests.rs",
    },
    "test-vectors/share-v2/README.md": {
        "sha256": "eaf6663104ce2ff78de4b235cdac87508ffc43d7eae41635c1be4709de844992",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "test-vectors/share-v2/README.md",
    },
    "test-vectors/share-v2/SHA256SUMS": {
        "sha256": "b30f6054d0d0772d84b3e283f2b9c3b633603ecb74330082382eb5f514bf109b",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "test-vectors/share-v2/SHA256SUMS",
    },
    "test-vectors/share-v2/wire.json": {
        "sha256": "cc36e9f47a810d658a52b776e871cf540062ecb321949f92a51678b2c41f93da",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "crates/fed-core/src/session_share_tests.rs",
    },
    "test-vectors/share-v2/admission.json": {
        "sha256": "7ac1786898d33600847598770b5b941b38a2cc5c944a78a139b020a40a1390b6",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "crates/fed-runtime/src/runtime/share_serving_tests.rs",
    },
    "test-vectors/share-v2/budgets.json": {
        "sha256": "b07c091042cdbc131fa4ae44673078fb1a7a7f8c847ad87df99601301af37a43",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "crates/fed-runtime/src/runtime/share_serving_tests.rs",
    },
    "test-vectors/share-v2/negotiation.json": {
        "sha256": "a8e7cc820ecd664be63f718e4071b33ded1facdae707bb4afff40158efac00a0",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "crates/fed-runtime/src/runtime/share_serving_tests.rs",
    },
    "test-vectors/share-v2/lifecycle.json": {
        "sha256": "1190b4965a5ed23ee04f9348bba04a9679aed6605122d5cd79a36a3d273eb086",
        "source_repo": "callosum (share-v2-vectors-v1.1)",
        "source_path": "crates/fed-runtime/src/runtime/share_serving_tests.rs",
    },
    "test-vectors/app-attest-v1/sample-323.json": {
        "sha256": "2558729131a7f21ecf9153e7903cb2ae82811c934177368128282c02dc838197",
        "source_repo": "CKIOS capture from TestFlight 323 on a production iPhone build, 2026-10-27",
        "source_path": "~/Work/Projects/CortexKit-scratch/app-attest-sample/sample-323.json",
    },
    "test-vectors/app-attest-v1/apple-app-attestation-root-ca.der": {
        "sha256": "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932",
        "source_repo": "Apple PKI (https://www.apple.com/certificateauthority/)",
        "source_path": "Apple_App_Attestation_Root_CA.pem, converted to DER",
    },
    "test-vectors/rdv-wire/capabilities-put-replies.json": {
        "sha256": "6b66613edd098e96020ba1ef59f4f7d5a847650a1625aa0db698dcc10b57cb3e",
        "source_repo": "cortexkit-cloud@35b818d (real PUT /v1/device/capabilities replies)",
        "source_path": "test-vectors/rdv-wire/capabilities-put-replies.json",
    },
    "test-vectors/rdv-wire/hub-descriptor.jsonl": {
        "sha256": "0fc296023c900764ac2d28e6b81ac193646924a08233636fe9c27b9a219b6a61",
        "source_repo": "cortexkit-cloud (TypeScript-produced hub descriptor fixtures)",
        "source_path": "workers/rendezvous/test/vectors/hub-descriptor.jsonl",
    },
    "test-vectors/rdv-wire/device-approval-notices.jsonl": {
        "sha256": "b42af5617e6f3fdd0db4d1d5a7bb2e1544265be418a5af6e1119cd153dc30ecb",
        "source_repo": "callosum (production-generated device-approval notices, CLOUD design r3.2)",
        "source_path": "crates/fed-core/src/rdv/approval_notices_tests.rs",
    },
    "test-vectors/rdv-wire/SHA256SUMS": {
        "sha256": "826d07b9ed01cd9f1f5b994bc59dbdab521d1318e0d14a580dd15c2a027a7665",
        "source_repo": "callosum (rdv-wire versioned vectors)",
        "source_path": "test-vectors/rdv-wire/SHA256SUMS",
    },
    "test-vectors/rdv-wire/epoch-push-claims-v1.1.jsonl": {
        "sha256": "41d11d2dc5cf7d1d5085850d82520fe40312674143e6ddffebe407bac06b90f9",
        "source_repo": "callosum (rdv-wire-epoch-push-claims-v1.1, hand-authored)",
        "source_path": "test-vectors/rdv-wire/epoch-push-claims-v1.1.jsonl",
    },
    "test-vectors/rdv-wire/registry-capabilities-v1.1.jsonl": {
        "sha256": "3dfe31f9b0f13e4600b13e9cc6fdc57b1f5a9da81177ef56ac59d2846e65615b",
        "source_repo": "callosum (production-generated registry-capabilities-vectors-v1.1)",
        "source_path": "crates/fed-core/src/rdv/message.rs:registry_capabilities_generated_vectors_match",
    },
    **{
        f"test-vectors/account-deletion/{name}": {
            "sha256": digest,
            "source_repo": "cortexkit-cloud (account-deletion-vectors-v1)",
            "source_path": f"test-vectors/account-deletion/{name}",
        }
        for name, digest in {
            "README.md": "213a9718e86c4406dffd0f0c04f6464c83990d24fc027374fa385b846836ca31",
            "SHA256SUMS": "611708dd772a619a12fa6296e204181c1d5211706c7d1c9045f74a4adfb6cb03",
            "account.json": "30fdb48bbcb91f52439990e7788865392b69bc58f11d2d3a1617a02ea3639d08",
            "rendezvous.json": "d92b4fee2290182bb99480f146580eedbff0d524fe3ce9d3b408bde5fceb97e1",
        }.items()
    },
    **{
        f"test-vectors/device-approval-phone/{name}": {
            "sha256": digest,
            "source_repo": "cortexkit-cloud@c0c37ea0 (device-approval-phone-v1)",
            "source_path": f"test-vectors/device-approval-phone/{name}",
        }
        for name, digest in {
            "README.md": "2eaeaf6a9ed9df3ce7763d6a1caac917501866f73dc1f8f4e47e073fcda69a9c",
            "SHA256SUMS": "5f394a9d9342e475d8ff4847c2e780a047a682f17f42c2f12fdd6533bae46405",
            "generate.py": "66e43ea3e3784b08fa8610c0ce22bb659ca6c5b64619c1115662a1c6eb792bde",
            "phone.json": "05a33e06f4a4d27fc49ea6d5389d6be5ed7346767fd1b74d47932446b861feb2",
            "reads.json": "f57cba51448a66cef6e6b6c36c7d151632cae75308f63729d71d0a4f68d1e29f",
            "requirements.txt": "46f02894b39f89d0b979741ca89157c1490fc4b1c3a136c954aa89ba6bab646d",
            "routes.json": "604c43bdc8782d5b9dc6257da24bb36bb8cf34768d05f6ec37740ba4125ff5fe",
        }.items()
    },
    **{
        f"test-vectors/removals-other-v1.1/{name}": {
            "sha256": digest,
            "source_repo": "cortexkit-cloud (removals-other-v1.1 worker recordings)",
            "source_path": f"removals-other-v1.1/{name}",
        }
        for name, digest in {
            "SHA256SUMS": "bdd96ce3516191f04df2b724745cfdc05634f1f07e20c221ee46a4802d5d10d4",
            "routes.json": "686f637b41eb4d15debaac44a904f1c150853b4f94ffdf132351a6577688bcd1",
        }.items()
    },
    **{
        f"test-vectors/device-host-v1.1/{name}": {
            "sha256": digest,
            "source_repo": "cortexkit-cloud (device-host-v1.1 worker recordings)",
            "source_path": f"device-host-v1.1/{name}",
        }
        for name, digest in {
            "README.md": "5eb52ae4c743273275a5a3c31b5e3e19a69f088cffeecee3b78a234ef37f557b",
            "SHA256SUMS": "a50bb14a3ef9597cbfed22cd8ed1d753c4a33699d7596143f750760212a977e6",
            "routes.json": "4c355e88feeec2b51b99cd2021cb0bc1a8a2c7bbc9f9541f9835f6a469adfeeb",
        }.items()
    },
    "test-vectors/device-approval-server/enroll-flow.json": {
        "sha256": "eee3e6928297eb488970066098e4252bbe8471f737a3d375d102fafaa1aa4a8d",
        "source_repo": "cortexkit-cloud (device-approval-enroll-flow-v1.1)",
        "source_path": "test-vectors/device-approval-server/enroll-flow.json",
    },
    "test-vectors/account-key-v1/README.md": {
        "sha256": "4bba8d0f6ecb677db0fc7b09fdea29b0e7a1dd60c5b6150ecc4be0a80c2e0838",
        "source_repo": "cortexkit-cloud (account-key-v1.1)",
        "source_path": "test-vectors/account-key-v1/README.md",
    },
    "test-vectors/account-key-v1/SHA256SUMS": {
        "sha256": "a045f17816e51aa169436d98466e6b43c25b794dda32be1eb59eea4137d1f910",
        "source_repo": "cortexkit-cloud (account-key-v1.1)",
        "source_path": "test-vectors/account-key-v1/SHA256SUMS",
    },
    "test-vectors/account-key-v1/cases.json": {
        "sha256": "6057d9d1cae7c51172374e58a22c6f5dd84f9eaec853b010ca41d06f9eb5971a",
        "source_repo": "cortexkit-cloud (account-key-v1.1)",
        "source_path": "test-vectors/account-key-v1/cases.json",
    },
    "test-vectors/device-approval-pair/SHA256SUMS": {
        "sha256": "44d1b0ec85861337730af5e34922c87d39ed8c8ccf253d1f5c754ceb9ba02229",
        "source_repo": "cortexkit-cloud (7a1dd2b8)",
        "source_path": "test-vectors/device-approval-pair/SHA256SUMS",
    },
    "test-vectors/device-approval-pair/README.md": {
        "sha256": "7f2d3b40bbd1703d9d5c1423c30747995b111e7ef727eab16052b48829702d5d",
        "source_repo": "cortexkit-cloud (device-approval-pair-vectors-v2)",
        "source_path": "test-vectors/device-approval-pair/README.md",
    },
    "test-vectors/device-approval-pair/pair-flow.json": {
        "sha256": "01de8f1c51113d76ef796216cfe44774e91929926097b42e791939cea23b2a17",
        "source_repo": "cortexkit-cloud (7a1dd2b8)",
        "source_path": "test-vectors/device-approval-pair/pair-flow.json",
    },
    "test-vectors/device-approval-pair/pair-actions.json": {
        "sha256": "16e6504b4c9fcd4bcd78fd04c486bcda993aebf06ab200106abce3881307fce8",
        "source_repo": "cortexkit-cloud (device-approval-pair-vectors-v1)",
        "source_path": "test-vectors/device-approval-pair/pair-actions.json",
    },
    "test-vectors/device-approval-pair/pair-fingerprint.json": {
        "sha256": "e711fcb9051b8c7846c31da8bf1d76e34e0d84d5626a067fe38a2f6c89eee4a3",
        "source_repo": "cortexkit-cloud (device-approval-pair-vectors-v1)",
        "source_path": "test-vectors/device-approval-pair/pair-fingerprint.json",
    },
    "test-vectors/device-approval-pair/pair-possession.json": {
        "sha256": "2f9e3169f5a2f7331a07e3375a07a439eac3d4bf84a79ada0568a2b7f5d3f11b",
        "source_repo": "cortexkit-cloud (device-approval-pair-vectors-v1)",
        "source_path": "test-vectors/device-approval-pair/pair-possession.json",
    },
    "test-vectors/device-approval-pair/pair-proofs.json": {
        "sha256": "4f54c41bbd1c83492808903856af362b8f9e59895dc02a26ef59415797fe6b3f",
        "source_repo": "cortexkit-cloud (device-approval-pair-vectors-v3)",
        "source_path": "test-vectors/device-approval-pair/pair-proofs.json",
    },
    "test-vectors/device-approval-ops-v1/cases.json": {
        "sha256": "5eb008de20c4a3578d41f4477d854281625121ea25513dc6ffc840ff8ca1d57a",
        "source_repo": "callosum (production-generated device-approval management operations v1.3)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.4/cases.json": {
        "sha256": "fb8823e291df25cdeb326f43eb378431e10a6ba22d8ff76bd4b6eba8262fb5fc",
        "source_repo": "callosum (production-generated device-approval management operations v1.4)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.5/cases.json": {
        "sha256": "132fc589001100289d4a90a5d737d29446cb9fa276d347c3c320da2b2fab0858",
        "source_repo": "callosum (production-generated device-approval management operations v1.5)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.6/cases.json": {
        "sha256": "cc5a7674d80816cfef6872d9ef2fac759f41d2791553282be5b6832645c9b2ce",
        "source_repo": "callosum (production-generated device-approval management operations v1.6)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.7/cases.json": {
        "sha256": "09671503a19af0e6a46c99c1180792c7ec5c7f45f5bdabb4b26b3e97f52ebb94",
        "source_repo": "callosum (production-generated device-approval management operations v1.7)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.8/cases.json": {
        "sha256": "8f20172655710f1bfaf9db12c68ea8bfe6aabfbc0b4626a8e69460ce3e8462f6",
        "source_repo": "callosum (production-generated device-approval management operations v1.8)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.9/cases.json": {
        "sha256": "ac51f4bd911914e20973b5dcdea3a79edf1f4850fa83f913a31e426806a25a36",
        "source_repo": "callosum (removal cancellation confirmation v1.9)",
        "source_path": "crates/fed-runtime/src/device_approvals_tests.rs",
    },
    "test-vectors/device-approval-ops-v1.9/README.md": {
        "sha256": "9da0ab16a75b1f0a9efb172387038ee5d66430ffc0271fd1fb3ef51a654ee3f9",
        "source_repo": "callosum (removal cancellation confirmation v1.9)",
        "source_path": "test-vectors/device-approval-ops-v1.9/README.md",
    },
    "test-vectors/device-approval-ops-v1.9/SHA256SUMS": {
        "sha256": "2d2224065fc71a6b131c41b474848ef3f07ca5499961704bc0d4984728f1ee2f",
        "source_repo": "callosum (removal cancellation confirmation v1.9)",
        "source_path": "test-vectors/device-approval-ops-v1.9/SHA256SUMS",
    },
    "test-vectors/declared-operations-v1/cases.json": {
        "sha256": "c71afaa924f388eb5ad9c05b6c297f5852b389df4f4e689ce435eec0b96d9369",
        "source_repo": "callosum (production-generated declared operation switches v1)",
        "source_path": "crates/fed-runtime/src/runtime/declared_operations.rs",
    },
    **{
        f"test-vectors/declared-operations-v2/{name}.json": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated own declared operation switches v2)",
            "source_path": "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs",
        }
        for name, sha256 in {
            "app-refusals": "17f3d4155ce0d79a71087791b6e288a88ebf97edf90fce3348cc718d355dacce",
            "computer-refusals": "17f3d4155ce0d79a71087791b6e288a88ebf97edf90fce3348cc718d355dacce",
            "fingerprint-refusals": "3a4fe5321bc581d2b1261e55338743cd6b2ced6c681522e036d62d72cd0da9f0",
            "release-phone": "062ac7b01beb8a89da9a45777efbc158a4680adadc14c38beeb1635f814dbd7e",
            "required-refusal": "1075cf4d007b1fbf2205955d67c9a88062d72394278569e7bb2fcf99d8754edf",
            "simulator": "871c6490c2911dd7f288c51e3031e756ffd401217d5b9703aefe50c288b8c5cf",
            "undeclared-refusal": "0141816652eadd8b005ab405e098e5f99a7d0f8b8ab40d0e9b07d350ad5e449c",
            "unproven-phone": "871c6490c2911dd7f288c51e3031e756ffd401217d5b9703aefe50c288b8c5cf",
            "watch": "a74e9c78b1d1c5ccbfc7edfa6d12c33a05ecb6939752cbab7398f66e952cfe6b",
        }.items()
    },
    **{
        f"test-vectors/declared-operations-v3/{name}.json": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated declared operation reads and watches v3)",
            "source_path": "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs",
        }
        for name, sha256 in {
            "app-refusals": "6328d5d4f300ee0adaebb9b090d48743948290c39d290cce60b86aea6bd9d0a9",
            "computer-refusals": "6328d5d4f300ee0adaebb9b090d48743948290c39d290cce60b86aea6bd9d0a9",
            "fingerprint-refusals": "0225bbd766cf45ef8c47bdc608b3099b7facf599ea438ebdf9be2ba7d26aaac1",
            "release-phone": "696b7d72e4b5ee05c5f482b2d4bb2077188e87f065fea0b689561050c588ef30",
            "simulator": "2ccf455da57614d58813e2cdb0f9cf5bf25349c5b07d2f8f31c462e1f96e561e",
            "unproven-phone": "2ccf455da57614d58813e2cdb0f9cf5bf25349c5b07d2f8f31c462e1f96e561e",
            "watch": "a74e9c78b1d1c5ccbfc7edfa6d12c33a05ecb6939752cbab7398f66e952cfe6b",
        }.items()
    },
    "test-vectors/local-management-watches-v1/cases.json": {
        "sha256": "9d599c359a0110f1ca2d8b062e7a138967a8b1e9cc7df8c4e4125bcd7061f5c3",
        "source_repo": "callosum (production-generated local management watch sequences v1)",
        "source_path": "crates/fed-runtime/src/management_watch_tests.rs",
    },
    "test-vectors/local-management-watches-v2/cases.json": {
        "sha256": "0969ed67d920bb5536ade4be61c0d02f674b24a137476b48c95fd0e746e6d274",
        "source_repo": "callosum (production-generated local management watch sequences v2.1)",
        "source_path": "crates/fed-runtime/src/management_watch_tests.rs",
    },
    "test-vectors/local-management-watches-v3/cases.json": {
        "sha256": "b5bd9d42ac504572fe37ebf7483ecb00d147ac9e76f20673a3083692a4fc7907",
        "source_repo": "callosum (production-generated local management watch sequences v3)",
        "source_path": "crates/fed-runtime/src/management_watch_tests.rs",
    },
    **{
        f"test-vectors/device-access-v1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated device access vectors v1)",
            "source_path": (
                "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs"
                if name.startswith("own-")
                else "crates/fed-runtime/src/runtime/device_access_tests.rs"
                if name.endswith(".json")
                else f"test-vectors/device-access-v1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "9d45b3d1bc81501f2653225e3b80d8241669b87b7212d04ce9e3e3e02f983818",
            "SHA256SUMS": "bdeb9744bfc9c6df996160919ef860140c56aefaa96697e07f6760b99b29581d",
            "operations.json": "fecd1b91a04ba9fca5db665dd4c804610db5f04fd464a47360531789358d2e35",
            "own-app-refusals.json": "6328d5d4f300ee0adaebb9b090d48743948290c39d290cce60b86aea6bd9d0a9",
            "own-computer-refusals.json": "6328d5d4f300ee0adaebb9b090d48743948290c39d290cce60b86aea6bd9d0a9",
            "own-fingerprint-refusals.json": "0225bbd766cf45ef8c47bdc608b3099b7facf599ea438ebdf9be2ba7d26aaac1",
            "own-release-phone.json": "4dfe4d04b416ac6ea032b8e15ea1eeb2eb495a1f4d814a97f9b754bb3b82024b",
            "own-simulator.json": "a17494a349151b699c1d34d826155c4a5e9d9faa86110c495c4589fa11adc93e",
            "own-unproven-phone.json": "a17494a349151b699c1d34d826155c4a5e9d9faa86110c495c4589fa11adc93e",
            "own-watch.json": "ed72dbf9916af4fd682acdda8a43053eded70bf715396c552822bc0c1e1e80d6",
            "watch.json": "81f389a1a26a13f1992f71d076866ecea8b13373cbd6b632c5fe8865157a1c0e",
        }.items()
    },
    **{
        f"test-vectors/device-access-v1.1/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated device access vectors v1.1)",
            "source_path": (
                "crates/fed-runtime/src/runtime/device_access_tests.rs"
                if name.endswith(".json")
                else f"test-vectors/device-access-v1.1/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "1bd305465d6373a4213dfb31d39bc0114978687536d8653b6981d97309189c5d",
            "SHA256SUMS": "ff3ace8cb78808d17f4b9942b58b7913ad571345532b41d7295a0eb335c6b4b1",
            "catalog-metadata.json": "90b7a2e3e715e1f826c46946e4a9c8a960e46ac512245f99f6ead2d3863c11a7",
        }.items()
    },
    **{
        f"test-vectors/device-access-v1.2/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated device access vectors v1.2)",
            "source_path": (
                "crates/fed-runtime/src/runtime/device_access_tests.rs"
                if name == "access.json"
                else "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs"
                if name == "session.json"
                else f"test-vectors/device-access-v1.2/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "55c30fbe59bfced890ed92964a54e454df55bf8022add718e91ad240e4fc2857",
            "SHA256SUMS": "bc60dc3277847ea1b68eb8bb085288029e0b9354faa0bf9ffeacf011981edfb3",
            "access.json": "2d46330e757cfaa7eb6ba86c7888fa7b102729f172e5d11cc03ea4a02a5d5ea8",
            "session.json": "18bfe5f55567a3838f8e54f1a34b73ef4b697384b1e3200368611220269002f3",
        }.items()
    },
    **{
        f"test-vectors/device-access-v1.3/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated device access vectors v1.3)",
            "source_path": (
                "crates/fed-runtime/src/runtime/device_access_tests.rs"
                if name == "access.json"
                else "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs"
                if name == "session.json"
                else f"test-vectors/device-access-v1.3/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "5bffae60aab7165eae7a929a661066ad4cae7dbc00f673b2f0cd09bfb2c9e9dc",
            "SHA256SUMS": "5ad160846ba51ec31479d6054018b6df363fdde2d1fecb126c2865323fe1a010",
            "access.json": "2d46330e757cfaa7eb6ba86c7888fa7b102729f172e5d11cc03ea4a02a5d5ea8",
            "session.json": "6ec71e3fe3a81afa95d023d24bd940d40095206aff9580c2a4924d1f35a7e0cb",
        }.items()
    },
    **{
        f"test-vectors/device-access-v1.4/{name}": {
            "sha256": sha256,
            "source_repo": "callosum (production-generated device access vectors v1.4)",
            "source_path": (
                "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs"
                if name == "session.json"
                else f"test-vectors/device-access-v1.4/{name}"
            ),
        }
        for name, sha256 in {
            "README.md": "7de17f0abac2115c97a28fb08e8336a3af5187bf921b20bb9e6d5f0de21d8997",
            "SHA256SUMS": "b21a8be9adc7fa8ea331df748b1505b32e7e817b990655a41ba9a68e5de9cd0e",
            "session.json": "f856dd1f48a3ba40dc640c687c60457d24028808a2124da434ac098a105da9aa",
        }.items()
    },
    "test-vectors/device-approval/rendezvous.json": {
        "sha256": "931da5aefc104993d21d66f674caf1b41fa62c0c97c6f7a49bf783c942e2ddf0",
        "source_repo": "callosum (production-generated device-approval vectors v1.1, CLOUD design r3.2 §14)",
        "source_path": "crates/fed-core/src/rdv/device_approval/tests.rs",
    },
    "test-vectors/fed-subscriptions-v1/README.md": {
        "sha256": "e1819e624186b7afb2635b8ab2f81233981ca637c79e2a8e2949e8cea1a4ff37",
        "source_repo": "subconscious@fadfdcf14175622157681d739806d11a256d8991 (fed-subscriptions-v1)",
        "source_path": "vectors/fed-subscriptions-v1/README.md",
    },
    "test-vectors/fed-subscriptions-v1/SHA256SUMS": {
        "sha256": "db7d26a264f2650fc9930f4c3eb7354126418a39a6908cd3fa70526e2f8a1ceb",
        "source_repo": "subconscious@fadfdcf14175622157681d739806d11a256d8991 (fed-subscriptions-v1)",
        "source_path": "vectors/fed-subscriptions-v1/SHA256SUMS",
    },
    "test-vectors/fed-subscriptions-v1/frames.json": {
        "sha256": "92b3be4b40cbe40064271f6b7ccb911c3066345032983907ff1820323656d978",
        "source_repo": "subconscious@fadfdcf14175622157681d739806d11a256d8991 (fed-subscriptions-v1)",
        "source_path": "vectors/fed-subscriptions-v1/frames.json",
    },
    "test-vectors/fed-subscriptions-v1/sessions.json": {
        "sha256": "aef0edb2a8ba45a4abb7ccdba54a0eee1f0bc2c12e385d25923ad04e337e3bd3",
        "source_repo": "subconscious@fadfdcf14175622157681d739806d11a256d8991 (fed-subscriptions-v1)",
        "source_path": "vectors/fed-subscriptions-v1/sessions.json",
    },
    "test-vectors/fed-subscriptions-v1/generate.py": {
        "sha256": "edfeb4d9d16aa56dba5d9292dd6b3b2d963e8d8eab80fd6ee0d171fce6522737",
        "source_repo": "subconscious@fadfdcf14175622157681d739806d11a256d8991 (fed-subscriptions-v1)",
        "source_path": "vectors/fed-subscriptions-v1/generate.py",
    },
    "test-vectors/fed-subscriptions-v1/requirements.txt": {
        "sha256": "94e8b10886a5f0c4d73c5890b6b35def0a04966217f147bc1d2528819c80bf1e",
        "source_repo": "subconscious@fadfdcf14175622157681d739806d11a256d8991 (fed-subscriptions-v1)",
        "source_path": "vectors/fed-subscriptions-v1/requirements.txt",
    },
    "crates/fed-module/tests/fixtures/presence-request-v1/SHA256SUMS": {
        "sha256": "3a0e0206e32c329a99fa155cc282cd922a5364e1f1a2cee697609606c03fa494",
        "source_repo": "subconscious (presence-request-v1-v1)",
        "source_path": "vectors/presence-request-v1/SHA256SUMS",
    },
    "crates/fed-module/tests/fixtures/presence-request-v1/declined.json": {
        "sha256": "b3fd19e6a034b0123ce0668d4a1d4c07585d36f20a3139e58f26293112e80661",
        "source_repo": "subconscious (presence-request-v1-v1)",
        "source_path": "vectors/presence-request-v1/declined.json",
    },
    "crates/fed-module/tests/fixtures/presence-request-v1/unavailable.json": {
        "sha256": "069550bc0a12a40b82d7fae09da708ac85429628e496058403d9486dca2c64e9",
        "source_repo": "subconscious (presence-request-v1-v1)",
        "source_path": "vectors/presence-request-v1/unavailable.json",
    },
    "crates/fed-module/tests/fixtures/presence-request-v1/verified.json": {
        "sha256": "c7d91cdab9fc7ba8113896235f93c0638a35ce37c7e56d1331767b829951fd48",
        "source_repo": "subconscious (presence-request-v1-v1)",
        "source_path": "vectors/presence-request-v1/verified.json",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/README.md": {
        "sha256": "3a3de5683f70f3c3c0ef23bf5a7ef125b7473bb9a8be32488430d46e04879aae",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/README.md",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/SHA256SUMS": {
        "sha256": "de66aa152ff67c45868a2049c5519ffa9fa30234b6dde574e91bb5b384054e3c",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/SHA256SUMS",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/answered-elsewhere.json": {
        "sha256": "9a1ef86fde8227be540cf1d1cdaace2e9781f63975be4c348acb2342c0243e1f",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/answered-elsewhere.json",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/counted-no.json": {
        "sha256": "d6fa86619c5e99c18fc15b31716541f4dc9a92d1d905755328f7a2c5acf279d9",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/counted-no.json",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/counted-yes.json": {
        "sha256": "06ae948fcbb2f3828fec5e46d16f032cf21bda7a60381afed0eb6f08b7de6041",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/counted-yes.json",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/invalid-proof.json": {
        "sha256": "d3264a7a7745b808463d7818103756a1d8ed8b97ab255f1fb8ddca111614e99b",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/invalid-proof.json",
    },
    "crates/fed-module/tests/fixtures/presence-result-v1/waiting-key.json": {
        "sha256": "c6d92aa20b939e0ae9a2587599ebde039fd3525c04071484199c3965673cd353",
        "source_repo": "subconscious (presence-result-v1)",
        "source_path": "vectors/presence-result-v1/waiting-key.json",
    },
    **{
        f"crates/fed-module/tests/fixtures/server-describe-operator-prompt-v1/{name}": {
            "sha256": digest,
            "source_repo": "subconscious@53e8ba1af (server-describe-operator-prompt-v1)",
            "source_path": f"vectors/server-describe-operator-prompt-v1/{name}",
        }
        for name, digest in {
            "SHA256SUMS": "64a6280db005789abd1b953a70928de3ded435a498d42cb1d1930be295b1dcd5",
            "legacy.json": "59c4f9aedad465b7ecef342240db9deec620fc59480ee6073c6f66567597a87c",
            "not-possible-no-polkit.json": "d75e15b935205aa261dabf8d36d956411e15a2ba851aa68bba9942fa619be715",
            "not-possible-root.json": "3752bef346c7d35ea4329daf1ba8a526479b550d31577e811126b982650c977e",
            "password-missing.json": "06073f0c7eec9d1e9e3d82a5f47b38ae88a783cac356aa6bf9e5808f0ff094d6",
            "ready.json": "498bf6c210b835ee2722ea9dcec9dac8f1047e4e6ffc8f4229be3f284c681b64",
            "setup-required-old-rule.json": "fad29f19d8b607b512975fa6332b711502f7c891687a9010a87fe2aed1769865",
            "setup-required.json": "8e6a94bcde238a7f366a2ead0545620279e25226631556d6b685ff9147d5a737",
        }.items()
    },
    **{
        f"crates/fed-module/tests/fixtures/claustrum-fleet-revoke-v1/{name}": {
            "sha256": digest,
            "source_repo": "claustrum@d5ac28ea (fleet-revoke-v1)",
            "source_path": f"crates/credentials-module/tests/fixtures/fleet-revoke-v1/{name}",
        }
        for name, digest in {
            "README.md": "0484ad9bde4208ce870a969d91ad83b4cecca519a2c547d38d6f1c6bf3f6da57",
            "SHA256SUMS": "5e04cd962de7381f99fd6ca534a1d4b7cade5ebeb0a12db7d9ac743c55cd50be",
            "cases.json": "8bd1160a0768ccfce20b7f90f11a1d198fa1bf5e91def066c02ab230591a5658",
        }.items()
    },
    "crates/fed-module/tests/fixtures/claustrum-approver-tap-key-v1/samples.json": {
        "sha256": "0be4d7d5980b4a5bc1b098d7e70a971dfdc6737bf746116846f5d9164f8878a8",
        "source_repo": "claustrum (sample set approver-tap-key-v1)",
        "source_path": "crates/credentials-module/tests/fixtures/approver-tap-key-v1/samples.json",
    },
    "crates/fed-module/tests/fixtures/plexus-shared-dont-allow-writing-v1/fleet-deny-sign.json": {
        "sha256": "bf0194bf659aade969a37b89206597ed0772b3b5126410930173d0d6f9eb5918",
        "source_repo": "plexus (sample set shared-dont-allow-writing-v1)",
        "source_path": "crates/plexus-module/tests/fixtures/shared-dont-allow-writing-v1/fleet-deny-sign.json",
    },
    **{
        f"crates/fed-module/tests/fixtures/plexus-fleet-guard-replies-v1/{name}": {
            "sha256": digest,
            "source_repo": "plexus (tag fleet-guard-replies-v1)",
            "source_path": f"crates/plexus-module/tests/fixtures/fleet-guard-replies-v1/{name}",
        }
        for name, digest in {
            "README.md": "752adeecba50eedcb76aa7566b201860d7ffd3e240e810efc30a95fda7b14198",
            "SHA256SUMS": "298a68102f15da8ae63fa7e7071bec0d282d1018c84e304fb6c540c4b2e5bc62",
            "keybook.json": "e75289b40d3c35b5f07d1eea635367bcf87a63f60fee8a27b9c7f786de584539",
            "record-deliver-grant.json": "4804ba4fa626cce6842abe18e8c2c622b067129ba6d04df7b524b5333f2f997b",
            "record-deliver-repeat.json": "1bc7207a6cb25ff9e848d61c8573d82052e233b8c8df5f65976a0556d7aa3b05",
            "record-deliver-revoke.json": "b1df2729ecd168feae0ed06532eac1d8e5649998018b7afb62caf20ae442cffe",
            "record-deliver-unknown-signer.json": "5188f1a075adbfa383312c724268ae5f03b0d916ed6271bfeb7964c542f87232",
            "records-caught-up.json": "ab747175cf0a52a5979e7e993183cf92c88711cf8ffa9d5e27669cd223c0fa7f",
            "records-held-empty.json": "582303e824d1ed66dbc2e7f966e2040bce79f35923bfe0ef3f9431af0457e528",
            "records-held-one-page.json": "65f939843da312df870d6ce086b5dfa45952f8de91e2e3fd87d7aada3e5166e2",
            "records-held-page-1.json": "423ce01d60febe063c01272ebe639acd2d595d5624620b577a9b72c9ee88db2b",
            "records-held-page-2.json": "582926b36bcce86822017ba2f8d4f317e0c99d34e9e6fb7514b5b4d7a45d3620",
        }.items()
    },
    **{
        f"crates/fed-module/tests/fixtures/claustrum-fleet-deny-sign-v1/{name}": {
            "sha256": digest,
            "source_repo": "claustrum (tag fleet-deny-sign-v1)",
            "source_path": f"crates/credentials-module/tests/fixtures/fleet-deny-sign-v1/{name}",
        }
        for name, digest in {
            "README.md": "6f674515e688f4b5c33adafa851c9015801c6979ce0d9fd7c354c5bc89b71cdc",
            "SHA256SUMS": "57adebfc2aeae75fc5e3b2cdd237185aa98144ee1ebce01b5862e0938de31e56",
            "cases.json": "2ec32d53bc49a821cfa156dee359510a0d63220692ca53ad49887736804c07a5",
        }.items()
    },
    **{
        f"crates/fed-module/tests/fixtures/ck-hub-join-stream-v1/{name}": {
            "sha256": digest,
            "source_repo": "subconscious@9a11a5ad8e8f49355b02ba08629eb6b89bba9df7 (ck-hub-join-stream-v1-v1.0)",
            "source_path": f"vectors/ck-hub-join-stream-v1/{name}",
        }
        for name, digest in {
            "both-empty-stays.jsonl": "6ca4be7332452a6909ae65bda829c99294f36acafe1e1a3171037def0e2d715d",
            "continues.jsonl": "da0fe4524e61ea4cc5303a418aa1b335baccfd42d973730efd91b31ad860098a",
            "empty-yes.jsonl": "e3dc620af47a5f198fb13075ced14df3cd618773989fc52c46710f63eb52b2ac",
            "not-now-after-report.jsonl": "1099d5b5ad795bd2444136cd39c03e508ab04a71b680425d2fd36e77c7b6ca30",
            "other-computer-silent.jsonl": "f4dd554cd1d94cda609a8cbd71b52b569ec0efba792f6430853f85ef0add4490",
            "stdin-closed.jsonl": "f7d4a8c79ccc19877f64dfe4556dbf77af381f9bf0ff4e9cf79fe6e9047fe0e0",
        }.items()
    },
    "test-vectors/fed-pairing-v1/README.md": {
        "sha256": "7ddef7289b1940c7929b3c1b6b5c3490a4399a048374502e50ebcbdd53820726",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/README.md",
    },
    "test-vectors/fed-pairing-v1/SHA256SUMS": {
        "sha256": "537138af3bced55bd32e8c1dd3ab70d365fdcf03b44dbef8bba9b419062be2b6",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/SHA256SUMS",
    },
    "test-vectors/fed-pairing-v1/bip39-english.txt": {
        "sha256": "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/bip39-english.txt",
    },
    "test-vectors/fed-pairing-v1/frames.json": {
        "sha256": "5cb0d3347d15b3cf4f258d73be82a70c28436f3b824a9183048f01c4c5db2c45",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/frames.json",
    },
    "test-vectors/fed-pairing-v1/generate.py": {
        "sha256": "18a8473fbe805ded06401698b366acab17547dcd76f0653810bfb48142cc492f",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/generate.py",
    },
    "test-vectors/fed-pairing-v1/handshakes.json": {
        "sha256": "06d2664cbc291fd68ac95ea5c6921497d05184f9e98d8a81ff4d673f8adc37d0",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/handshakes.json",
    },
    "test-vectors/fed-pairing-v1/qr.json": {
        "sha256": "5c961109dd18ed571f4aeaa6e4ad0892c1fd0eb2ff90e73ce7900daa8605ab73",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/qr.json",
    },
    "test-vectors/fed-pairing-v1/requirements.txt": {
        "sha256": "94e8b10886a5f0c4d73c5890b6b35def0a04966217f147bc1d2528819c80bf1e",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/requirements.txt",
    },
    "test-vectors/fed-pairing-v1/responder.json": {
        "sha256": "6a5e7d4f1c2bb5e17ca3c2b28aabe4cc280ddcca2b528cc9ca42a5353d01154f",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/responder.json",
    },
    "test-vectors/fed-pairing-v1/words.json": {
        "sha256": "371b0e22161820f041a9779e25be48057f2c179c9ee34868374fe410bb9bf6e8",
        "source_repo": "subconscious@a71aae3996241b0ad1912f4902990b31da6fb64d (fed-pairing-v1.2)",
        "source_path": "vectors/fed-pairing-v1/words.json",
    },
    "test-vectors/framed-body-v1/README.md": {
        "sha256": "1b07d1177b9393af34138f5633380a206e3801dad9f55c242531f5f198ebdedd",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/README.md",
    },
    "test-vectors/framed-body-v1/SHA256SUMS": {
        "sha256": "25ee34f5bebaa9d52a954d287c079bc68130355a9f85f16e3ea9b6f7f3914d36",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/SHA256SUMS",
    },
    "test-vectors/framed-body-v1/array-head.bin": {
        "sha256": "184b15364480067894b3c12af2f4d5932163ecda7d47d9e865b5ed5581976c36",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/array-head.bin",
    },
    "test-vectors/framed-body-v1/cases.json": {
        "sha256": "33837329f20b2a328507b585d459df6d685a79c1d1eabf4d34e221855c2fb718",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/cases.json",
    },
    "test-vectors/framed-body-v1/empty-head.bin": {
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/empty-head.bin",
    },
    "test-vectors/framed-body-v1/empty-payload.bin": {
        "sha256": "fc1212e550a498c567b71fa295f8b53100dc88996d7e38d9cdf86f4d198c4256",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/empty-payload.bin",
    },
    "test-vectors/framed-body-v1/fed-call-header.json": {
        "sha256": "f834642ccd6267900e901826a0ebb9a0c5ff801fa66d78cf633f01b005fec6a2",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/fed-call-header.json",
    },
    "test-vectors/framed-body-v1/fed-call.bin": {
        "sha256": "a224bbced2a989fa54e687e9df5946409a7931a8eb1f6921a36182bfa84bce7b",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/fed-call.bin",
    },
    "test-vectors/framed-body-v1/generate.py": {
        "sha256": "7ab60e94bb42117c921aad726e1c28694b280b13cdec6d5142206fb257c27348",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/generate.py",
    },
    "test-vectors/framed-body-v1/manifest-declared.json": {
        "sha256": "6de8cbbf031c36d1e86063100af7ab543e449165f648657353f30a8a898ee55f",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/manifest-declared.json",
    },
    "test-vectors/framed-body-v1/manifest-max-payload.json": {
        "sha256": "70df5b807ae3981da116a3e7bb9bbbef61a48034b64842ed6a4d19cf94e79d9b",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/manifest-max-payload.json",
    },
    "test-vectors/framed-body-v1/manifest-over-max-payload.json": {
        "sha256": "8f996114c823d2ec1a10621b5cacd31204041e27d9e77b48578211ab9711baa9",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/manifest-over-max-payload.json",
    },
    "test-vectors/framed-body-v1/manifest-unknown-operation.json": {
        "sha256": "f65477422ed66fe6588a28c445210746d74aeb900df4ee82d834e003a90dd5d7",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/manifest-unknown-operation.json",
    },
    "test-vectors/framed-body-v1/manifest-watch-payload.json": {
        "sha256": "c33b6837e6bfe32db2f6f7d74d6430af1071fba13b16987847b1e141afb8e6b9",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/manifest-watch-payload.json",
    },
    "test-vectors/framed-body-v1/manifest-zero-payload-limit.json": {
        "sha256": "9a164a6788351a54d6c4dabbdb65104fd3f5e2d531fb079c6254f93b8f986b8a",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/manifest-zero-payload-limit.json",
    },
    "test-vectors/framed-body-v1/max-head.bin": {
        "sha256": "dff1bddf1c7badee65d1af861db49c4bd0aab19c7cc9bde2f9014e94a37ff2c1",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/max-head.bin",
    },
    "test-vectors/framed-body-v1/non-json.bin": {
        "sha256": "e742abc7c8651d42db9d6572cba14b1ce6b7d7f21229cdb399d1f8bdc09ebf65",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/non-json.bin",
    },
    "test-vectors/framed-body-v1/opaque-payload.bin": {
        "sha256": "fe627c665a389b879a98e1699b94d353c649de2bd4a9c497255afcf7b33b7b38",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/opaque-payload.bin",
    },
    "test-vectors/framed-body-v1/oversized-head.bin": {
        "sha256": "76cc5805dab9b4eacefdb477f498020fd82bccdbc9c6a2d9ce10586ac85512b4",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/oversized-head.bin",
    },
    "test-vectors/framed-body-v1/requirements.txt": {
        "sha256": "bc7073baca217e4ae43d9584045fa397cb4613df8fd5162dc0f3a579e95601e9",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/requirements.txt",
    },
    "test-vectors/framed-body-v1/short-body.bin": {
        "sha256": "709e80c88487a2411e1ee4dfb9f22a861492d20c4765150c0c794abd70f8147c",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/short-body.bin",
    },
    "test-vectors/framed-body-v1/small.bin": {
        "sha256": "45022451f7bb3a28de591f8865684af17fc32441c65324ffd31cb7354ef428b4",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/small.bin",
    },
    "test-vectors/framed-body-v1/truncated-head.bin": {
        "sha256": "a0051ef98b827c0a900896ec177b2910eaed7d50616f9dc2aaadc623b8ee92db",
        "source_repo": "subconscious@bcf6d22ca32d37c5859dca87ff3bfdb5f419239f (subc-protocol-v0.32.12)",
        "source_path": "vectors/framed-body-v1/truncated-head.bin",
    },
    "test-vectors/rendezvous-renewal/renewal.json": {
        "sha256": "db64c094b196eff84e75b1b411cf6b86b8e3c8c356baf0d1e877fe6773356edf",
        "source_repo": "cortexkit-cloud@35212bd0db6647fd805f26f4ef76e2269931452b (renewal-vectors-v1)",
        "source_path": "test-vectors/rendezvous/renewal.json",
    },
    "test-vectors/rendezvous-renewal/README.md": {
        "sha256": "79914c123c618bfceca2345b4c4406bf847951834b202e9a663aeb06126e0d84",
        "source_repo": "cortexkit-cloud@35212bd0db6647fd805f26f4ef76e2269931452b (renewal-vectors-v1)",
        "source_path": "test-vectors/rendezvous/README.md",
    },
    "test-vectors/device-name-put-v1/name-put-replies.json": {
        "sha256": "81bc402e818b873aa0b5fe74504b0f26a4708be1d2603d878b95ff8289ce37bc",
        "source_repo": "cortexkit-cloud@84e8092f",
        "source_path": "test-vectors/rendezvous/name-put-replies.json",
    },
    "test-vectors/device-name-put-v1/README.md": {
        "sha256": "ff3a812b445f2706da1bfbb342bdb6e6260272d71b3f1d641297789e4735c3ce",
        "source_repo": "callosum (device-name-put-v1 vectors)",
        "source_path": "test-vectors/device-name-put-v1/README.md",
    },
    "test-vectors/device-name-put-v1/SHA256SUMS": {
        "sha256": "961ace56d65071ecf88ea96e6dc1d36906f1d6cb2282d9c65db480f7e41f418a",
        "source_repo": "callosum (device-name-put-v1 vectors)",
        "source_path": "test-vectors/device-name-put-v1/SHA256SUMS",
    },
    "test-vectors/device-names-v1/device-names.json": {
        "sha256": "223b37ee4960e8b735c1ac35b57d21530021dee1095d98b78fe853a1c5e02c6a",
        "source_repo": "cortexkit-cloud (device-names-v1)",
        "source_path": "test-vectors/rendezvous/device-names.json",
    },
    "test-vectors/device-names-v1/README.md": {
        "sha256": "3a764060c9992c20f97cc37bf68e4df018ce82f5ef594247a13547dd50ca8caa",
        "source_repo": "callosum (device-names-v1 vectors)",
        "source_path": "test-vectors/device-names-v1/README.md",
    },
    "test-vectors/device-names-v1/SHA256SUMS": {
        "sha256": "6010db6a0b3355e1b4fa676819d880a2ea8065f7d9cdb299cf8a67127baccb6d",
        "source_repo": "callosum (device-names-v1 vectors)",
        "source_path": "test-vectors/device-names-v1/SHA256SUMS",
    },
    "test-vectors/rename-ops-v1/README.md": {
        "sha256": "d185ab4504fc8cf9421bb19b4fa11e0f975e41afb26589314a216d6ea71a6742",
        "source_repo": "callosum (rename-ops-v1 vectors)",
        "source_path": "test-vectors/rename-ops-v1/README.md",
    },
    "test-vectors/rename-ops-v1/SHA256SUMS": {
        "sha256": "cb9b52767e06ba5f66599bbeb13fbb5f9f35ae974acc9757d9fc649e7544c3f5",
        "source_repo": "callosum (rename-ops-v1 vectors)",
        "source_path": "test-vectors/rename-ops-v1/SHA256SUMS",
    },
    "test-vectors/rename-ops-v1/ops.json": {
        "sha256": "0f3f1c1bb9d91f46f27cb9464352a84b5581ad597e3018e184e3014341661d3b",
        "source_repo": "callosum (production-generated rename-ops-v1 vectors)",
        "source_path": "crates/fed-runtime/src/rdv_control/rdv_control_tests.rs",
    },
    **{
        f"test-vectors/computer-page-v1/{name}": {
            "sha256": digest,
            "source_repo": "callosum (production-generated computer-page-v1 vectors)",
            "source_path": (
                "crates/fed-runtime/src/runtime/phone_page_vectors_tests.rs"
                if name == "vectors.json"
                else f"test-vectors/computer-page-v1/{name}"
            ),
        }
        for name, digest in {
            "README.md": "224a506179dbc48403262caca725c2a1e901c766922371fdd73549db5fce376a",
            "SHA256SUMS": "6e75b895e52ed3c63f548482e00d4e01c858c1c36e90f23e38ea9aff03412ad4",
            "vectors.json": "cc3badc2f8016600101e50cc0e4e266d5db6cd1890142d87388eaf27c54964f1",
        }.items()
    },
    "test-vectors/paired-devices/cases.json": {
        "sha256": "9bf5afa89ce776252e8a0e7bbadefe83799bda111da97748dce6349414f30901",
        "source_repo": "callosum (production-generated paired-devices vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v2/README.md": {
        "sha256": "e05047504fc4d4bdf8c83efbfe617261638621848cc82fd809232f17ef036522",
        "source_repo": "callosum (production-generated paired-devices-v2 vectors)",
        "source_path": "test-vectors/paired-devices-v2/README.md",
    },
    "test-vectors/paired-devices-v2/SHA256SUMS": {
        "sha256": "f8bd11a8ee65c2c214c7c8da28313245b040c010e58b2979839c6cd576109097",
        "source_repo": "callosum (production-generated paired-devices-v2 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v2/cases.json": {
        "sha256": "118d4257915d6bbaa82c496e57f41dd84522f128ac406e2012d5dc14f7964102",
        "source_repo": "callosum (production-generated paired-devices-v2 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v3/README.md": {
        "sha256": "a8858480c711b9afa5546e3a61f77f6a95701ab59bb226d77c2510b717c8e03d",
        "source_repo": "callosum (production-generated paired-devices-v3 vectors)",
        "source_path": "test-vectors/paired-devices-v3/README.md",
    },
    "test-vectors/paired-devices-v3/SHA256SUMS": {
        "sha256": "aa8ad1d5632b098b9c1aaf9591c2cd2bec4e734bcde4022e21a7a323942f107e",
        "source_repo": "callosum (production-generated paired-devices-v3 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v3/cases.json": {
        "sha256": "c8d21ca184a881b9db2a8ed3631ae0b7d1ce84cd7f143a7a499f33419ca81f7e",
        "source_repo": "callosum (production-generated paired-devices-v3 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v4/README.md": {
        "sha256": "6532994dbee70299056d57300fb6fedec14662714c86544afd01a5b8fd31a2b5",
        "source_repo": "callosum (production-generated paired-devices-v4 vectors)",
        "source_path": "test-vectors/paired-devices-v4/README.md",
    },
    "test-vectors/paired-devices-v4/SHA256SUMS": {
        "sha256": "6c1f793de42b5bd51e3c9df8aeff94e187d7b13eb920445f5e09449b111d0a5f",
        "source_repo": "callosum (production-generated paired-devices-v4 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v4/cases.json": {
        "sha256": "446220b79f6989bf0e6fc802de0e98626a01d4ca7078804ac36dc1c00147d770",
        "source_repo": "callosum (production-generated paired-devices-v4 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v5/README.md": {
        "sha256": "fc71886bfa604285ebffc0b5cec515e3d9bf601e32bb8069149ae0e8dd57b39b",
        "source_repo": "callosum (production-generated paired-devices-vectors-v5.0)",
        "source_path": "test-vectors/paired-devices-v5/README.md",
    },
    "test-vectors/paired-devices-v5/SHA256SUMS": {
        "sha256": "f7000d0c00ed5cedecff09f71f5d8925b3987d7c8ef002352d40d2f4d4c11542",
        "source_repo": "callosum (production-generated paired-devices-vectors-v5.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v5/cases.json": {
        "sha256": "e8a3935682e1931db20c1206ff282c9e2b95bdc26e5d03594a5d8cceff3de374",
        "source_repo": "callosum (production-generated paired-devices-vectors-v5.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v6/README.md": {
        "sha256": "8f8b8762655d57b94305ab0dd5ac164d92524cee335bf6333b4882cb31017a20",
        "source_repo": "callosum (production-generated paired-devices-vectors-v6.0)",
        "source_path": "test-vectors/paired-devices-v6/README.md",
    },
    "test-vectors/paired-devices-v6/SHA256SUMS": {
        "sha256": "040b01654754d799f714957166c10531a6cedee52d5e62cb24d7859d418c50f3",
        "source_repo": "callosum (production-generated paired-devices-vectors-v6.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v6/cases.json": {
        "sha256": "cea4110cb2c1fc5c81e85a939787877aff40e785c32b2004d1ecd22c3e0affbc",
        "source_repo": "callosum (production-generated paired-devices-vectors-v6.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v7/README.md": {
        "sha256": "d1603bace8f66727bde25c677bce4c15bf43e0d5f534bdc29eb21e05e29ee885",
        "source_repo": "callosum (production-generated paired-devices-vectors-v7.0)",
        "source_path": "test-vectors/paired-devices-v7/README.md",
    },
    "test-vectors/paired-devices-v7/SHA256SUMS": {
        "sha256": "e14ec2649cdaf8c79e62aed56d4b31081f295ccd22a23fce6ac90c36a2b3a4bc",
        "source_repo": "callosum (production-generated paired-devices-vectors-v7.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v7/cases.json": {
        "sha256": "b50101b109dc1da258b24410c569d291e8c58a61bcffa9b00cf74c0d022a3af2",
        "source_repo": "callosum (production-generated paired-devices-vectors-v7.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v8/README.md": {
        "sha256": "407c2c79a3a123582b9fee03d0944e6691f747d54db94ccfe78648e0b87ef946",
        "source_repo": "callosum (production-generated paired-devices-vectors-v8.0)",
        "source_path": "test-vectors/paired-devices-v8/README.md",
    },
    "test-vectors/paired-devices-v8/SHA256SUMS": {
        "sha256": "f83277825a37ca4484ff46d0fe524d66a3d1357fab984bc0e454e4fa9770b22b",
        "source_repo": "callosum (production-generated paired-devices-vectors-v8.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v8/cases.json": {
        "sha256": "664457f0ef82e73dd70ac368b776130bc38451449b56dbd24d776a7d88342256",
        "source_repo": "callosum (production-generated paired-devices-vectors-v8.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v9/README.md": {
        "sha256": "3dfa1bf8213c715cabbe10ede1eb0d1462cbde0dd9d0d1c3ff10c923352d7799",
        "source_repo": "callosum (production-generated paired-devices-vectors-v9.0)",
        "source_path": "test-vectors/paired-devices-v9/README.md",
    },
    "test-vectors/paired-devices-v9/SHA256SUMS": {
        "sha256": "42183d3666be7626adcd8b4c10c922ecfece3768629ed8a1aa7a61611685b2c1",
        "source_repo": "callosum (production-generated paired-devices-vectors-v9.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v9/cases.json": {
        "sha256": "c5fa55def32d8396d3bbec83110cc3e867d5ddb7f62aa69c85755ce6df0a3adf",
        "source_repo": "callosum (production-generated paired-devices-vectors-v9.0)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v10/README.md": {
        "sha256": "37656345d305081f9f47e82d0e83eddf75fac89b391244e82146be64df37f390",
        "source_repo": "callosum (production-generated paired-devices-v10 vectors)",
        "source_path": "test-vectors/paired-devices-v10/README.md",
    },
    "test-vectors/paired-devices-v10/SHA256SUMS": {
        "sha256": "1f40009ed47ad6cff059c182bff0970d20e6238363435fd3fdc689cd584d034e",
        "source_repo": "callosum (production-generated paired-devices-v10 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v10/cases.json": {
        "sha256": "8cf548b403f8137f8caab42f8f7cf41a5936fab6a7dc37e3e2716267412f2fbd",
        "source_repo": "callosum (production-generated paired-devices-v10 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v11/README.md": {
        "sha256": "f7ef201366c4513e2a6bc8c65199d0cf90fe8ee2eaf904735ed22c0f965b12ad",
        "source_repo": "callosum (production-generated paired-devices-v11 vectors)",
        "source_path": "test-vectors/paired-devices-v11/README.md",
    },
    "test-vectors/paired-devices-v11/SHA256SUMS": {
        "sha256": "3be9eca415d5bbd6f98c3443513dab26fae188d3998f93bc722946c17d7fd1d1",
        "source_repo": "callosum (production-generated paired-devices-v11 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/paired-devices-v11/cases.json": {
        "sha256": "5e0c5d94a2820c4e6ebd2388bc922e034290ded376c5744d38564c0436051735",
        "source_repo": "callosum (production-generated paired-devices-v11 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    **{
        f"test-vectors/{folder}/{file}": {
            "sha256": digest,
            "source_repo": f"callosum (production-generated {folder} vectors)",
            "source_path": (
                f"test-vectors/{folder}/{file}" if file == "README.md"
                else f"crates/fed-runtime/src/{source}"
            ),
        }
        for folder, source, hashes in [
            ("paired-devices-v12", "paired_devices_read/tests.rs", {
                "README.md": "9d74bd13cb41de07787a693a6a90bf68962504dfb87f58c0831e9d90dc9b694a",
                "SHA256SUMS": "f6c34edf9816f4488411cb993d5ce38b19fd38a906d011eda81d77df51f57afd",
                "cases.json": "5e88cb9a1af730c2c40a94964c16e91d53cb0a5a665c1363b7442766088b289e",
            }),
            ("key-book-removed-v3", "fleet_carrier/removed_tests.rs", {
                "README.md": "1fac4fe7b6556665faf9ded030eca1c85525c0b57e7d3756aea7671a9c89f837",
                "SHA256SUMS": "b5617f743a26127eef76770c7660a5a67768e2dfdb0e1c130e857d0278025a22",
                "cases.json": "20d80723b5020d3664d94806b21954c470700ae61adb839096789969d4cb8582",
            }),
            ("shared-permissions-use-v1", "fleet_carrier/removed_tests.rs", {
                "README.md": "cb957dce15b8826569c1fe6e2c363372091344643481d501ef023c8bcf6dc96f",
                "SHA256SUMS": "ab794239300f3ae943b8e8d0c8a2bd1d3a71aa2863cd7922396624b4c3af2bd3",
                "cases.json": "107e826720800520d12464f5370ea0b540e80ef049277965a819a8464e10caea",
            }),
        ]
        for file, digest in hashes.items()
    },
    "test-vectors/key-book-removed-v1/README.md": {
        "sha256": "c40b44aad6e037ce6ec2bdcebdad7aae60ef696d1d3d8f4040dea1eabdef3c94",
        "source_repo": "callosum (production-generated key-book-removed-v1 vectors)",
        "source_path": "test-vectors/key-book-removed-v1/README.md",
    },
    "test-vectors/key-book-removed-v1/SHA256SUMS": {
        "sha256": "0ca27be84dc1e6a396f16a64f7fc0e96f14e28cabb2218367aa59e257b7b9470",
        "source_repo": "callosum (production-generated key-book-removed-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/removed_tests.rs",
    },
    "test-vectors/key-book-removed-v1/cases.json": {
        "sha256": "7aeee9807363a7b45e78e3eb6df1ca5ac6c6f5cb9524de49d809da9f66cc8aa3",
        "source_repo": "callosum (production-generated key-book-removed-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/removed_tests.rs",
    },
    "test-vectors/key-book-removed-v2/README.md": {
        "sha256": "77ee81c219ed58a01d26c19bd1673233fcae13ea0705b32ceb36f2cc9b2ff6f1",
        "source_repo": "callosum (production-generated key-book-removed-v2 vectors)",
        "source_path": "test-vectors/key-book-removed-v2/README.md",
    },
    "test-vectors/key-book-removed-v2/SHA256SUMS": {
        "sha256": "019c3b933be82b70d214ef8ff73935752f54a1199145addc1690acca40ec5d38",
        "source_repo": "callosum (production-generated key-book-removed-v2 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/removed_tests.rs",
    },
    "test-vectors/key-book-removed-v2/cases.json": {
        "sha256": "084b8bc7695140d51a1411b2655def3745acf6ff3d35587455d24c7fb5d1fe9f",
        "source_repo": "callosum (production-generated key-book-removed-v2 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/removed_tests.rs",
    },
    "test-vectors/config-consent-v6/README.md": {
        "sha256": "5676baac83279a3b4ee6e9465b3fc22115d6cb05021daa41d05de854e8e8525f",
        "source_repo": "callosum (production-generated config-consent-v6 vectors)",
        "source_path": "test-vectors/config-consent-v6/README.md",
    },
    "test-vectors/config-consent-v6/SHA256SUMS": {
        "sha256": "0422459c4a39c00ed5addd1df20cb6dbd2a8a24175ed66a3b3ad59f25cd52b72",
        "source_repo": "callosum (production-generated config-consent-v6 vectors)",
        "source_path": "crates/fed-runtime/src/consent_key_tests.rs",
    },
    "test-vectors/config-consent-v6/key-operations.json": {
        "sha256": "fc982dbc4bbe180c750f4c7d01b5ca7199ab12f027a2a1c8a4e33d00b9f13f0c",
        "source_repo": "callosum (production-generated config-consent-v6 vectors)",
        "source_path": "crates/fed-runtime/src/consent_key_tests.rs",
    },
    "test-vectors/config-consent-v6.1/README.md": {
        "sha256": "8f899614b62ff941e004bf61a71e6b61a82bee4a654ab6f5bdce6d0e384e9efa",
        "source_repo": "callosum (production-generated config-consent-v6.1 vectors)",
        "source_path": "test-vectors/config-consent-v6.1/README.md",
    },
    "test-vectors/config-consent-v6.1/SHA256SUMS": {
        "sha256": "a3d9efe2dbec6cc42680cb75abed2bc27e5c0eb9e0dd694ff64c210e4a097785",
        "source_repo": "callosum (production-generated config-consent-v6.1 vectors)",
        "source_path": "crates/fed-runtime/src/consent_key_tests.rs",
    },
    "test-vectors/config-consent-v6.1/key-operations.json": {
        "sha256": "a5342e57f9956c93fe8a50b39e71bba39ff203048fe4db09904888d959f31a08",
        "source_repo": "callosum (production-generated config-consent-v6.1 vectors)",
        "source_path": "crates/fed-runtime/src/consent_key_tests.rs",
    },
    "test-vectors/config-consent-v7.0/README.md": {
        "sha256": "ff67d18dba03f10fdfcbca00157bbd3b58e4335648d0b207e55e88dd6cbf59c9",
        "source_repo": "callosum (production-generated config-consent-v7.0 vectors)",
        "source_path": "test-vectors/config-consent-v7.0/README.md",
    },
    "test-vectors/config-consent-v7.0/SHA256SUMS": {
        "sha256": "7a835e85226942144f80623b7ef5fca00cc6834c10a427a52510c877824f391f",
        "source_repo": "callosum (production-generated config-consent-v7.0 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-v7.0/filings.json": {
        "sha256": "a3522e8f1dfe5be4715e64d651d5e60a5b1a86614d14baa7bd768ab81cc5a3c1",
        "source_repo": "callosum (production-generated config-consent-v7.0 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-v7.0/statements.json": {
        "sha256": "8a1c13405e912c16efbe550c8d04599ed3871f0f4a59ecc077992a9f9e53bdd1",
        "source_repo": "callosum (production-generated config-consent-v7.0 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-v7.1/README.md": {
        "sha256": "4a50f8b2e8c149d052d85d257a144632cfddf28a80b7cfa4749b5434cc553649",
        "source_repo": "callosum (production-generated config-consent-v7.1 vectors)",
        "source_path": "test-vectors/config-consent-v7.1/README.md",
    },
    "test-vectors/config-consent-v7.1/SHA256SUMS": {
        "sha256": "1fc9d82d759b193bbe1ac84f36507118e6abef94f2a1f0bed23d892e1be6aefb",
        "source_repo": "callosum (production-generated config-consent-v7.1 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-v7.1/statements.json": {
        "sha256": "011ae3952e00dabef59b342851202ee9c6ed794d5480186384c0b8a2e1958c97",
        "source_repo": "callosum (production-generated config-consent-v7.1 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-vectors-v8.0/README.md": {
        "sha256": "aa93196bea9fec3824cf2b41b9b61b55166a77e005ee4f42d84447c05e94546b",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.0 vectors)",
        "source_path": "test-vectors/config-consent-vectors-v8.0/README.md",
    },
    "test-vectors/config-consent-vectors-v8.0/SHA256SUMS": {
        "sha256": "781b1da361e84db07c5afd57b25c5c037bb0c39adcb76ac48b5ec6d38b267ce8",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.0 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-vectors-v8.0/filings.json": {
        "sha256": "0d3d8d07aba15ecd3bd03dce43a9890b12ed6e78ccb9f8c439345201a28fd69a",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.0 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-vectors-v8.0/statements.json": {
        "sha256": "b3454f52b822734b41ac32bb3991f53c2020a210f955900873bb56ca4fd4e722",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.0 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-vectors-v8.1/README.md": {
        "sha256": "b2e00609963cabd92e539d4e4d745d64a8d7c08f586311d902ad016808747cbb",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.1 vectors)",
        "source_path": "test-vectors/config-consent-vectors-v8.1/README.md",
    },
    "test-vectors/config-consent-vectors-v8.1/SHA256SUMS": {
        "sha256": "e1ef626c7142b572941c9d781747b3b1f2adc66f713ea7f90715bb77b7d8ee73",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.1 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/config-consent-vectors-v8.1/cases.json": {
        "sha256": "bb077a03cbd7a778a458242512b64d4441823b7aba67f520a5622a3debe1b0d8",
        "source_repo": "callosum (production-generated config-consent-vectors-v8.1 vectors)",
        "source_path": "crates/fed-runtime/src/config_consent_tests.rs",
    },
    "test-vectors/computers-read-v1/README.md": {
        "sha256": "4042a914a09b6251f6fbb5e7094a6a7c3092e65036a7dc0acaed2f4e32d3095b",
        "source_repo": "callosum (production-generated computers-read-v1 vectors)",
        "source_path": "test-vectors/computers-read-v1/README.md",
    },
    "test-vectors/computers-read-v1/SHA256SUMS": {
        "sha256": "16cf8149b58c4e1556ace9cbeede9d40ba3b876e7c005818e2bec4875b4f018c",
        "source_repo": "callosum (production-generated computers-read-v1 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1/cases.json": {
        "sha256": "093e3538e40437af194ebb0ca98e10e14001ad49a4f83dac9e9df3ba886485af",
        "source_repo": "callosum (production-generated computers-read-v1 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.1/README.md": {
        "sha256": "d4618c33c00acb1953222729ba6696d03464d8a8c6c0a1016c7caba1cc40d440",
        "source_repo": "callosum (production-generated computers-read-v1.1 vectors)",
        "source_path": "test-vectors/computers-read-v1.1/README.md",
    },
    "test-vectors/computers-read-v1.1/SHA256SUMS": {
        "sha256": "8ed09e9073d3532dee11d71905e6234c483857349a881ee647e20f9971a69179",
        "source_repo": "callosum (production-generated computers-read-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.1/cases.json": {
        "sha256": "99a2c1c1d34350a440cabc66fba5e0c08fa1e56f72fcc46c977bac34d84edd21",
        "source_repo": "callosum (production-generated computers-read-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.2/README.md": {
        "sha256": "2b3f40f10e0d59fa5a98c40b302f69af1be55e9a08e849470dfef8a143c5f0ab",
        "source_repo": "callosum (production-generated computers-read-v1.2 vectors)",
        "source_path": "test-vectors/computers-read-v1.2/README.md",
    },
    "test-vectors/computers-read-v1.2/SHA256SUMS": {
        "sha256": "804ae0834d2bea969f84ba735b11dac6468d938e6175f6564236add266ff5a0d",
        "source_repo": "callosum (production-generated computers-read-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.2/cases.json": {
        "sha256": "21ca1d5db3fc25c2c4baff11847d1292e5941569d5883a5c010677acfee46bac",
        "source_repo": "callosum (production-generated computers-read-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.3/README.md": {
        "sha256": "86374a2e52167c181ae16835623a0ebfab904d62d4fcc065d4c2313190234cd8",
        "source_repo": "callosum (production-generated computers-read-v1.3 vectors)",
        "source_path": "test-vectors/computers-read-v1.3/README.md",
    },
    "test-vectors/computers-read-v1.3/SHA256SUMS": {
        "sha256": "7c3bb353b06fa79fe7c70a6e473f1229b2decf02c90d6c727912ddb54cc5a91b",
        "source_repo": "callosum (production-generated computers-read-v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.3/cases.json": {
        "sha256": "3e0198a5fd9366036ba62275fc9fe30e346a3d00b2647405a5abe638e73809ac",
        "source_repo": "callosum (production-generated computers-read-v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/tap-key-v1/README.md": {
        "sha256": "dfe3b65f16c889ef7902f4e3ba19b0d01979692c13149e443e4203d75c4552bd",
        "source_repo": "callosum (production-generated tap-key-v1 vectors)",
        "source_path": "test-vectors/tap-key-v1/README.md",
    },
    "test-vectors/tap-key-v1/SHA256SUMS": {
        "sha256": "6b1db2094f6cb656afc5df09187a3bb8b156dcb4641457cb8139bfed9550db7d",
        "source_repo": "callosum (production-generated tap-key-v1 vectors)",
        "source_path": "test-vectors/tap-key-v1/SHA256SUMS",
    },
    "test-vectors/tap-key-v1/cases.json": {
        "sha256": "dc2df733e6cd5ad81f09640122407a6c87af82c6e5d9549faa3a62ffa977c7a2",
        "source_repo": "callosum (production-generated tap-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/tap_key_tests.rs",
    },
    "test-vectors/tap-key-v1/key-book.json": {
        "sha256": "fe5cca73fdf4d8ffe41a84dbe09a71d0889451e4b03073288ba543e27136422e",
        "source_repo": "callosum (production-generated tap-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/tap_devices_tests.rs",
    },
    "test-vectors/device-access-v1.5/README.md": {
        "sha256": "aa29829b382c0626bb80c3ce972f28db58f22640d3b38eec447ff9303fd4a205",
        "source_repo": "callosum (production-generated device access vectors v1.5)",
        "source_path": "test-vectors/device-access-v1.5/README.md",
    },
    "test-vectors/device-access-v1.5/SHA256SUMS": {
        "sha256": "392d9118ce67a89e26551486b4c17a99dd2561fc25787312a4455cb9fd8a4a39",
        "source_repo": "callosum (production-generated device access vectors v1.5)",
        "source_path": "test-vectors/device-access-v1.5/SHA256SUMS",
    },
    "test-vectors/device-access-v1.5/session.json": {
        "sha256": "ec17c509c68bea7361488be7ce0acd40de77ae7c6d0d7fe5a2e288627bd8a8a3",
        "source_repo": "callosum (production-generated device access vectors v1.5)",
        "source_path": "crates/fed-runtime/src/runtime/own_declared_operations_tests.rs",
    },
    "test-vectors/device-access-v1.6/README.md": {
        "sha256": "9349b5b9308f99cb28e28967c5928f47d874ac142ded67e4e9c07821f4e0bac5",
        "source_repo": "callosum (device access vectors v1.6)",
        "source_path": "test-vectors/device-access-v1.6/README.md",
    },
    "test-vectors/device-access-v1.6/SHA256SUMS": {
        "sha256": "063e717dd38e738aded9db9fb92d70b8140cdf457aa656dc84da1e4170365612",
        "source_repo": "callosum (device access vectors v1.6)",
        "source_path": "test-vectors/device-access-v1.6/SHA256SUMS",
    },
    "test-vectors/device-access-v1.6/confirmation.json": {
        "sha256": "0a890784d5893cd8a6adf30abf742cadb663ddfe080aaaac6174faa2202d6614",
        "source_repo": "callosum (device access vectors v1.6)",
        "source_path": "crates/fed-runtime/src/runtime/device_access_tests.rs:device_access_confirmation_vectors",
    },
    "test-vectors/introduce-v1/README.md": {
        "sha256": "50aac5ae7cb8b31a17c30b780a2b533ff307d59df84b1c9ea6d0c33b19d51013",
        "source_repo": "callosum (production-generated introduce-v1 vectors)",
        "source_path": "test-vectors/introduce-v1/README.md",
    },
    "test-vectors/introduce-v1/SHA256SUMS": {
        "sha256": "600943e4d6ca200a697ab9d37edb7b5a0ab44f244c961046960def8ed243c1ea",
        "source_repo": "callosum (production-generated introduce-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1/frames.json": {
        "sha256": "aaa74adcd787c94d3acdbabb18ac6744ac313907972f1d7e220cdd5dadee6340",
        "source_repo": "callosum (production-generated introduce-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1/operations.json": {
        "sha256": "29af4917dce3937689218407031353113c45dcac513cfd79a60989da8532fa8d",
        "source_repo": "callosum (production-generated introduce-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1.1/README.md": {
        "sha256": "37c34fb87d09f887402f057276117808d563ceb7b014ded51cadd98bf99dc14a",
        "source_repo": "callosum (production-generated introduce-v1.1 vectors)",
        "source_path": "test-vectors/introduce-v1.1/README.md",
    },
    "test-vectors/introduce-v1.1/SHA256SUMS": {
        "sha256": "f21798a6bc443ad60979e93d3158ccf64efdae3ce789cc15f3b0914b4b1dde8e",
        "source_repo": "callosum (production-generated introduce-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1.1/frames.json": {
        "sha256": "aaa74adcd787c94d3acdbabb18ac6744ac313907972f1d7e220cdd5dadee6340",
        "source_repo": "callosum (production-generated introduce-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1.1/operations.json": {
        "sha256": "5c5ec7cf60271f60f3930e1e94ee45486e7ac0d7da0dcce4c7b3dec33feea747",
        "source_repo": "callosum (production-generated introduce-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1.2/README.md": {
        "sha256": "488802b6193d815b5bfdd715d2cd1d0f9151cab686e9aed396b7a3bde279b75f",
        "source_repo": "callosum (production-generated introduce-v1.2 vectors)",
        "source_path": "test-vectors/introduce-v1.2/README.md",
    },
    "test-vectors/introduce-v1.2/SHA256SUMS": {
        "sha256": "a56481b45ff817add859f21f29ef923e710a262424b4a1e2a01610152d029491",
        "source_repo": "callosum (production-generated introduce-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1.2/frames.json": {
        "sha256": "391b6dca518616e258d6d5bd09275930704fce5ce9b3bff0b9ac00928671589f",
        "source_repo": "callosum (production-generated introduce-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/introduce-v1.2/operations.json": {
        "sha256": "7a23b8873ab3cdd7d976a7771516f19a1db92827a7212b5f8e32ab499ec2516a",
        "source_repo": "callosum (production-generated introduce-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/introduce_tests.rs",
    },
    "test-vectors/computers-read-v1.4/README.md": {
        "sha256": "ce1063b857dd14eabe826bf2076933a8bd49bee2998b3c83fd84cc4669e6f788",
        "source_repo": "callosum (production-generated computers-read-v1.4 vectors)",
        "source_path": "test-vectors/computers-read-v1.4/README.md",
    },
    "test-vectors/computers-read-v1.4/SHA256SUMS": {
        "sha256": "157960440b33d63fd2d11879d3066cd738c6bfe9bed4ef90953dbb1c5ddd80ee",
        "source_repo": "callosum (production-generated computers-read-v1.4 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.4/cases.json": {
        "sha256": "e024362dfc45ef98b6f091d636f038935e731fc1280b36c056ecc5c4f233dc04",
        "source_repo": "callosum (production-generated computers-read-v1.4 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/join-enroll-v2/README.md": {
        "sha256": "26a6ca90f8f6363268fe093a6b94a9a35f2c790f75bfd9a42970bf76a674ab52",
        "source_repo": "callosum (production-generated join-enroll-v2 vectors)",
        "source_path": "test-vectors/join-enroll-v2/README.md",
    },
    "test-vectors/join-enroll-v2/SHA256SUMS": {
        "sha256": "920a0b9c27e8edecff5049fa56841a3210ca4703cce46b11d2d62b0784833ba5",
        "source_repo": "callosum (production-generated join-enroll-v2 vectors)",
        "source_path": "crates/fed-runtime/src/cli/device_approval_tests.rs",
    },
    "test-vectors/join-enroll-v2/cases.json": {
        "sha256": "c1584fe6ea528cdd9521fac9f62d3b80e782abc04f51505b206bff3d44e88cdc",
        "source_repo": "callosum (production-generated join-enroll-v2 vectors)",
        "source_path": "crates/fed-runtime/src/cli/device_approval_tests.rs",
    },
    "test-vectors/approval-key-standing-v1/README.md": {
        "sha256": "a0b26b24be926fa999738d6022ce352a3452c15cae4b5763606af17e1b3169e6",
        "source_repo": "callosum (approval-key-standing-v1 samples, compared with production)",
        "source_path": "test-vectors/approval-key-standing-v1/README.md",
    },
    "test-vectors/approval-key-standing-v1/SHA256SUMS": {
        "sha256": "313766b882e206a93a6f55d4d4c4fdec83c78ca032a4e76808ba7c9175928dd5",
        "source_repo": "callosum (approval-key-standing-v1 samples, compared with production)",
        "source_path": "crates/fed-runtime/src/consent_key_tests.rs",
    },
    "test-vectors/approval-key-standing-v1/cases.json": {
        "sha256": "e361f1a17b937062b6007394c5629700489e98532c079bc0f238e3e94b61c1c5",
        "source_repo": "callosum (approval-key-standing-v1 samples, compared with production)",
        "source_path": "crates/fed-runtime/src/consent_key_tests.rs",
    },
    "test-vectors/start-anew-v1/README.md": {
        "sha256": "e5f710b1f5af3c7e69ba17faab5c2c350081cc93a3ddc7670de630e013c5674a",
        "source_repo": "callosum (production-generated start-anew-v1 vectors)",
        "source_path": "test-vectors/start-anew-v1/README.md",
    },
    "test-vectors/start-anew-v1/SHA256SUMS": {
        "sha256": "55057d3de733dd45cb291aea67f29cbf7edbe7440512fdf31729a4ac6c7a6744",
        "source_repo": "callosum (production-generated start-anew-v1 vectors)",
        "source_path": "crates/fed-module/src/start_anew_tests.rs",
    },
    "test-vectors/start-anew-v1/cases.json": {
        "sha256": "b97b1ed5c1b02ce9d86e3ee120b3b676fa4e604b24761719c346ffe822768349",
        "source_repo": "callosum (production-generated start-anew-v1 vectors)",
        "source_path": "crates/fed-module/src/start_anew_tests.rs",
    },
    "test-vectors/start-anew-v2/README.md": {
        "sha256": "1b5e25c5308655673e980083fc612af631aec181d1204e7d5b4061dccea26bad",
        "source_repo": "callosum (production-generated start-anew-v2 vectors)",
        "source_path": "test-vectors/start-anew-v2/README.md",
    },
    "test-vectors/start-anew-v2/SHA256SUMS": {
        "sha256": "db1b560577cca74911654d40469ab16c5f717b36b35ca964e2b0501d3886510c",
        "source_repo": "callosum (production-generated start-anew-v2 vectors)",
        "source_path": "crates/fed-module/src/start_anew_tests.rs",
    },
    "test-vectors/start-anew-v2/cases.json": {
        "sha256": "0f54aa04dfe77529be9a4d1e8a7d0c821603924c7bb02be2815a7360707f790d",
        "source_repo": "callosum (production-generated start-anew-v2 vectors)",
        "source_path": "crates/fed-module/src/start_anew_tests.rs",
    },
    "test-vectors/join-waiting-date-v1/README.md": {
        "sha256": "e790e2786cffdcb0c4e17834693e1708dd75de67791394fbb9baae06fb68611c",
        "source_repo": "callosum (production-generated join-waiting-date-v1 vectors)",
        "source_path": "test-vectors/join-waiting-date-v1/README.md",
    },
    "test-vectors/join-waiting-date-v1/SHA256SUMS": {
        "sha256": "1473437c4e66fc3b8f1306bc4d6037502261dd685cb58a4b866d55ca6ac5c5da",
        "source_repo": "callosum (production-generated join-waiting-date-v1 vectors)",
        "source_path": "crates/fed-runtime/src/cli/device_approval_tests.rs",
    },
    "test-vectors/join-waiting-date-v1/cases.json": {
        "sha256": "88c829a5aa42b54e3822b73313007556a46a64c03b14382db40f43076ac04c89",
        "source_repo": "callosum (production-generated join-waiting-date-v1 vectors)",
        "source_path": "crates/fed-runtime/src/cli/device_approval_tests.rs",
    },
    "test-vectors/join-cancel-v1/README.md": {
        "sha256": "4074aa8b4daf82a520751726cae7f8aca41d5dcc609ceb4f5bacbd765ed8a21f",
        "source_repo": "callosum (production-generated join-cancel-v1 vectors)",
        "source_path": "test-vectors/join-cancel-v1/README.md",
    },
    "test-vectors/join-cancel-v1/SHA256SUMS": {
        "sha256": "4e807307d0507b5c4a909360997ac79118b07554797b505de880a65cf4ea71f0",
        "source_repo": "callosum (production-generated join-cancel-v1 vectors)",
        "source_path": "crates/fed-runtime/src/cli/device_approval_tests.rs",
    },
    "test-vectors/join-cancel-v1/cases.json": {
        "sha256": "c35e65d90fefbe020d676dd58fdd60467ce8efd61f537da150cfb2c00f8f4c9f",
        "source_repo": "callosum (production-generated join-cancel-v1 vectors)",
        "source_path": "crates/fed-runtime/src/cli/device_approval_tests.rs",
    },
    "test-vectors/computers-read-v1.5/README.md": {
        "sha256": "07ffbd771686bdc54b646e59a2c7feaf434d55ee58ed418f35783a6cfdb47d32",
        "source_repo": "callosum (production-generated computers-read-v1.5 vectors)",
        "source_path": "test-vectors/computers-read-v1.5/README.md",
    },
    "test-vectors/computers-read-v1.5/SHA256SUMS": {
        "sha256": "d62ee147672a9f16d4302e8adf3f0ecc496a3a1be0569db921adb078f4ee5b2e",
        "source_repo": "callosum (production-generated computers-read-v1.5 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.5/cases.json": {
        "sha256": "fe96e1c817cdfc19810d56c3eef6b4b1bbe8111641ab441cd25c277347a66cff",
        "source_repo": "callosum (production-generated computers-read-v1.5 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.6/README.md": {
        "sha256": "eb7a5a6791684b2249499c2ce3a20a8a22e7ee8e8353b959ecfa35706ee9b0e2",
        "source_repo": "callosum (production-generated computers-read-v1.6 vectors)",
        "source_path": "test-vectors/computers-read-v1.6/README.md",
    },
    "test-vectors/computers-read-v1.6/SHA256SUMS": {
        "sha256": "98e7f05345fff1ad529a43fe05dceecbd4f7d734654bbc75d2e3e07bdd153df1",
        "source_repo": "callosum (production-generated computers-read-v1.6 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.6/cases.json": {
        "sha256": "385394d6ce843dfeaf85dcd3f2651e860eee4a9aedc4affc24f1f6c077068941",
        "source_repo": "callosum (production-generated computers-read-v1.6 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.7/README.md": {
        "sha256": "31542b2cabf76938356eb8e7153ae9b31a5d4e29a8dc31487cd348a8ba2f68d7",
        "source_repo": "callosum (production-generated computers-read-v1.7 vectors)",
        "source_path": "test-vectors/computers-read-v1.7/README.md",
    },
    "test-vectors/computers-read-v1.7/SHA256SUMS": {
        "sha256": "1ec5b4ab11cda29603169e822dd20b7f36c5c704c9b9b857b83d56311ad25d48",
        "source_repo": "callosum (production-generated computers-read-v1.7 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.7/cases.json": {
        "sha256": "e58c2358b0dc15f8aa281ec0f88ae226f820d3d614e2a3d99f9ae88f90289019",
        "source_repo": "callosum (production-generated computers-read-v1.7 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.8/README.md": {
        "sha256": "cd4023dd9ce84432770fe9d8aa7f8fcc2c9d9a747809541e55a6f283a62b3a93",
        "source_repo": "callosum (production-generated computers-read-v1.8 vectors)",
        "source_path": "test-vectors/computers-read-v1.8/README.md",
    },
    "test-vectors/computers-read-v1.8/SHA256SUMS": {
        "sha256": "c3346eee1cef2d787177ba756c44171b5abeab4799caf2e4f1d048c764513b7d",
        "source_repo": "callosum (production-generated computers-read-v1.8 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.8/cases.json": {
        "sha256": "c9914c493de382b60bc175b817f03f6c05f44c3826013ea54669d4c941fa6360",
        "source_repo": "callosum (production-generated computers-read-v1.8 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.10/README.md": {
        "sha256": "35b0c1aab9392f7c0b5c474e5a2310cadc95d2a3e70a4946f6606fdcf7bb867d",
        "source_repo": "callosum (production-generated computers-read-v1.10 vectors)",
        "source_path": "test-vectors/computers-read-v1.10/README.md",
    },
    "test-vectors/computers-read-v1.10/SHA256SUMS": {
        "sha256": "ab9f7a5379117a792135dfdd2c86d629054777580380784b93ad7944bac80971",
        "source_repo": "callosum (production-generated computers-read-v1.10 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.10/cases.json": {
        "sha256": "d4b164893b6ec1b3dea5b06f4e2975cbe420126b2bee70f3aaa92281ded2bc72",
        "source_repo": "callosum (production-generated computers-read-v1.10 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.9/README.md": {
        "sha256": "d57a84e9442743123f9b5c2c1ee293aec9e908326502b78acc6690619906708c",
        "source_repo": "callosum (production-generated computers-read-v1.9 vectors)",
        "source_path": "test-vectors/computers-read-v1.9/README.md",
    },
    "test-vectors/computers-read-v1.9/SHA256SUMS": {
        "sha256": "b57751c0b434787fdf34564aa7d97f06d01cca2712bb1ffe23502c3a6ccbd51e",
        "source_repo": "callosum (production-generated computers-read-v1.9 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/computers-read-v1.9/cases.json": {
        "sha256": "b323cb9afb6bc546ba1515284e5c27fdfa2628b4325ca8c285d5fe1f75655feb",
        "source_repo": "callosum (production-generated computers-read-v1.9 vectors)",
        "source_path": "crates/fed-runtime/src/computers_read_tests.rs",
    },
    "test-vectors/tombstone-self-v1/README.md": {
        "sha256": "087356950586f998eefeeb9446ee9e0e51bb6aad32aa3dcabccdbef50ca6bbf1",
        "source_repo": "CLOUD (canonical tombstone-self-v1 bundle)",
        "source_path": "tombstone-self-v1/README.md",
    },
    "test-vectors/tombstone-self-v1/SHA256SUMS": {
        "sha256": "b234e10b2a2254416158f3a12814c94733cffd879a3047583a66ee1240fc5ff4",
        "source_repo": "CLOUD (canonical tombstone-self-v1 bundle)",
        "source_path": "tombstone-self-v1/SHA256SUMS",
    },
    "test-vectors/tombstone-self-v1/frames.json": {
        "sha256": "e70918715a5f6a479edc4bbbda9775b3bf374895a5f68774e0f81d3638194d7c",
        "source_repo": "CLOUD (canonical tombstone-self-v1 bundle)",
        "source_path": "tombstone-self-v1/frames.json",
    },
    "test-vectors/vault-approval-key-v1/README.md": {
        "sha256": "5fd47efd47ca6c2495af4c843429003ce557b0f342062032c08d21ae9f506a7a",
        "source_repo": "callosum (production-generated vault-approval-key-v1 vectors)",
        "source_path": "test-vectors/vault-approval-key-v1/README.md",
    },
    "test-vectors/own-app-key-v1/README.md": {
        "sha256": "7cdb0031c63776b9183b86920b8dc869640dbffc9a68f74e37ac129f1b80f6cc",
        "source_repo": "callosum (production-generated own-app-key-v1 vectors)",
        "source_path": "test-vectors/own-app-key-v1/README.md",
    },
    "test-vectors/own-app-key-v1/SHA256SUMS": {
        "sha256": "f2221d45519796a831433ca0dc08a1597caaf8ae06390578b490fc1642c73a50",
        "source_repo": "callosum (production-generated own-app-key-v1 vectors)",
        "source_path": "test-vectors/own-app-key-v1/SHA256SUMS",
    },
    "test-vectors/own-app-key-v1/devices-read.json": {
        "sha256": "7519646479f07afa669e3f4d538655a48499fab5f57475112707c20d06e67e52",
        "source_repo": "callosum (production-generated own-app-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/own-app-key-v1/frames.json": {
        "sha256": "85ef067395d4d0112f3ecf6d0d42048051b7a6b9ae794a82392cf3644b936da3",
        "source_repo": "callosum (production-generated own-app-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/own_app_key_tests.rs",
    },
    "test-vectors/own-app-key-v1/key-book.json": {
        "sha256": "80b8bc6af1cd45de7b23d1c65b970e16974b91a142081f5a0753bd5041f22ccd",
        "source_repo": "callosum (production-generated own-app-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/fleet_carrier/own_app_key_tests.rs",
    },
    "test-vectors/own-app-key-v1/paired-devices.json": {
        "sha256": "86851f97396a7fe6775d15a53127933db3f4e31ddfb019aa6d737fdcf654dab9",
        "source_repo": "callosum (production-generated own-app-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/vault-approval-key-v1/SHA256SUMS": {
        "sha256": "24fd89559d42425e2821a054762e0bb7b3365011c4f7a0af12cefda30487ce29",
        "source_repo": "callosum (production-generated vault-approval-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/vault_approval_key_tests.rs",
    },
    "test-vectors/vault-approval-key-v1/cases.json": {
        "sha256": "4606935e8d2f5cd3f8c976987925fc4b4b1bf2845d285799d039b59f6cb9a2f9",
        "source_repo": "callosum (production-generated vault-approval-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/vault_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1/README.md": {
        "sha256": "f301851851e600367093c61f853960bf716fa770076364a27f9f55645fde410c",
        "source_repo": "callosum (production-generated local-approval-key-v1 vectors)",
        "source_path": "test-vectors/local-approval-key-v1/README.md",
    },
    "test-vectors/local-approval-key-v1/SHA256SUMS": {
        "sha256": "812fb482d5ae45418e55c0ef45fab85a3876692f929b66c72e058951b5b65a33",
        "source_repo": "callosum (production-generated local-approval-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1/cases.json": {
        "sha256": "652bdf8f7467e650703279e32177192ca48bdad326e7029e542e5f8b59042557",
        "source_repo": "callosum (production-generated local-approval-key-v1 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1.1/README.md": {
        "sha256": "98fff01d904f71a956b14234a7276c5d3966d4aa1b07583f386c3f66ab6495b0",
        "source_repo": "callosum (production-generated local-approval-key-v1.1 vectors)",
        "source_path": "test-vectors/local-approval-key-v1.1/README.md",
    },
    "test-vectors/local-approval-key-v1.1/SHA256SUMS": {
        "sha256": "f5af62a4c21148ebb088869ba4bdee8556de39b27dafdd9caae09d6555c90375",
        "source_repo": "callosum (production-generated local-approval-key-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1.1/cases.json": {
        "sha256": "6eb967256495278d4280fbf69282e8656183ee9ecadfa5dd456be57938d6fbd2",
        "source_repo": "callosum (production-generated local-approval-key-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1.2/README.md": {
        "sha256": "dc5b650a5c9a7beeca2dab7cc69bf10576ce41fff6273de4a6d5b5bf11962cc9",
        "source_repo": "callosum (production-generated local-approval-key-v1.2 vectors)",
        "source_path": "test-vectors/local-approval-key-v1.2/README.md",
    },
    "test-vectors/local-approval-key-v1.2/SHA256SUMS": {
        "sha256": "06296001e45fd3ba2b34aa6e99f429038d82d2e0b31e5699a204ef8c8a94ae11",
        "source_repo": "callosum (production-generated local-approval-key-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1.2/cases.json": {
        "sha256": "d025197af654f660510ec1e89c9ea5c1d19ce856a907830391b970b732219c19",
        "source_repo": "callosum (production-generated local-approval-key-v1.2 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1.3/README.md": {
        "sha256": "65019654b533fca4d3d5cf4611621df95af19bd254cb771893f8f371fccd2aa3",
        "source_repo": "callosum (production-generated local-approval-key-v1.3 vectors)",
        "source_path": "test-vectors/local-approval-key-v1.3/README.md",
    },
    "test-vectors/local-approval-key-v1.3/SHA256SUMS": {
        "sha256": "2ffd6fe02ba7800ab076b850f2e8d79656c8300440278e256168f378ea734f32",
        "source_repo": "callosum (production-generated local-approval-key-v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/local-approval-key-v1.3/cases.json": {
        "sha256": "55344c36b9f2ec48c3f9b6c3fbe17ff75c53878503a8f3b5f9116a35cf7df19a",
        "source_repo": "callosum (production-generated local-approval-key-v1.3 vectors)",
        "source_path": "crates/fed-runtime/src/local_approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v1/README.md": {
        "sha256": "c39801f7a3af0f5b81ad29a27192675c43e794d1840edad16010896a1a9386e2",
        "source_repo": "callosum (production-generated desktop-approver-v1 vectors)",
        "source_path": "test-vectors/desktop-approver-v1/README.md",
    },
    "test-vectors/desktop-approver-v1/SHA256SUMS": {
        "sha256": "5d94b95a4fa9fd2ac62e1a113d2ff2d65594a758d09014e12cbd0ec77331ff4b",
        "source_repo": "callosum (production-generated desktop-approver-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v1/cases.json": {
        "sha256": "dd4298b0cc02970b067cc5ceccfa1ac8d001631ebabf0548cda335d412c78910",
        "source_repo": "callosum (production-generated desktop-approver-v1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v1.1/README.md": {
        "sha256": "1e67c929fddffc87fad7dc45d09a7f9afa67ae7e7a19c850c99e90fb2df9d745",
        "source_repo": "callosum (production-generated desktop-approver-v1.1 vectors)",
        "source_path": "test-vectors/desktop-approver-v1.1/README.md",
    },
    "test-vectors/desktop-approver-v1.1/SHA256SUMS": {
        "sha256": "aaeea90f9ddf5e2134fc0443777ade54a20b0edbc5c366335a681df0edf00420",
        "source_repo": "callosum (production-generated desktop-approver-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v1.1/cases.json": {
        "sha256": "acd3b56d54ab525a4bf29a71e785d469d669425325ee783f31640f70ddc2c005",
        "source_repo": "callosum (production-generated desktop-approver-v1.1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v2/README.md": {
        "sha256": "39495cab4ef33574560bd5b13051793e865c1a8579d15656698e31b32f5a7b21",
        "source_repo": "callosum (production-generated desktop-approver-v2 vectors)",
        "source_path": "test-vectors/desktop-approver-v2/README.md",
    },
    "test-vectors/desktop-approver-v2/SHA256SUMS": {
        "sha256": "e75db10e952cf919ae578203101fc4841ff32fbdbe4b4968f0f903bc18624410",
        "source_repo": "callosum (production-generated desktop-approver-v2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v2/cases.json": {
        "sha256": "cd9e207901645525c2494378ea10d7347210d9ed9d602f461b4e634bda794acc",
        "source_repo": "callosum (production-generated desktop-approver-v2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs",
    },
    "test-vectors/desktop-approver-v2.1/README.md": {
        "sha256": "1032f77c5dc434def4df5a8f262d6efbfc7bc2d80f20ef496c115e9d1fd98a8a",
        "source_repo": "callosum (desktop-approver-v2.1 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.1/README.md",
    },
    "test-vectors/desktop-approver-v2.1/SHA256SUMS": {
        "sha256": "ae12fc76b8acc0c18883a0b638a97fac57e7fd9c1014d39e1e5b68b89898454f",
        "source_repo": "callosum (desktop-approver-v2.1 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.1/SHA256SUMS",
    },
    "test-vectors/desktop-approver-v2.1/cases.json": {
        "sha256": "488e318dcee7c2fc3bad9f6d2b2f3960368ca8a1cd77e91d572b4a677900f649",
        "source_repo": "callosum (production-generated desktop-approver-v2.1 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs:desktop_approver_exchange_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.2/README.md": {
        "sha256": "113ccee703d40717339fbe47e3df089518ccd6da00485d2576fcc82db3f208ab",
        "source_repo": "callosum (desktop-approver-v2.2 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.2/README.md",
    },
    "test-vectors/desktop-approver-v2.2/SHA256SUMS": {
        "sha256": "10dc9495f58edf870d3a8ab976cf8be0a0e3dde45bb579a043d8283b1e10fb43",
        "source_repo": "callosum (desktop-approver-v2.2 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.2/SHA256SUMS",
    },
    "test-vectors/desktop-approver-v2.2/cases.json": {
        "sha256": "104fc06bcfa30d1298e6482a38126c7b354125f3b51175fa65b906fe501211a1",
        "source_repo": "callosum (production-generated desktop-approver-v2.2 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/phone_consent_key_tests.rs:desktop_approver_remove_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.3/README.md": {
        "sha256": "3e7fa438ef5841d38e2d4a3f1d76418de39313a0bb2096a79733533155da5786",
        "source_repo": "callosum (desktop-approver-v2.3 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.3/README.md",
    },
    "test-vectors/desktop-approver-v2.3/SHA256SUMS": {
        "sha256": "ac709aaae79e7ef2e28ddde4bb87bacb10c9ea0ced57ebdfc9521ea284c18fd9",
        "source_repo": "callosum (desktop-approver-v2.3 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/desktop_approver_revouch_tests.rs:desktop_approver_revouch_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.3/cases.json": {
        "sha256": "32434b7e5b18c746bfe7090482d84c6b53a9ce65ef750d336b3e6af2120a7dcd",
        "source_repo": "callosum (production-generated desktop-approver-v2.3 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/desktop_approver_revouch_tests.rs:desktop_approver_revouch_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.4/README.md": {
        "sha256": "5d3ff5094f707808f6758ff0102b9b7bbec3094fe814d02d9d092ed16b63e3d7",
        "source_repo": "callosum (desktop-approver-v2.4 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.4/README.md",
    },
    "test-vectors/desktop-approver-v2.4/SHA256SUMS": {
        "sha256": "2035d33a668c08e86f328864f081f417c5778303e870e635182d1fb4980db452",
        "source_repo": "callosum (desktop-approver-v2.4 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.4/SHA256SUMS",
    },
    "test-vectors/desktop-approver-v2.4/cases.json": {
        "sha256": "93d9fffea8a39735a94170c11581f10a314434c674599b29984715831d19e589",
        "source_repo": "callosum (production-generated desktop-approver-v2.4 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/phone_consent_key_tests.rs:desktop_approver_presence_query_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.5/README.md": {
        "sha256": "8daab2326522faa3e0fa9430e7d2e9d06c647724a578e681814eb273aeccc1ac",
        "source_repo": "callosum (desktop-approver-v2.5 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.5/README.md",
    },
    "test-vectors/desktop-approver-v2.5/SHA256SUMS": {
        "sha256": "6eb3bed2ba2455e5042d4be7725dd4c3fe8b03a11e7155203294ae8a239578d0",
        "source_repo": "callosum (desktop-approver-v2.5 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.5/SHA256SUMS",
    },
    "test-vectors/desktop-approver-v2.5/cases.json": {
        "sha256": "4dbe3e6ca759306355f889e7e2e7eda8d98fa156101ed9ea7b20455b902ec151",
        "source_repo": "callosum (production-generated desktop-approver-v2.5 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/phone_consent_key_tests.rs:desktop_approver_presence_query_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.7/README.md": {
        "sha256": "14f9a1e78a850a968d851a42ae6f0ae5482c4b41f014c3546d1a1e35c95efa13",
        "source_repo": "callosum (desktop-approver-v2.7 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.7/README.md",
    },
    "test-vectors/desktop-approver-v2.7/SHA256SUMS": {
        "sha256": "6aa72c589a96e26ebbaf3c120f6b21d163a48cb1ea27c11bfa53bb61cb771e68",
        "source_repo": "callosum (desktop-approver-v2.7 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.7/SHA256SUMS",
    },
    "test-vectors/desktop-approver-v2.7/cases.json": {
        "sha256": "da53b24014721699cc1d640fe3f59d3fae7121b4d3f55185010cf31ac4e168c0",
        "source_repo": "callosum (production-generated desktop-approver-v2.7 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/phone_consent_key_tests.rs:desktop_approver_presence_query_vectors_match_production",
    },
    "test-vectors/desktop-approver-v2.6/README.md": {
        "sha256": "e62e3c295ced2871729d4a5c4850cad3ac49bc6dde12c2d0c1ec4a29aee087dc",
        "source_repo": "callosum (desktop-approver-v2.6 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.6/README.md",
    },
    "test-vectors/desktop-approver-v2.6/SHA256SUMS": {
        "sha256": "915618d531b8d46191cbd486b8b441fbabc3d0f223f6f1de29674ea3bbb4e088",
        "source_repo": "callosum (desktop-approver-v2.6 vectors)",
        "source_path": "test-vectors/desktop-approver-v2.6/SHA256SUMS",
    },
    "test-vectors/desktop-approver-v2.6/cases.json": {
        "sha256": "a81138a13f04c49a1df65956140c11f941f3f9d012ef758598d91fa0da0c5fb1",
        "source_repo": "callosum (production-generated desktop-approver-v2.6 vectors)",
        "source_path": "crates/fed-runtime/src/runtime/remote_pair/approval_key_tests.rs:desktop_approver_exchange_vectors_match_production",
    },
    "test-vectors/device-removed-v1/README.md": {
        "sha256": "1dc996e46600e94c0101c6200c1cd1b96dfc4c023b08fbeddd307998c2b85082",
        "source_repo": "callosum (production-generated device-removed-v1 vectors)",
        "source_path": "test-vectors/device-removed-v1/README.md",
    },
    "test-vectors/device-removed-v1/SHA256SUMS": {
        "sha256": "2fb591a6a13088835e4fd700296affe21fa957478b7a4b3f52d29ddd1b2bec27",
        "source_repo": "callosum (production-generated device-removed-v1 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/device-removed-v1/cases.json": {
        "sha256": "bc7662f66ccb01a0cb6f6782ced56c02c7f89061d7a3c9930f578863139e4917",
        "source_repo": "callosum (production-generated device-removed-v1 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/device-removed-v1/box-id-README.md": {
        "sha256": "7d07f751353ce57e96858e1770ae8a419f57f8915bc89e1e862b2878a4a71a04",
        "source_repo": "callosum (production-generated device-removed-v1 vectors)",
        "source_path": "test-vectors/device-removed-v1/box-id-README.md",
    },
    "test-vectors/device-removed-v1/box-id-cases.json": {
        "sha256": "1277db9c5ab72a0c0410f854bf8078aec9eb1b07a4949607d1e2788a81d4a04a",
        "source_repo": "callosum (production-generated device-removed-v1 vectors)",
        "source_path": "crates/fed-runtime/src/paired_devices_read/tests.rs",
    },
    "test-vectors/hello-identity-v3/README.md": {
        "sha256": "c508e3c23f35e2d96fc44030cce950ae34e40a491d21c2106bf793eaabecd482",
        "source_repo": "callosum (production-generated hello-identity-v3 vectors)",
        "source_path": "test-vectors/hello-identity-v3/README.md",
    },
    "test-vectors/hello-identity-v3/SHA256SUMS": {
        "sha256": "036ede86a8f6c13962437a8767930c6689099fb349cc4a23cd5e208db47eca84",
        "source_repo": "callosum (production-generated hello-identity-v3 vectors)",
        "source_path": "test-vectors/hello-identity-v3/SHA256SUMS",
    },
    "test-vectors/hello-identity-v3/hello-identity.jsonl": {
        "sha256": "0588fb313f65b6f4e40c68e9e382e543eb2b8b809cda5cada00fda293865d900",
        "source_repo": "callosum (production-generated hello-identity-v3 vectors)",
        "source_path": "crates/fed-core/src/session.rs",
    },
    "test-vectors/peer-keys-v4/README.md": {
        "sha256": "7073768fd77230ec7f8a521b26ce2777b72e1097b6d612a1a66eea04c83f2137",
        "source_repo": "callosum (production-generated peer-keys-v4 vectors)",
        "source_path": "test-vectors/peer-keys-v4/README.md",
    },
    "test-vectors/peer-keys-v4/SHA256SUMS": {
        "sha256": "9e919264c8798096ce5f41032af1e65725971a5d69332c03f45ffcbe59bd9a79",
        "source_repo": "callosum (production-generated peer-keys-v4 vectors)",
        "source_path": "test-vectors/peer-keys-v4/SHA256SUMS",
    },
    "test-vectors/peer-keys-v4/cases.json": {
        "sha256": "ca3deafe53ee84449c26f43c66c975020289765ec7bc9ae468d32d73f10c4b8b",
        "source_repo": "callosum (production-generated peer-keys-v4 vectors)",
        "source_path": "crates/fed-module/src/peer_keys_vectors_tests.rs",
    },
    "test-vectors/peer-keys-watch-v2/README.md": {
        "sha256": "adac5f622e4889fbf750102f3e0a8a579930a789563e5a646fb84372774a8822",
        "source_repo": "callosum (production-generated peer-keys-watch-v2 vectors)",
        "source_path": "test-vectors/peer-keys-watch-v2/README.md",
    },
    "test-vectors/peer-keys-watch-v2/SHA256SUMS": {
        "sha256": "e4bdc64e5662d8f48825da2ba3ff0770f6538007b0eb8b905e7be7cc150d4741",
        "source_repo": "callosum (production-generated peer-keys-watch-v2 vectors)",
        "source_path": "test-vectors/peer-keys-watch-v2/SHA256SUMS",
    },
    "test-vectors/peer-keys-watch-v2/cases.json": {
        "sha256": "c8580b5f1395d38fe70d988b9d5ced2d8d4daff6779007d42acea133c25a2fa3",
        "source_repo": "callosum (production-generated peer-keys-watch-v2 vectors)",
        "source_path": "crates/fed-runtime/src/peer_keys_watch_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v1/cases.json": {
        "sha256": "7361385473af89afedbd80df57a3f8a8ee31371243b7ff2c79f16a0a30f56240",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v2/cases.json": {
        "sha256": "be5d42200227aa08ec1071fde2e6997ef5274f7237cd35a14fe47dbf29fa765d",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v3/cases.json": {
        "sha256": "e3267835c4ab38feb4df1c141a71ffaf5180830086603934939ef981c6f5f864",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v4/cases.json": {
        "sha256": "eaa4d6cedb881e006e10c2f3a79cd56479fff4625fa35d0b26d0c64a57adb1a2",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v5/cases.json": {
        "sha256": "b5b01947ccdb3a55cc857182cd778b46ecaedf28133b19c25e118b7c7811419c",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v6/cases.json": {
        "sha256": "c62128e4decbd88d45c4723c714d30eafa3be240d56f232f17f4a688835b3b0f",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v7/cases.json": {
        "sha256": "0a8c0dbc05ab9d0ef2b9fa8a1571654cb424f9f9e06ffbb560610d1a87da91b8",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v8/cases.json": {
        "sha256": "fe0c4f818c75eacbcc80d6f1a5c9b801b974545bee8a0e61e82383f2d359a428",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v9/cases.json": {
        "sha256": "fc36ad52122540981e92a4df3560bf9a4ac9383ad5e6e04e63c43266e4cdfedd",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v10/cases.json": {
        "sha256": "c25ad84b5f01d8abff0b2f6bfc163e2547242bc97229e7dcefc9a6f7806551e4",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v11/cases.json": {
        "sha256": "3f70c489f85d43f731b1cdef64b9a561be41de597404c74720ee19112fd3c81b",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v12/cases.json": {
        "sha256": "af8652b006cb94a658488a9cb19eecd3ffd4697451119db5bccb73a1b365ddd0",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v13/cases.json": {
        "sha256": "325cfd36c0c14109d3af691e6b5e1ce89d28a47a99e3bea216fbd7c2411428d3",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/devices-batch-left-out-v1/README.md": {
        "sha256": "0b33c66d5c19093feb2ca962349d429c63ca2cd5bc4a408bb2ccb88ee45263df",
        "source_repo": "callosum (devices-batch-left-out-v1 vectors)",
        "source_path": "test-vectors/devices-batch-left-out-v1/README.md",
    },
    "test-vectors/devices-batch-left-out-v1/SHA256SUMS": {
        "sha256": "9fec2780e669446c08cc2359abe5df33491d01c23904ea9627c452290a38d7e6",
        "source_repo": "callosum (devices-batch-left-out-v1 vectors)",
        "source_path": "test-vectors/devices-batch-left-out-v1/SHA256SUMS",
    },
    "test-vectors/devices-batch-left-out-v1/cases.json": {
        "sha256": "3d0bbc1407d308b87f7ae6e17b440c6591925d5bda9feee1490e9ea59e99559a",
        "source_repo": "callosum (production-generated devices-batch-left-out-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:devices_batch_left_out_vectors_match_production",
    },
    "test-vectors/devices-lets-us-add-v1/README.md": {
        "sha256": "5518137ebfec1c452ab1172be700ec3b68b72140c4ea9f4b1fc743376747b46d",
        "source_repo": "callosum (devices-lets-us-add-v1 vectors)",
        "source_path": "test-vectors/devices-lets-us-add-v1/README.md",
    },
    "test-vectors/devices-lets-us-add-v1/SHA256SUMS": {
        "sha256": "1a762463e1b5ad7172bcfe4a6c847590a7bd005b09dbf5527b4abfa10d43d889",
        "source_repo": "callosum (devices-lets-us-add-v1 vectors)",
        "source_path": "test-vectors/devices-lets-us-add-v1/SHA256SUMS",
    },
    "test-vectors/devices-lets-us-add-v1/cases.json": {
        "sha256": "03ee4548051f3bac41b4f1145bdbb68b35e5aadad45612bfbec78285b92d66ce",
        "source_repo": "callosum (production-generated devices-lets-us-add-v1 vectors)",
        "source_path": "crates/fed-runtime/src/devices_watch_tests.rs:devices_lets_us_add_vectors_match_production",
    },
    "test-vectors/computer-pairing-ops-v15/cases.json": {
        "sha256": "c4e74a7726244e413c5f1545d197d955834c5f0079c2f8629fe6edaac3f35234",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v16/cases.json": {
        "sha256": "19f5051bf550dccea2e1670ef1ff53a0c734aacbd7ffc174c8bb5028a7e0a332",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
    "test-vectors/computer-pairing-ops-v17/cases.json": {
        "sha256": "66a11da45ad605b4c4c415787e69162011d8a3f29dafe17123e6f40bec9c83b0",
        "source_repo": "callosum (production-generated computer-pairing operation vectors)",
        "source_path": "crates/fed-runtime/src/computer_pairing_tests.rs",
    },
}

# Paths that were vendored before the worker moved out. Kept so a re-added
# copy cannot slip in unpinned.
RETIRED_VENDORED_PATHS = (
    "workers/rendezvous/test/fixtures/link-token-sample.json",
    "workers/rendezvous/test/fixtures/two-key-overlap-samples.json",
)

TOKEN_SHAPE = re.compile(
    r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)
BASE64_SEGMENT = re.compile(r"[A-Za-z0-9_-]{16,}")
HEX_SEGMENT = re.compile(r"\b(?:[0-9a-fA-F]{2})+\b")
SHARE_V2_PREFIX = "test-vectors/share-v2/"

# Keys whose values are module ids. Kept explicit: scanning every string for
# anything resembling an id would flag prose and produce the mass-failure mode
# this script refuses elsewhere.
MODULE_KEYS = ("module", "module_id")

# Grammar probes and retired ids are exempt only in the digest-pinned files
# that contain them; the same strings elsewhere still signal drift.
SCOPED_SCENARIO_IDS = {
    "test-vectors/fed-subscriptions-v1/frames.json": {
        "", "a/b!", "bad name", "bad.name", "bad:name", "café",
        "prefrontal-core",  # Historical subscription target in published frames.
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    },
    # Our own share-v1 frame vectors, generated by fed-core from the production
    # decoder. Their malformed-module cases must carry an invalid id, so these
    # three grammar probes are excused in that one file only.
    "test-vectors/share-v1/frames.json": {"share bad", "share.bad", "share:bad"},
    # SUBC's framed-body-v1 corpus names its example module "upload", a
    # placeholder for a module that accepts raw payloads; no fleet module has
    # that id. It is excused only in the digest-pinned files that carry it.
    "test-vectors/framed-body-v1/fed-call-header.json": {"upload"},
    "test-vectors/framed-body-v1/manifest-declared.json": {"upload"},
    "test-vectors/framed-body-v1/manifest-max-payload.json": {"upload"},
    "test-vectors/framed-body-v1/manifest-over-max-payload.json": {"upload"},
    "test-vectors/framed-body-v1/manifest-unknown-operation.json": {"upload"},
    "test-vectors/framed-body-v1/manifest-watch-payload.json": {"upload"},
    "test-vectors/framed-body-v1/manifest-zero-payload-limit.json": {"upload"},
    # Cingulate's settings-file samples name a second invented module.
    **{
        f"test-vectors/config-plan-files-v1/{name}.json": {"another-module"}
        for name in ("files-only", "phone-approve", "refused-filings")
    },
    # The core service lists its own settings under the module id `daemon`.
    "test-vectors/config-consent-vectors-v8.1/cases.json": {"daemon"},
    # The core service owns the causes of its verdicts under the name `subc`.
    "test-vectors/presence-result-v1/cases.json": {"subc"},
    # The inventory harness's fixed phone profile exposes the synthetic module `remote`.
    "test-vectors/declared-operations-v1/cases.json": {"remote"},
    # The peer-session harness declares switches for its synthetic Notes module.
    **{
        f"test-vectors/declared-operations-v2/{name}.json": {"remote"}
        for name in (
            "app-refusals", "computer-refusals", "fingerprint-refusals",
            "release-phone", "required-refusal", "simulator", "undeclared-refusal",
            "unproven-phone", "watch",
        )
    },
    "test-vectors/declared-operations-v3/release-phone.json": {"remote"},
    "test-vectors/declared-operations-v3/watch.json": {"remote"},
    "test-vectors/restore-status-v1/cases.json": {"example"},  # The service's invented module.
    "test-vectors/computer-read-v1/cases.json": {"bus", "example", "helper", "sample"},  # Invented, too.
    # The access fixtures use a notes module and an unresolved dependency, not fleet ids.
    "test-vectors/device-access-v1/operations.json": {"remote", "missing"},
    "test-vectors/device-access-v1/watch.json": {"remote", "missing"},
    "test-vectors/device-access-v1/own-release-phone.json": {"remote"},
    "test-vectors/device-access-v1/own-watch.json": {"remote"},
    # The catalog metadata fixture pairs a synthetic notes and media module.
    "test-vectors/device-access-v1.1/catalog-metadata.json": {"remote", "media"},
    # The v1.2 access fixture pairs the live prefrontal module with the
    # synthetic `remote` module the default mobile profile exposes.
    "test-vectors/device-access-v1.2/access.json": {"remote"},
    "test-vectors/device-access-v1.6/confirmation.json": {"remote"},
    "test-vectors/device-access-v1.3/access.json": {"remote"},
}


def unrecognized_module_ids(relative: str, found: list[str]) -> list[str]:
    scoped = SCOPED_SCENARIO_IDS.get(relative, set())
    allowed = ALLOWED_MODULE_IDS
    if relative.startswith(SHARE_V2_PREFIX):
        allowed = allowed - {"alfonso-core"}
    return [i for i in found if i not in allowed
            and i not in SYNTHETIC_SCENARIO_IDS and i not in scoped]


def share_v2_private_names(relative: str, raw: str) -> list[str]:
    """Keep public share-v2 exports free of private names, even in wire bytes."""
    if not relative.startswith(SHARE_V2_PREFIX):
        return []
    failures: list[str] = []
    if "alfonso" in raw.lower():
        failures.append(f"{relative}: private name 'alfonso' in plaintext")
    # Declarations include binary length prefixes, so decoded hex need not be JSON.
    for match in HEX_SEGMENT.finditer(raw):
        if b"alfonso" in bytes.fromhex(match.group()).lower():
            failures.append(f"{relative}: private name 'alfonso' in decoded hex at character {match.start()}")
    return failures


def share_v2_private_names_self_test() -> list[str]:
    relative = SHARE_V2_PREFIX + "wire.json"
    private = b'{"module":"Alfonso-core"}'
    probes = {
        "plaintext": private.decode(),
        "header_hex": json.dumps({"header_hex": private.hex()}),
        "declaration_hex": json.dumps({"declaration_hex": (len(private).to_bytes(4, "little") + private + b"\x00" * 4).hex().upper()}),
    }
    failures: list[str] = []
    for name, raw in probes.items():
        if not share_v2_private_names(relative, raw):
            failures.append(f"self-test: share-v2 private-name scan missed {name}")
    public = '{"module":"example-module"}'
    if share_v2_private_names(relative, public + json.dumps({"header_hex": public.encode().hex()})):
        failures.append("self-test: share-v2 private-name scan rejected invented names")
    if share_v2_private_names("test-vectors/share-v1/wire.json", private.decode()):
        failures.append("self-test: share-v2 private-name scan escaped its corpus")
    if unrecognized_module_ids(relative, ["alfonso-core"]) != ["alfonso-core"]:
        failures.append("self-test: share-v2 still allows the legacy private module id")
    return failures


def b64url_decode(segment: str) -> bytes | None:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except Exception:
        return None


def module_ids_in(value: object) -> list[str]:
    """Every module id anywhere in a decoded JSON value."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, inner in value.items():
            if key in MODULE_KEYS and isinstance(inner, str):
                found.append(inner)
            elif key == "modules" and isinstance(inner, list):
                # Remote-provider snapshots carry ids directly, while catalog
                # snapshots carry objects with their own module_id fields.
                found.extend(item for item in inner if isinstance(item, str))
                found.extend(module_ids_in(inner))
            else:
                found.extend(module_ids_in(inner))
    elif isinstance(value, list):
        for inner in value:
            found.extend(module_ids_in(inner))
    return found


def walk_ids(raw: str) -> list[str]:
    """Ids from payloads of three-segment, token-shaped strings."""
    found: list[str] = []
    for token in set(TOKEN_SHAPE.findall(raw)):
        decoded = b64url_decode(token.split(".")[1])
        if decoded is None:
            continue
        try:
            found.extend(module_ids_in(json.loads(decoded)))
        except Exception:
            # A token-shaped string whose middle segment is not JSON carries
            # no module id this scan can read, so it is skipped, not reported.
            # The sweep and the plaintext pass still read the rest of the file.
            continue
    return found


def sweep_ids(raw: str) -> list[str]:
    """Ids from EVERY base64-looking segment, with no token shape assumed.

    This is the half that must know less than the walk. It sees an unsigned
    token's payload, which the walk's three-segment shape rejects.
    """
    found: list[str] = []
    for segment in set(BASE64_SEGMENT.findall(raw)):
        decoded = b64url_decode(segment)
        if decoded is None:
            continue
        try:
            found.extend(module_ids_in(json.loads(decoded)))
        except Exception:
            continue
    return found


def plaintext_ids(raw: str) -> list[str]:
    """Ids sitting in cleartext JSON, outside any encoded segment.

    Handles both whole-file JSON and JSONL. A `.jsonl` file is a sequence of
    JSON documents, one per line, and is NOT valid JSON as a whole -- decoding
    the file in one call raises and would return nothing, so every JSONL vector
    would contribute zero ids while still being counted as scanned. That is the
    silent-skip this scan exists to refuse, so the per-line pass is not a
    convenience.

    A single-line JSONL file parses either way, which is why a probe written
    against one proves nothing about the rest.
    """
    try:
        return module_ids_in(json.loads(raw))
    except Exception:
        pass

    found: list[str] = []
    parsed_any = False
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            document = json.loads(line)
        except Exception:
            continue
        parsed_any = True
        found.extend(module_ids_in(document))
    return found if parsed_any else []


def build_self_test_tokens() -> tuple[str, str]:
    """A signed-shaped and an unsigned carrier of a retired id.

    Realistic segment lengths: a minimal token does not match TOKEN_SHAPE and
    would fail the control for its own reasons.
    """

    def seg(payload: object) -> str:
        return base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).rstrip(b"=").decode()

    payload = {"federation_exposure": [{"module": KNOWN_RETIRED_IDS[0], "tool": "x"}]}
    header = seg({"alg": "EdDSA", "kid": "self-test-key-0001"})
    signature = base64.urlsafe_b64encode(b"x" * 64).rstrip(b"=").decode()
    signed = f"{header}.{seg(payload)}.{signature}"
    unsigned = f"{seg({'alg': 'none'})}.{seg(payload)}."
    return signed, unsigned


def run_self_test() -> list[str]:
    """Prove each mechanism finds its own planted carrier. Returns failures."""
    failures = share_v2_private_names_self_test()
    if module_ids_in({"computers": [{"modules": [KNOWN_RETIRED_IDS[0]]}]}) != [KNOWN_RETIRED_IDS[0]]:
        failures.append("self-test: remote-provider module list was not scanned")
    for corpus, probes in SCOPED_SCENARIO_IDS.items():
        for probe in probes:
            if unrecognized_module_ids(corpus, [probe]):
                failures.append(f"self-test: grammar probe {probe!r} rejected in {corpus}")
            # A probe may be excused in several files of one corpus; it must
            # still be refused in every vendored file that does not list it.
            excused_in = {path for path, ids in SCOPED_SCENARIO_IDS.items() if probe in ids}
            for other in VENDORED_FILES.keys() - excused_in:
                if unrecognized_module_ids(other, [probe]) != [probe]:
                    failures.append(f"self-test: grammar probe {probe!r} escaped its path into {other}")
    signed, unsigned = build_self_test_tokens()

    signed_blob = json.dumps({"a2": signed})
    if KNOWN_RETIRED_IDS[0] not in walk_ids(signed_blob):
        failures.append(
            "self-test: the token walk did not find a planted signed carrier "
            "-- the scan is broken, not the corpus clean"
        )

    unsigned_blob = json.dumps({"a2": unsigned})
    if KNOWN_RETIRED_IDS[0] not in sweep_ids(unsigned_blob):
        failures.append(
            "self-test: the segment sweep did not find a planted unsigned "
            "carrier -- the two counts no longer diverge, so the second is "
            "confirmatory rather than a cross-check"
        )

    # The divergence itself is the property under test: if the walk also finds
    # the unsigned carrier, the mechanisms have converged and the pair is a
    # duplicate.
    if KNOWN_RETIRED_IDS[0] in walk_ids(unsigned_blob):
        failures.append(
            "self-test: the token walk found an unsigned carrier, so both "
            "counts now share a discovery mechanism"
        )

    return failures


def check_vendored_digests() -> list[str]:
    """Refuse when a vendored file's bytes no longer match the recorded digest.

    Refuses just as loudly when the file is MISSING: a vendored copy that was
    deleted or moved reads as "nothing to check" to a digest comparison, which
    is the silent-skip this whole scan exists to refuse.
    """
    failures: list[str] = []
    # Guard against a check silently disabled the other way: if a file that used
    # to be vendored here reappears, refuse until it gets an entry.
    for retired in RETIRED_VENDORED_PATHS:
        if os.path.exists(os.path.join(REPO_ROOT, retired)) and retired not in VENDORED_FILES:
            failures.append(
                f"{retired}: a formerly vendored file is back but has no "
                f"VENDORED_FILES entry; record its source and digest."
            )
    for relative, expected in sorted(VENDORED_FILES.items()):
        path = os.path.join(REPO_ROOT, relative)
        if not os.path.isfile(path):
            failures.append(
                f"{relative}: vendored file is missing. Either it was removed "
                f"(drop it from VENDORED_FILES and say why) or it moved (update "
                f"the path) -- a missing file must not read as a passing check."
            )
            continue
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if digest != expected["sha256"]:
            failures.append(
                f"{relative}: bytes differ from the vendored copy.\n"
                f"    recorded: {expected['sha256']}\n"
                f"    on disk:  {digest}\n"
                f"    source:   {expected['source_repo']}:{expected['source_path']}\n"
                f"    If the producer re-minted, re-copy the file and update the "
                f"digest. If this repository edited a vendored file, that is the "
                f"defect -- vendored bytes are not ours to change."
            )
    return failures


def main() -> int:
    verbose = "--verbose" in sys.argv
    failures: list[str] = []

    if not ALLOWED_MODULE_IDS:
        print(
            "REFUSED: the module allowlist is empty. Evaluating against it "
            "would fail every id at once, which is indistinguishable from a "
            "broken check.",
            file=sys.stderr,
        )
        return 1

    failures.extend(check_vendored_digests())
    failures.extend(run_self_test())
    if failures:
        for line in failures:
            print(f"REFUSED: {line}", file=sys.stderr)
        return 1

    total_ids = 0
    live_ids_seen = 0
    files_scanned = 0
    for root, _dirs, names in os.walk(VECTOR_ROOT):
        for name in sorted(names):
            if name == os.path.basename(__file__):
                continue
            path = os.path.join(root, name)
            try:
                # Vector files are UTF-8. Without an explicit encoding Python
                # uses the locale's (cp1252 on Windows), which turns "café"
                # into "cafÃ©" and misses its exemption.
                raw = open(path, encoding="utf-8", errors="ignore").read()
            except OSError as error:
                failures.append(f"{path}: unreadable ({error})")
                continue
            files_scanned += 1
            relative = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
            failures.extend(share_v2_private_names(relative, raw))

            walk = walk_ids(raw)
            sweep = sweep_ids(raw)
            plain = plaintext_ids(raw)

            # The sweep must be a superset of the walk: it assumes strictly
            # less. A walk id missing from the sweep means the two have drifted
            # apart in the wrong direction.
            missing = sorted(set(walk) - set(sweep))
            if missing:
                failures.append(
                    f"{path}: ids found by the token walk but not the segment "
                    f"sweep, so the sweep no longer assumes less: {missing}"
                )

            found = sorted(set(walk) | set(sweep) | set(plain))
            total_ids += len(found)
            live_ids_seen += len([i for i in found if i in ALLOWED_MODULE_IDS])
            unknown = unrecognized_module_ids(relative, found)
            if unknown:
                failures.append(
                    f"{path}: module id(s) not on the live allowlist: {unknown}"
                )
            if verbose and found:
                print(
                    f"{path}: walk={len(set(walk))} sweep={len(set(sweep))} "
                    f"plaintext={len(set(plain))} ids={found}"
                )

    # A scan that only ever inspected synthetic ids would satisfy the
    # found-something check below while never touching a real fleet id, so the
    # live ids are counted separately.
    if total_ids and not live_ids_seen:
        failures.append(
            "every module id found was synthetic; no vendored corpus was "
            "exercised against a live fleet id, so a rename would not be "
            "detected here"
        )

    if total_ids == 0:
        failures.append(
            f"scanned {files_scanned} file(s) and found NO module ids at all. "
            "A scan that inspects nothing reports exactly what a clean corpus "
            "reports -- treat this as a broken scan, not a clean tree."
        )

    if failures:
        for line in failures:
            print(f"REFUSED: {line}", file=sys.stderr)
        return 1

    print(
        f"ok: {files_scanned} file(s) scanned, {total_ids} module id "
        f"reference(s), all on the live allowlist"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
