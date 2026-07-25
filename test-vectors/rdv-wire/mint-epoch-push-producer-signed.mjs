// Regenerates epoch-push-producer-signed.json by minting through the PRODUCER'S
// shipped signing function rather than reconstructing the claim set here.
//
// The point of the fixture is that it is not hand-built: a locally assembled
// SignJWT encodes what the author believes the producer emits, which is exactly
// the belief that was wrong when fed's verifier accepted only a decimal
// new_epoch while the producer emitted a JSON number. Importing signEpochPush
// means a producer-side change to the claim set shows up here as a diff.
//
// Run from the repo root with the sibling account repo checked out:
//   cd workers/rendezvous && bun x tsx ../../test-vectors/rdv-wire/mint-epoch-push-producer-signed.mjs
//
// Signed with a throwaway key generated on each run - NEVER a production key.
// Regenerating rotates the key and the jti, so only do it when the producer's
// claim set actually changes; the committed fixture is the record of what was
// emitted, and its expiry is handled by pinning the verifier's clock rather
// than by reminting (see _expiry_note in the JSON).

import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { exportJWK, generateKeyPair } from "jose";

const here = dirname(fileURLToPath(import.meta.url));
const accountRepo = resolve(here, "../../../cortexkit-account/workers/account");

const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
const publicJwk = await exportJWK(publicKey);
const privateJwk = await exportJWK(privateKey);
const kid = "room1-epoch-push-test-key";
publicJwk.kid = privateJwk.kid = kid;
publicJwk.alg = privateJwk.alg = "EdDSA";

const { signEpochPush } = await import(`${accountRepo}/src/jwt.ts`);

const event = {
  org: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
  account: "01ARZ3NDEKTSV4RRFFQ69G5FAW",
  new_epoch: 8,
  reason: "revoked",
};

const jws = await signEpochPush(
  {
    ACCOUNT_SIGNING_JWK: JSON.stringify(privateJwk),
    ACCOUNT_ISSUER: "https://account.cortexkit.io",
  },
  event,
);

const rawPayloadJson = Buffer.from(jws.split(".")[1], "base64url").toString("utf8");
const payload = JSON.parse(rawPayloadJson);
if (typeof payload.new_epoch !== "number") {
  // The whole reason this fixture exists. If the producer starts emitting a
  // string, that is a contract change and the fixture must not silently record
  // it as if nothing happened.
  throw new Error(
    `expected the producer to emit new_epoch as a JSON number, got ${typeof payload.new_epoch}`,
  );
}

const fixture = {
  _comment:
    "A REAL producer-minted epoch push, signed by cortexkit-account's shipped signEpochPush (workers/account/src/jwt.ts) rather than reconstructed here. Hand-built artifacts encode the author's belief about the producer; this one encodes the producer. The raw payload bytes carry new_epoch as a JSON NUMBER, which is the fact both consumers must agree on: fed's worker verifier accepted only a decimal string and 401'd before fan-out, so every real revocation died at the edge while the Rust-side fix sat unreachable behind it. Consumed by workers/rendezvous/test/verifier.test.ts (through the real JwksVerifier) and crates/fed-core/tests/rdv_wire.rs (through parse_epoch_push_jws) so the two ends are provably in agreement rather than agreed by inspection.",
  _provenance: {
    minted_by: "cortexkit-account workers/account/src/jwt.ts signEpochPush",
    signing_key: "throwaway test key, generated for this fixture; NEVER a production signing key",
    regenerate: "see mint-epoch-push-producer-signed.mjs beside this file",
  },
  _expiry_note:
    "signEpochPush stamps a 25h TTL (EPOCH_PUSH_TTL_S = 86400 + 3600), so this JWS is long expired in real time. Consumers MUST pin the clock to verified_at_unix_s rather than regenerating the fixture: an artifact that has to be reminted to stay valid stops being a record of what the producer emitted. No production clock seam is required for this - jose reads the clock at verification time, so a test-side fake timer is sufficient.",
  jws,
  jwks: { keys: [publicJwk] },
  kid,
  verified_at_unix_s: payload.iat + 60,
  raw_payload_json: rawPayloadJson,
  expected: {
    new_epoch_is_json_number: true,
    org: event.org,
    account: event.account,
    reason: event.reason,
    new_epoch_u64: event.new_epoch,
    new_epoch_canonical_string: String(event.new_epoch),
  },
};

const out = resolve(here, "epoch-push-producer-signed.json");
await writeFile(out, `${JSON.stringify(fixture, null, 2)}\n`, "utf8");
console.log(`wrote ${out} (new_epoch emitted as a JSON ${typeof payload.new_epoch})`);
