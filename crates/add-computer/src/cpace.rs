use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const DSI: &[u8] = b"CPaceRistretto255";
const ISK_DSI: &[u8] = b"CPaceRistretto255_ISK";
pub(crate) const NEW: &[u8] = b"new";
pub(crate) const APPROVER: &[u8] = b"approver";

pub(crate) type Share = [u8; 32];
pub(crate) type Isk = Zeroizing<[u8; 64]>;

fn length_size(mut n: usize) -> usize {
    let mut size = 1;
    while n >= 128 {
        n >>= 7;
        size += 1;
    }
    size
}

pub(crate) fn lv_cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| length_size(p.len()) + p.len()).sum());
    for part in parts {
        let mut len = part.len();
        while len >= 128 {
            out.push((len as u8 & 0x7f) | 0x80);
            len >>= 7;
        }
        out.push(len as u8);
        out.extend_from_slice(part);
    }
    out
}

fn generator_string(prs: &[u8], ci: &[u8], sid: &[u8]) -> Zeroizing<Vec<u8>> {
    let zpad = 128_usize.saturating_sub(
        length_size(prs.len()) + prs.len() + length_size(DSI.len()) + DSI.len() + 1,
    );
    Zeroizing::new(lv_cat(&[DSI, prs, &[0; 128][..zpad], ci, sid]))
}

fn generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> RistrettoPoint {
    let hash = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(&*generator_string(
        prs, ci, sid,
    ))));
    RistrettoPoint::from_uniform_bytes(&hash)
}

fn scalar(rng: &mut (impl RngCore + CryptoRng)) -> Zeroizing<Scalar> {
    // Sampling 252-bit values keeps them below the Ristretto group order.
    // Resample zero: it cannot give a usable public share.
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        rng.fill_bytes(&mut *bytes);
        bytes[31] &= 0x0f;
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*bytes));
        if !bool::from(scalar.ct_eq(&Scalar::ZERO)) {
            return scalar;
        }
    }
}

fn multiply(scalar: &Scalar, point: &RistrettoPoint) -> Share {
    let mut result = scalar * point;
    let share = result.compress().to_bytes();
    result.zeroize();
    share
}

fn point(share: &Share) -> Option<RistrettoPoint> {
    CompressedRistretto(*share)
        .decompress()
        .filter(|p| !p.is_identity())
}

pub(crate) fn valid(share: &Share) -> bool {
    point(share).is_some()
}

fn multiply_verified(scalar: &Scalar, share: &Share) -> Option<Zeroizing<Share>> {
    let shared = Zeroizing::new(multiply(scalar, &point(share)?));
    // Ristretto encodes its identity as 32 zero bytes.
    (!bool::from(shared.ct_eq(&[0; 32]))).then_some(shared)
}

fn isk(sid: &[u8], shared: &Share, transcript: &[u8]) -> Isk {
    let prefix = Zeroizing::new(lv_cat(&[ISK_DSI, sid, shared]));
    Zeroizing::new(
        Sha512::new()
            .chain_update(&*prefix)
            .chain_update(transcript)
            .finalize()
            .into(),
    )
}

pub(crate) struct KeyShare {
    scalar: Zeroizing<Scalar>,
    pub(crate) share: Share,
}

impl KeyShare {
    #[cfg(all(test, feature = "verify"))]
    pub(crate) fn scalar_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    pub(crate) fn new(
        prs: &[u8],
        ci: &[u8],
        sid: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Option<Self> {
        let mut g = generator(prs, ci, sid);
        let scalar = scalar(rng);
        let share = multiply(&scalar, &g);
        g.zeroize();
        (share != [0; 32]).then_some(Self { scalar, share })
    }

    pub(crate) fn initiator(&self, sid: &[u8], receiver: &Share) -> Option<Isk> {
        let shared = multiply_verified(&self.scalar, receiver)?;
        Some(isk(
            sid,
            &shared,
            &lv_cat(&[&self.share, NEW, receiver, APPROVER]),
        ))
    }

    pub(crate) fn responder(&self, sid: &[u8], sender: &Share) -> Option<Isk> {
        let shared = multiply_verified(&self.scalar, sender)?;
        Some(isk(
            sid,
            &shared,
            &lv_cat(&[sender, NEW, &self.share, APPROVER]),
        ))
    }
}

pub(crate) fn mac_key(sid: &[u8], isk: &[u8]) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(
        Sha512::new()
            .chain_update(b"CPaceMac")
            .chain_update(sid)
            .chain_update(isk)
            .finalize()
            .into(),
    )
}

pub(crate) fn tag(sid: &[u8], isk: &Isk, share: &Share, role: &[u8]) -> [u8; 64] {
    let key = mac_key(sid, &isk[..]);
    let mut mac = Hmac::<Sha512>::new_from_slice(&key[..]).expect("HMAC accepts any key length");
    mac.update(&lv_cat(&[share, role]));
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
#[path = "cpace_tests.rs"]
mod tests;
