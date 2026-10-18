//! Test instrumentation delegates every cryptographic operation to Snow's
//! default resolver. It records attempts, including failed AEAD authentication.
use snow::{
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Random},
};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Op {
    Dh,
    Hkdf(usize),
    Encrypt(usize),
    Decrypt(usize),
    Hash,
}

#[derive(Clone, Default)]
pub(super) struct Counts(Arc<Mutex<Vec<Op>>>);
impl Counts {
    fn push(&self, op: Op) {
        self.0.lock().unwrap().push(op);
    }
    pub fn all(&self) -> Vec<Op> {
        self.0.lock().unwrap().clone()
    }
    pub fn primitives(&self) -> Vec<Op> {
        self.all()
            .into_iter()
            .filter(|op| *op != Op::Hash)
            .collect()
    }
}

pub(super) struct CountingResolver(pub Counts);
impl CryptoResolver for CountingResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        Some(Box::new(CountDh(
            DefaultResolver.resolve_dh(choice)?,
            self.0.clone(),
        )))
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        Some(Box::new(CountHash(
            DefaultResolver.resolve_hash(choice)?,
            self.0.clone(),
        )))
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        Some(Box::new(CountCipher(
            DefaultResolver.resolve_cipher(choice)?,
            self.0.clone(),
        )))
    }
}
struct CountDh(Box<dyn Dh>, Counts);
impl Dh for CountDh {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }
    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }
    fn set(&mut self, key: &[u8]) {
        self.0.set(key);
    }
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        self.0.generate(rng)
    }
    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }
    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }
    fn dh(&self, key: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        self.1.push(Op::Dh);
        self.0.dh(key, out)
    }
}
struct CountHash(Box<dyn Hash>, Counts);
impl Hash for CountHash {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn block_len(&self) -> usize {
        self.0.block_len()
    }
    fn hash_len(&self) -> usize {
        self.0.hash_len()
    }
    fn reset(&mut self) {
        self.0.reset();
    }
    fn input(&mut self, input: &[u8]) {
        self.0.input(input);
    }
    fn result(&mut self, out: &mut [u8]) {
        self.1.push(Op::Hash);
        self.0.result(out);
    }
    fn hkdf(
        &mut self,
        ck: &[u8],
        ikm: &[u8],
        outputs: usize,
        out1: &mut [u8],
        out2: &mut [u8],
        out3: &mut [u8],
    ) {
        self.1.push(Op::Hkdf(outputs));
        self.0.hkdf(ck, ikm, outputs, out1, out2, out3);
    }
}
struct CountCipher(Box<dyn Cipher>, Counts);
impl Cipher for CountCipher {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn set(&mut self, key: &[u8; 32]) {
        self.0.set(key);
    }
    fn encrypt(&self, nonce: u64, ad: &[u8], plain: &[u8], out: &mut [u8]) -> usize {
        self.1.push(Op::Encrypt(plain.len()));
        self.0.encrypt(nonce, ad, plain, out)
    }
    fn decrypt(
        &self,
        nonce: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        self.1.push(Op::Decrypt(ciphertext.len()));
        self.0.decrypt(nonce, ad, ciphertext, out)
    }
}
