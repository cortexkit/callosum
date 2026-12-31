use std::{collections::HashSet, fmt};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};

use crate::Error;

pub(crate) const VERSION: &str = "ck-add-computer/v1";
pub(crate) const SHORT: usize = 4096;
pub(crate) const DECISION_LIMIT: usize = 32768;
pub(crate) const MAX_SAFE: u64 = (1 << 53) - 1;

pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode(text: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::Malformed)
}

pub(crate) fn fixed<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    decode(text)?.try_into().map_err(|_| Error::Malformed)
}

pub(crate) fn version(v: u64) -> Result<(), Error> {
    match v {
        1 => Ok(()),
        0..=MAX_SAFE => Err(Error::Version),
        _ => Err(Error::NotAllowed),
    }
}

pub(crate) fn check(ok: bool) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::NotAllowed)
    }
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("closed wire types have no fallible JSON values")
}

pub(crate) fn parse<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T, Error> {
    parse_root(bytes, limit, Root::Object)
}

#[cfg(feature = "verify")]
pub(crate) fn parse_array<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    parse_root(bytes, usize::MAX, Root::Array)
}

fn parse_root<T: DeserializeOwned>(bytes: &[u8], limit: usize, root: Root) -> Result<T, Error> {
    if bytes.len() > limit || std::str::from_utf8(bytes).is_err() {
        return Err(Error::Malformed);
    }
    // Validate even members the schema will ignore, including their keys and numbers.
    let mut json = serde_json::Deserializer::from_slice(bytes);
    json.disable_recursion_limit();
    Strict {
        depth: 0,
        root: Some(root),
    }
    .deserialize(&mut json)
    .map_err(|_| Error::Malformed)?;
    json.end().map_err(|_| Error::Malformed)?;
    let mut json = serde_json::Deserializer::from_slice(bytes);
    json.disable_recursion_limit();
    T::deserialize(&mut json).map_err(|_| Error::Malformed)
}

pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    // Missing is allowed, but a present optional field must not be null.
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Root {
    Object,
    #[cfg(feature = "verify")]
    Array,
}

struct Strict {
    depth: usize,
    root: Option<Root>,
}

impl Strict {
    fn child(&self) -> Self {
        Self {
            depth: self.depth + 1,
            root: None,
        }
    }

    fn scalar<E: de::Error>(&self) -> Result<(), E> {
        if self.root.is_some() {
            Err(E::custom("expected a JSON container"))
        } else {
            Ok(())
        }
    }
}

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("strict JSON")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        use de::Error as _;
        if self.depth >= 128 || self.root.is_some_and(|root| root != Root::Object) {
            return Err(M::Error::custom("unexpected object"));
        }
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(M::Error::custom("repeated object member"));
            }
            map.next_value_seed(self.child())?;
        }
        Ok(())
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        use de::Error as _;
        if self.depth >= 128 || self.root == Some(Root::Object) {
            return Err(S::Error::custom("unexpected array"));
        }
        while seq.next_element_seed(self.child())?.is_some() {}
        Ok(())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.scalar()
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.scalar()
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.scalar()
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<(), E> {
        if value.is_finite() {
            self.scalar()
        } else {
            Err(E::custom("non-finite number"))
        }
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        self.scalar()
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.scalar()
    }
}
