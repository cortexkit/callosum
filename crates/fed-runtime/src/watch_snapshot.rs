use bytes::Bytes;
use serde::{ser::SerializeMap, Serialize, Serializer};
use serde_json::Value;

/// A serialized reply. The SDK takes an owned Vec at the send boundary;
/// cloning this before then does not copy the payload.
#[derive(Clone, Debug)]
pub(crate) struct Reply(Bytes);

impl Reply {
    pub(crate) fn new(value: &impl Serialize) -> Self {
        Self(
            serde_json::to_vec(value)
                .expect("watch reply serializes")
                .into(),
        )
    }

    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }

    pub(crate) fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl PartialEq for Reply {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
            // Value compares the two signed floating-point zeros equal, but
            // the response must still preserve the sign on the wire.
            || (self.0.windows(4).any(|s| s == b"-0.0")
                || other.0.windows(4).any(|s| s == b"-0.0"))
                && self.value() == other.value()
    }
}

impl Eq for Reply {}

impl Reply {
    pub(crate) fn value(&self) -> Value {
        let mut reader = serde_json::Deserializer::from_slice(&self.0);
        reader.disable_recursion_limit();
        serde::Deserialize::deserialize(&mut reader).expect("serialized watch reply")
    }
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub(crate) body: Reply,
    pub(crate) key: Reply,
}

impl Snapshot {
    pub(crate) fn new(body: Reply, key: Reply) -> Self {
        Self { body, key }
    }

    pub(crate) fn exact(body: Reply) -> Self {
        Self {
            key: body.clone(),
            body,
        }
    }

    pub(crate) fn from_value(value: Value) -> Self {
        Self::exact(Reply::new(&value))
    }
}

/// Serialize only the fields that can cause a notice, in the same order as
/// the original Value, without making another tree.
pub(crate) fn masked_key(value: &Value, array: &str, ignored: &[&str]) -> Reply {
    Reply::new(&Masked {
        value,
        array,
        ignored,
    })
}

struct Masked<'a> {
    value: &'a Value,
    array: &'a str,
    ignored: &'a [&'a str],
}

impl Serialize for Masked<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Some(object) = self.value.as_object() else {
            return self.value.serialize(serializer);
        };
        let mut map = serializer.serialize_map(Some(object.len()))?;
        for (key, value) in object {
            if let Some(rows) = value.as_array().filter(|_| key == self.array) {
                map.serialize_entry(key, &Rows(rows, self.ignored))?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

struct Rows<'a>(&'a [Value], &'a [&'a str]);

impl Serialize for Rows<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|value| Row(value, self.1)))
    }
}

struct Row<'a>(&'a Value, &'a [&'a str]);

impl Serialize for Row<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Some(object) = self.0.as_object() else {
            return self.0.serialize(serializer);
        };
        serializer.collect_map(
            object
                .iter()
                .filter(|(key, _)| !self.1.contains(&key.as_str())),
        )
    }
}
