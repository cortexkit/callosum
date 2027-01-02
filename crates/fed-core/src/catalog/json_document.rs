use std::sync::{Arc, OnceLock};

use serde::Deserialize as _;
use serde_json::{Map, Value};

/// A JSON value stored as shared, minified text in `serde_json::Value` key order.
/// Use `value.into()` to store a schema, and [`Self::to_value`] at a boundary
/// that requires a parsed JSON tree.
#[derive(Debug, Clone)]
pub struct JsonDocument(Arc<str>);

impl JsonDocument {
    /// The bytes `serde_json` would write directly from the original value.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn to_value(&self) -> Value {
        let mut de = serde_json::Deserializer::from_str(self.as_str());
        // The text was written from a Value and may come from a caller that
        // allows deeper nesting than serde_json's default reader.
        de.disable_recursion_limit();
        Value::deserialize(&mut de).expect("serialized JSON value")
    }
}

impl From<&Value> for JsonDocument {
    fn from(value: &Value) -> Self {
        Self(serde_json::to_string(value).expect("JSON value").into())
    }
}

impl From<Value> for JsonDocument {
    fn from(value: Value) -> Self {
        Self::from(&value)
    }
}

impl From<&Map<String, Value>> for JsonDocument {
    fn from(value: &Map<String, Value>) -> Self {
        Self(serde_json::to_string(value).expect("JSON object").into())
    }
}

impl Default for JsonDocument {
    fn default() -> Self {
        static EMPTY_OBJECT: OnceLock<Arc<str>> = OnceLock::new();
        Self(Arc::clone(EMPTY_OBJECT.get_or_init(|| "{}".into())))
    }
}

impl PartialEq for JsonDocument {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || self.0 == other.0
            // Value compares the two signed floating-point zeros equal, but
            // its serializer preserves their signs in the bytes it writes.
            || ((self.0.contains("-0.0") || other.0.contains("-0.0"))
                && self.to_value() == other.to_value())
    }
}

impl Eq for JsonDocument {}
