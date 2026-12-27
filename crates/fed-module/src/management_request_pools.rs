use serde::de::{Error, IgnoredAny, MapAccess, Visitor};
use serde::Deserializer;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::fmt;
use subc_client_rs::{RequestClass, RequestPools};

pub(super) fn for_watches(watches: &'static [&'static str]) -> RequestPools {
    RequestPools::new().with_long_held(128, move |body| classify(watches, body))
}

fn classify(watches: &'static [&'static str], body: &[u8]) -> RequestClass {
    struct ManagementMethod;

    impl<'de> Visitor<'de> for ManagementMethod {
        type Value = Option<&'de RawValue>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a management request object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
            let mut method = None;
            while let Some(key) = fields.next_key::<Cow<'_, str>>()? {
                if key == "method" {
                    // The dispatch decoder uses the last occurrence of a member.
                    method = Some(fields.next_value()?);
                } else {
                    fields.next_value::<IgnoredAny>()?;
                }
            }
            Ok(method)
        }
    }

    let mut decoder = serde_json::Deserializer::from_slice(body);
    let method = decoder
        .deserialize_map(ManagementMethod)
        .and_then(|method| {
            decoder.end()?;
            let value = method.ok_or_else(|| serde_json::Error::missing_field("method"))?;
            serde_json::from_str::<String>(value.get())
        });
    match method
        .ok()
        .and_then(|method| watches.iter().find(|&&watch| watch == method))
    {
        Some(&watch) => RequestClass::long_held().with_op(watch),
        None => RequestClass::default_pool(),
    }
}
