//! The version that a phone or an app names in its ordinary hello (fed-wire
//! §6, `app_version`).
//!
//! It is only what the app says about itself, for a person to read. Nothing
//! may be decided by it.

use std::{error::Error, fmt};

use serde_json::Value;

/// `version` and `build` are 1 to this many characters each.
pub const APP_VERSION_MAX_PART_BYTES: usize = 32;

/// A version and a build number whose characters and lengths were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppVersion {
    version: String,
    build: String,
}

/// `version` or `build` isn't 1 to 32 characters of `A-Z a-z 0-9 . _ + -`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadAppVersion {
    /// The member that is wrong: `version` or `build`.
    pub member: &'static str,
}

impl fmt::Display for BadAppVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "app {} isn't 1 to {APP_VERSION_MAX_PART_BYTES} characters of A-Z a-z 0-9 . _ + -",
            self.member
        )
    }
}

impl Error for BadAppVersion {}

impl AppVersion {
    pub fn new(
        version: impl Into<String>,
        build: impl Into<String>,
    ) -> Result<Self, BadAppVersion> {
        let checked = Self {
            version: version.into(),
            build: build.into(),
        };
        for (member, text) in [("version", &checked.version), ("build", &checked.build)] {
            if !(1..=APP_VERSION_MAX_PART_BYTES).contains(&text.len())
                || !text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            {
                return Err(BadAppVersion { member });
            }
        }
        Ok(checked)
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn build(&self) -> &str {
        &self.build
    }

    pub(crate) fn to_wire(&self) -> Value {
        serde_json::json!({"version": self.version, "build": self.build})
    }

    /// The received member, or `None` if it is anything else than exactly the
    /// two checked strings.
    ///
    /// Other hello members refuse the session when they are malformed. This
    /// one is only for display, so a mistake in it must not cost an app its
    /// connection.
    pub(crate) fn from_wire(value: &Value) -> Option<Self> {
        let members = value.as_object().filter(|members| members.len() == 2)?;
        Self::new(
            members.get("version")?.as_str()?,
            members.get("build")?.as_str()?,
        )
        .ok()
    }
}
