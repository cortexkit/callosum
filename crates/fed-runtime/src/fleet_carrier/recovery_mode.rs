use super::FedStore;

const RECOVERY_BUILD: RecoveryMode = RecoveryMode::Reader;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryMode {
    Reader,
    Active,
}

impl RecoveryMode {
    /// Resolve once on the startup blocking pool. An unreadable origin cannot
    /// establish that an activating build has a schema-compatible undo target.
    pub fn for_store(store: &FedStore) -> Self {
        Self::from_origin(RECOVERY_BUILD, store.permission_recovery_reader_mode().ok())
    }

    pub(super) fn from_origin(build: Self, migrated_existing_store: Option<bool>) -> Self {
        match (build, migrated_existing_store) {
            (Self::Active, Some(false)) => Self::Active,
            _ => Self::Reader,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_reader_release_is_reader_only_and_activation_requires_a_compatible_origin() {
        use RecoveryMode::{Active, Reader};

        assert_eq!(RECOVERY_BUILD, Reader);
        for origin in [None, Some(true), Some(false)] {
            assert_eq!(RecoveryMode::from_origin(Reader, origin), Reader);
        }
        for (origin, expected) in [(None, Reader), (Some(true), Reader), (Some(false), Active)] {
            assert_eq!(RecoveryMode::from_origin(Active, origin), expected);
        }
    }
}
