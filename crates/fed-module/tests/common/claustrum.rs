//! A supervised vault substitute gives daemon rigs their own module-secret space.
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

fn binary() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY
        .get_or_init(|| {
            super::ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-callosum-test-vault")))
        })
        .clone()
}

pub(super) fn install(config: &mut Value, rig: &Path) {
    let Some(modules) = config.get_mut("modules").and_then(Value::as_object_mut) else {
        return;
    };
    if !modules.contains_key("callosum") {
        return;
    }
    modules.entry("claustrum").or_insert_with(|| {
        json!({
            "program": binary(),
            "env": { "CALLOSUM_TEST_VAULT_STATE": rig.join("claustrum-secrets.json") }
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claustrum_config_is_per_rig_and_stable_across_replacement() {
        let root = super::super::unique_temp_dir("claustrum-config");
        let mut first = json!({"modules":{"callosum":{}}});
        install(&mut first, &root);
        let mut replacement = json!({"modules":{"callosum":{}}});
        install(&mut replacement, &root);
        assert_eq!(first, replacement);
        assert_eq!(
            first["modules"]["claustrum"]["env"]["CALLOSUM_TEST_VAULT_STATE"],
            json!(root.join("claustrum-secrets.json"))
        );
        let mut other = json!({"modules":{"callosum":{}}});
        install(&mut other, &root.join("another-rig"));
        assert_ne!(
            first["modules"]["claustrum"]["env"],
            other["modules"]["claustrum"]["env"]
        );
        assert!(
            Path::new(first["modules"]["claustrum"]["program"].as_str().unwrap())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("ckdev-")
        );
    }

    #[test]
    fn claustrum_config_preserves_explicit_provider_and_skips_unrelated_rigs() {
        let mut explicit =
            json!({"modules":{"callosum":{},"claustrum":{"program":"custom-vault"}}});
        let before = explicit.clone();
        install(&mut explicit, Path::new("rig"));
        assert_eq!(explicit, before);
        let mut unrelated = json!({"modules":{"stub":{}}});
        let before = unrelated.clone();
        install(&mut unrelated, Path::new("rig"));
        assert_eq!(unrelated, before);
    }
}
