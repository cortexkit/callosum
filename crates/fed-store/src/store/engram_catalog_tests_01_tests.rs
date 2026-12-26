
    #[cfg(test)]
    use super::*;
    #[cfg(test)]
    #[test]
    fn catalog_is_written_once_owner_only_and_rewritten_when_changed() {
        let dir = std::env::temp_dir().join(format!("engram-catalog-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(ENGRAM_CATALOG);

        assert!(
            ensure_engram_catalog(&dir).unwrap(),
            "first run writes the file"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), ENGRAM_CATALOG_BYTES);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(
            !ensure_engram_catalog(&dir).unwrap(),
            "identical bytes are left alone"
        );

        fs::write(&path, "{}").unwrap();
        assert!(
            ensure_engram_catalog(&dir).unwrap(),
            "a changed file is replaced"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), ENGRAM_CATALOG_BYTES);
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file is left behind"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
    #[cfg(test)]
    #[test]
    fn catalog_names_every_portable_file_the_store_creates() {
        let catalog: serde_json::Value = serde_json::from_str(ENGRAM_CATALOG_BYTES).unwrap();
        assert_eq!(catalog["module_id"], "callosum");
        let paths: Vec<&str> = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        // Engram refuses a portable path that is missing at capture time, so
        // each one must be a file the store guarantees to exist.
        assert_eq!(
            paths,
            ["store.db", ROSTER_RETIREMENTS_JOURNAL, super::AUDIT_BREAKS_DIR]
        );
    }
    /// Trust import replays the retirement journal over a restored store. A
    /// journal copied before the store can end on a retirement that a re-pair
    /// recorded in the store has since superseded, and replay would retire
    /// that peer again. Engram must copy the journal after the database.
    #[cfg(test)]
    #[test]
    fn catalog_captures_the_retirement_journal_after_the_store() {
        let catalog: serde_json::Value = serde_json::from_str(ENGRAM_CATALOG_BYTES).unwrap();
        let journal = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["path"] == ROSTER_RETIREMENTS_JOURNAL)
            .unwrap();
        assert_eq!(journal["mechanism"], "filetree");
        assert_eq!(journal["capture"], "after_databases");
    }
