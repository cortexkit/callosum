use std::{
    io,
    path::{Path, PathBuf},
};

use cortexkit_doctor_conformance::{Adapter, Outcome};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_module::store::FedStore;

struct CallosumDoctor {
    program: PathBuf,
}

impl Adapter for CallosumDoctor {
    fn program(&self) -> &Path {
        &self.program
    }

    fn seed(&mut self, data: &Path, _config: &Path) -> io::Result<()> {
        let module_dir = data.join("cortexkit").join("callosum");
        std::fs::create_dir_all(&module_dir)?;
        let store_path = module_dir.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: "callosum".to_owned(),
            storage_namespace: "default".to_owned(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: store_path.to_string_lossy().into_owned(),
            },
        };
        drop(FedStore::open(&descriptor).map_err(io::Error::other)?);
        for sidecar in ["store.db-wal", "store.db-shm"] {
            if module_dir.join(sidecar).exists() {
                return Err(io::Error::other(format!(
                    "closed seed store left {sidecar} behind"
                )));
            }
        }
        // Offline migration does not run the serving boot step that writes the
        // catalog; the conformance fixture deliberately starts without one.
        Ok(())
    }

    fn non_prompting(&self) -> bool {
        true
    }
}

#[test]
fn doctor_v1_conformance() {
    let mut adapter = CallosumDoctor {
        program: crate::common::ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-callosum"))),
    };
    let results = cortexkit_doctor_conformance::run(&mut adapter);
    let names: Vec<_> = results.iter().map(|result| result.name).collect();
    assert_eq!(
        names,
        vec![
            "output.valid",
            "check.read_only",
            "check.full",
            "check.unasked_members",
            "fix.stale_digest",
            "fix.module_running",
            "fix.no_presence_prompt",
            "fix.full_recheck",
            "fix.no_change_on_refusal",
            "manifest.valid",
            "manifest.digest",
            "cli.help",
        ]
    );
    for result in &results {
        let expected_skip = matches!(
            (result.name, &result.outcome),
            (
                "fix.stale_digest"
                    | "fix.module_running"
                    | "fix.no_presence_prompt"
                    | "fix.full_recheck"
                    | "fix.no_change_on_refusal",
                Outcome::Skipped { .. }
            )
        );
        assert!(
            expected_skip || matches!(result.outcome, Outcome::Passed),
            "{}: {:?}",
            result.name,
            result.outcome
        );
    }
}
