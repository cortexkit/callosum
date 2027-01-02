use std::{
    io,
    path::{Path, PathBuf},
};

use cortexkit_doctor::FindingId;
use cortexkit_doctor_conformance::{Adapter, Outcome};
use cortexkit_store::{
    repair::kit::{Damager, PageUse},
    Isolation, StorageBackend, StorageDescriptor,
};
use fed_module::store::{write_startup_damage_notice, FedStore};

struct CallosumDoctor {
    program: PathBuf,
    store: Store,
    repair: FindingId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Store {
    InOrder,
    /// A page is damaged, and the program has noticed it. So the quick check knows it, too.
    DamageNoticed,
    /// Only the full check can find the damaged page.
    DamageUnnoticed,
}

impl CallosumDoctor {
    fn new(store: Store) -> Self {
        Self {
            program: crate::common::ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-callosum"))),
            store,
            repair: FindingId::new("store.corrupt").unwrap(),
        }
    }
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
        if self.store != Store::InOrder {
            let mut damager = Damager::new(&store_path, 1).map_err(io::Error::other)?;
            let page = damager
                .any_page_of("fed_audit", PageUse::Leaf)
                .ok_or_else(|| io::Error::other("the audit table has no page"))?;
            damager.noise(page).map_err(io::Error::other)?;
        }
        if self.store == Store::DamageNoticed {
            write_startup_damage_notice(&module_dir)?;
        }
        // Offline migration does not run the serving boot step that writes the
        // catalog; the conformance fixture deliberately starts without one.
        Ok(())
    }

    fn fixable_id(&self) -> Option<&FindingId> {
        (self.store == Store::DamageNoticed).then_some(&self.repair)
    }

    fn full_fixable_id(&self) -> Option<&FindingId> {
        (self.store == Store::DamageUnnoticed).then_some(&self.repair)
    }

    fn non_prompting(&self) -> bool {
        true
    }
}

const RULES: [&str; 15] = [
    "output.valid",
    "check.read_only",
    "check.full",
    "check.unasked_members",
    "fix.stale_digest",
    "fix.module_running",
    "fix.no_presence_prompt",
    "fix.full_recheck",
    "fix.no_change_on_refusal",
    "fix.unasked_sentence",
    "fix.unasked_progress",
    "fix.progress_stderr_only",
    "manifest.valid",
    "manifest.digest",
    "cli.help",
];

/// The kit reports these only if the program breaks them, and never as passed.
const ONLY_IF_BROKEN: [&str; 3] = [
    "fix.unasked_sentence",
    "fix.unasked_progress",
    "fix.progress_stderr_only",
];

/// Every rule passes, except that those in `skipped` have nothing to check.
fn assert_conforms(mut adapter: CallosumDoctor, skipped: &[&str]) {
    let results = cortexkit_doctor_conformance::run(&mut adapter);
    let names: Vec<_> = results.iter().map(|result| result.name).collect();
    assert_eq!(names, RULES);
    for result in &results {
        let may_be_skipped =
            skipped.contains(&result.name) || ONLY_IF_BROKEN.contains(&result.name);
        let as_expected = match result.outcome {
            Outcome::Passed => !may_be_skipped,
            Outcome::Skipped { .. } => may_be_skipped,
            _ => false,
        };
        assert!(as_expected, "{}: {:?}", result.name, result.outcome);
    }
}

#[test]
fn doctor_v1_conformance() {
    let fixes: Vec<_> = RULES
        .into_iter()
        .filter(|name| name.starts_with("fix."))
        .collect();
    assert_conforms(CallosumDoctor::new(Store::InOrder), &fixes);
}

/// The repair is never applied here: the kit gives the program nobody who could confirm it.
/// `fix.module_running` has nothing to check, because the program's own tests cover it.
#[test]
fn doctor_v1_conformance_of_the_store_repair() {
    assert_conforms(
        CallosumDoctor::new(Store::DamageNoticed),
        &["fix.module_running", "fix.full_recheck"],
    );
    assert_conforms(
        CallosumDoctor::new(Store::DamageUnnoticed),
        &[
            "fix.stale_digest",
            "fix.module_running",
            "fix.no_presence_prompt",
        ],
    );
}
