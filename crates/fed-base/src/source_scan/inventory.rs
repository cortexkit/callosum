//! File roles for source guards. A filename is not evidence that a file is test-only.

use std::{
    path::{Path, PathBuf},
    sync::LazyLock,
};

use super::{
    program_source_dirs,
    test_includes::{not_compiled_cover, test_files},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    Production,
    TestOnly,
}

pub struct SourceFile {
    pub package: String,
    /// Path within the package's src/ directory.
    pub path: PathBuf,
    pub role: Role,
    pub text: String,
}

fn walk(path: &Path, files: &mut Vec<PathBuf>) {
    for entry in path
        .read_dir()
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    {
        let entry = entry.expect("source entry is readable");
        let path = entry.path();
        if entry.file_type().expect("source type is readable").is_dir() {
            walk(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn load() -> Vec<SourceFile> {
    let roots = program_source_dirs();
    let mut files = Vec::new();
    for root in &roots {
        walk(root, &mut files);
    }
    files.sort();
    let sources: Vec<_> = files
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            (path, text)
        })
        .collect();
    let tests = test_files(
        sources
            .iter()
            .map(|(path, text)| (path.as_path(), text.as_str())),
        not_compiled_cover,
    );
    sources
        .into_iter()
        .map(|(path, text)| {
            let root = roots
                .iter()
                .find(|root| path.starts_with(root))
                .expect("walked a source directory");
            SourceFile {
                package: root
                    .parent()
                    .and_then(Path::file_name)
                    .expect("package folder")
                    .to_string_lossy()
                    .into_owned(),
                path: path
                    .strip_prefix(root)
                    .expect("path below source root")
                    .to_owned(),
                role: if tests.contains(&path) {
                    Role::TestOnly
                } else {
                    Role::Production
                },
                text,
            }
        })
        .collect()
}

pub fn program_sources() -> &'static [SourceFile] {
    static SOURCES: LazyLock<Vec<SourceFile>> = LazyLock::new(load);
    &SOURCES
}

pub fn runtime_sources() -> impl Iterator<Item = &'static SourceFile> {
    program_sources().iter().filter(|file| {
        let path = file.path.as_path();
        match file.package.as_str() {
            "fed-runtime" => {
                path == Path::new("runtime.rs")
                    || path == Path::new("fleet_carrier.rs")
                    || path.starts_with("runtime")
                    || path.starts_with("fleet_carrier")
            }
            "fed-base" => [
                "device_access.rs",
                "device_access_tests.rs",
                "release_proof.rs",
            ]
            .iter()
            .any(|name| path == Path::new(name)),
            _ => false,
        }
    })
}

pub fn store_sources() -> impl Iterator<Item = &'static SourceFile> {
    program_sources()
        .iter()
        .filter(|file| match file.package.as_str() {
            "fed-store" => file.path == Path::new("store.rs") || file.path.starts_with("store"),
            "fed-runtime" => file.path == Path::new("store_runtime_tests.rs"),
            _ => false,
        })
}

fn aggregate(files: impl Iterator<Item = &'static SourceFile>) -> String {
    let mut source = String::new();
    for file in files.filter(|file| file.role == Role::Production) {
        source.push_str(&file.text);
        source.push('\n');
    }
    source
}

pub fn runtime_source() -> &'static str {
    static SOURCE: LazyLock<String> = LazyLock::new(|| aggregate(runtime_sources()));
    &SOURCE
}

pub fn store_source() -> &'static str {
    static SOURCE: LazyLock<String> = LazyLock::new(|| aggregate(store_sources()));
    &SOURCE
}
