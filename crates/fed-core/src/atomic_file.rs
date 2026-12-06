//! Same-directory, crash-safe publication for small persistent files.

use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// The published mode. Staging starts owner-only while contents are written.
pub enum FileMode {
    OwnerOnly,
    Preserve(Permissions),
}

/// A uniquely named temporary file, removed on failure or abandonment.
/// Callers retain their own writer locks and replacement-identity checks.
pub struct AtomicFile {
    destination: PathBuf,
    temporary: PathBuf,
    file: Option<File>,
    permissions: Option<Permissions>,
}

impl AtomicFile {
    pub fn new(destination: &Path, mode: FileMode) -> io::Result<Self> {
        refuse_symlink(destination)?;
        let parent = parent_dir(destination);
        destination.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "destination has no file name")
        })?;
        // A valid destination can already use the full filename length limit.
        let temporary = parent.join(format!(".tmp-{:016x}", rand::random::<u64>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&temporary)?;
        let mut staged = Self {
            destination: destination.to_owned(),
            temporary,
            file: Some(file),
            permissions: None,
        };
        match mode {
            FileMode::OwnerOnly => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    staged
                        .file
                        .as_ref()
                        .unwrap()
                        .set_permissions(Permissions::from_mode(0o600))?;
                }
                #[cfg(windows)]
                cortexkit_lease::protect_file(&staged.temporary).map_err(io::Error::other)?;
            }
            FileMode::Preserve(permissions) => {
                staged.permissions = Some(permissions);
            }
        }
        Ok(staged)
    }

    /// The staging path lets a caller apply additional protection before writing.
    pub fn temporary_path(&self) -> &Path {
        &self.temporary
    }

    pub fn write_all(&mut self, contents: &[u8]) -> io::Result<()> {
        self.file.as_mut().unwrap().write_all(contents)
    }

    /// Sync contents before publication. A hard link publishes a new name
    /// without overwriting a concurrent creator, followed by a directory sync.
    /// Replacement uses a durable same-directory rename instead.
    pub fn publish(self, no_replace: bool) -> io::Result<()> {
        self.publish_with_barriers(
            no_replace,
            cortexkit_lease::sync_dir,
            cortexkit_lease::durable_replace,
        )
    }

    fn publish_with_barriers(
        mut self,
        no_replace: bool,
        sync_directory: impl FnOnce(&Path) -> io::Result<()>,
        replace: impl FnOnce(&Path, &Path) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(permissions) = self.permissions.take() {
            self.file.as_ref().unwrap().set_permissions(permissions)?;
        }
        self.file.as_ref().unwrap().sync_all()?;
        drop(self.file.take());
        refuse_symlink(&self.destination)?;
        if no_replace {
            fs::hard_link(&self.temporary, &self.destination)?;
            sync_directory(parent_dir(&self.destination))?;
            fs::remove_file(&self.temporary)?;
        } else {
            replace(&self.temporary, &self.destination)?;
        }
        #[cfg(test)]
        crate::identity::record_directory_sync(parent_dir(&self.destination));
        Ok(())
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.temporary);
    }
}

fn refuse_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to replace a symbolic link",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
