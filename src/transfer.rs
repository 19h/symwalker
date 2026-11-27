use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{ensure, Context, Result};
use serde::Serialize;
use tempfile::{Builder, NamedTempFile};

use crate::{debuginfod::Artifact, elf, progress::Progress};

pub const TEMP_PREFIX: &str = ".symwalker-";

#[derive(Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Transfer {
    Written { path: String },
    Exists { path: String },
    Shared { path: String },
    NameConflict { path: String },
    NotOnServer,
    NoBuildId,
    LocalSymbols,
    Failed { error: String },
}

impl Transfer {
    pub fn done(&self) -> Option<&str> {
        match self {
            Self::Written { path } => Some(path),
            _ => None,
        }
    }

    pub fn describe(&self) -> &str {
        match self {
            Self::Written { .. } => "written",
            Self::Exists { .. } => "already exists",
            Self::Shared { .. } => "shared",
            Self::NameConflict { .. } => "name conflict",
            Self::NotOnServer => "absent from server",
            Self::NoBuildId => "no build ID",
            Self::LocalSymbols => "local symbols available",
            Self::Failed { .. } => "failed",
        }
    }
}

#[derive(Default, Serialize)]
pub struct Collection {
    pub binary_copied: Option<String>,
    pub symbols_copied: Option<String>,
    pub symbols_downloaded: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_status: Option<Transfer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols_status: Option<Transfer>,
}

#[derive(Clone, Eq, PartialEq)]
enum Source {
    Local(PathBuf),
    BuildId(String),
}

struct Claim {
    source: Source,
    result: OnceLock<Transfer>,
}

#[derive(Default)]
pub struct Transfers {
    claims: Mutex<HashMap<PathBuf, Arc<Claim>>>,
    generated: Mutex<HashSet<PathBuf>>,
}

impl Transfers {
    fn mark_generated(&self, path: &Path) -> Result<()> {
        if path
            .symlink_metadata()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let path = parent
                .canonicalize()?
                .join(path.file_name().expect("destination filename"));
            self.generated.lock().unwrap().insert(path_key(&path));
        }
        Ok(())
    }

    pub fn is_generated(
        &self,
        canonical_root: &Path,
        root: &Path,
        path: &Path,
        follow_links: bool,
    ) -> bool {
        let Ok(relative) = path.strip_prefix(root) else {
            return false;
        };
        let absolute = if follow_links {
            path.canonicalize()
                .unwrap_or_else(|_| canonical_root.join(relative))
        } else {
            canonical_root.join(relative)
        };
        self.generated
            .lock()
            .unwrap()
            .contains(&path_key(&absolute))
    }

    fn claim(
        &self,
        dest: &Path,
        source: Source,
        progress: &Progress,
        perform: impl FnOnce() -> Result<Transfer>,
    ) -> Transfer {
        let Some(parent) = dest.parent() else {
            return failed(dest, progress, "destination has no parent");
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let key = match parent.canonicalize() {
            Ok(parent) => parent.join(dest.file_name().expect("destination has a filename")),
            Err(error) => return failed(dest, progress, error),
        };
        let key = path_key(&key);
        if is_reserved(dest) {
            return failed(dest, progress, "reserved output filename");
        }
        let claim = {
            let mut claims = self.claims.lock().unwrap();
            claims
                .entry(key)
                .or_insert_with(|| {
                    Arc::new(Claim {
                        source: source.clone(),
                        result: OnceLock::new(),
                    })
                })
                .clone()
        };
        let path = dest.display().to_string();
        if claim.source != source {
            progress.error(dest, "multiple different sources use the same destination");
            return Transfer::NameConflict { path };
        }

        let mut owner = false;
        let result = claim.result.get_or_init(|| {
            owner = true;
            perform().unwrap_or_else(|error| failed(dest, progress, format!("{error:#}")))
        });
        if !owner && result.done().is_some() {
            Transfer::Shared { path }
        } else {
            result.clone()
        }
    }

    pub fn copy(&self, source: &Path, dest: &Path, force: bool, progress: &Progress) -> Transfer {
        let absolute = match source.canonicalize() {
            Ok(path) => path,
            Err(error) => return failed(source, progress, error),
        };
        if !is_reserved(dest) && dest.canonicalize().is_ok_and(|actual| actual == absolute) {
            return existing(dest);
        }

        self.claim(dest, Source::Local(absolute.clone()), progress, || {
            let _active = progress.work.enter("copy", dest);
            let metadata = fs::metadata(&absolute)?;
            if keep_destination(dest, force && metadata.is_file())? {
                return Ok(existing(dest));
            }
            self.mark_generated(dest)?;
            let placed = if metadata.is_dir() {
                copy_bundle(&absolute, dest)?
            } else {
                ensure!(metadata.is_file(), "expected regular copy source");
                publish_file(&absolute, dest, force)?
            };
            if placed {
                progress.copies.fetch_add(1, Relaxed);
                Ok(written(dest))
            } else {
                Ok(existing(dest))
            }
        })
    }

    pub fn download(
        &self,
        id: &str,
        dest: &Path,
        force: bool,
        progress: &Progress,
        fetch: impl FnOnce() -> Result<Option<Arc<Artifact>>>,
    ) -> Transfer {
        self.claim(dest, Source::BuildId(id.to_owned()), progress, || {
            if keep_destination(dest, force)?
                || (dest.is_file() && elf::build_id(dest).ok().flatten().as_deref() == Some(id))
            {
                return Ok(existing(dest));
            }
            let Some(file) = fetch()? else {
                return Ok(Transfer::NotOnServer);
            };
            let _active = progress.work.enter("publish debug symbols", dest);
            self.mark_generated(dest)?;
            if publish_file(file.path.as_ref(), dest, force)? {
                progress.downloads.fetch_add(1, Relaxed);
                Ok(written(dest))
            } else {
                Ok(existing(dest))
            }
        })
    }
}

pub fn is_reserved(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        let name = name.to_string_lossy();
        name.eq_ignore_ascii_case("manifest.json") || name.starts_with(TEMP_PREFIX)
    })
}

pub fn path_key(path: &Path) -> PathBuf {
    #[cfg(any(target_os = "macos", windows))]
    if let Some(value) = path.to_str() {
        return PathBuf::from(value.to_lowercase());
    }
    path.to_owned()
}

fn failed(path: &Path, progress: &Progress, error: impl std::fmt::Display) -> Transfer {
    progress.error(path, &error);
    Transfer::Failed {
        error: error.to_string(),
    }
}

fn existing(path: &Path) -> Transfer {
    Transfer::Exists {
        path: path.display().to_string(),
    }
}

fn written(path: &Path) -> Transfer {
    Transfer::Written {
        path: path.display().to_string(),
    }
}

fn keep_destination(path: &Path, force: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if force {
                ensure!(
                    metadata.is_file(),
                    "refusing to replace a non-regular destination"
                );
            }
            Ok(!force)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub fn prepare_subdirectory(root: &Path, relative: &Path) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            anyhow::bail!("invalid output subdirectory {relative:?}");
        };
        path.push(name);
        if let Err(error) = fs::create_dir(&path) {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error).with_context(|| format!("create output directory {path:?}"));
            }
            ensure!(
                path.symlink_metadata()?.is_dir(),
                "expected a real output directory at {path:?}"
            );
        }
    }
    Ok(path)
}

pub fn temporary_file(parent: &Path) -> io::Result<NamedTempFile> {
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Builder::new().prefix(TEMP_PREFIX).tempfile_in(parent)
}

fn publish_file(source: &Path, dest: &Path, force: bool) -> Result<bool> {
    let file = temporary_file(dest.parent().unwrap())?;
    fs::copy(source, file.path()).with_context(|| format!("copy {}", source.display()))?;
    if force {
        file.persist(dest)?;
    } else if let Err(error) = file.persist_noclobber(dest) {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(error.into());
    }
    Ok(true)
}

fn copy_bundle(source: &Path, dest: &Path) -> Result<bool> {
    let staging = Builder::new()
        .prefix(TEMP_PREFIX)
        .tempdir_in(dest.parent().unwrap())?;
    for entry in walkdir::WalkDir::new(source).min_depth(1) {
        let entry = entry?;
        let target = staging.path().join(entry.path().strip_prefix(source)?);
        if entry.file_type().is_dir() {
            fs::create_dir(&target)?;
        } else if entry.file_type().is_symlink() {
            copy_link(entry.path(), &target)?;
        } else {
            ensure!(
                entry.file_type().is_file(),
                "unsupported file in dSYM bundle: {:?}",
                entry.path()
            );
            fs::copy(entry.path(), &target)?;
        }
    }
    match rename_directory(staging.path(), dest) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn copy_link(source: &Path, dest: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(fs::read_link(source)?, dest)
}

#[cfg(windows)]
fn copy_link(source: &Path, dest: &Path) -> io::Result<()> {
    use std::os::windows::fs::{symlink_dir, symlink_file, FileTypeExt};
    let target = fs::read_link(source)?;
    if source.symlink_metadata()?.file_type().is_symlink_dir() {
        symlink_dir(target, dest)
    } else {
        symlink_file(target, dest)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_directory(source: &Path, dest: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let source = CString::new(source.as_os_str().as_bytes())?;
    let dest = CString::new(dest.as_os_str().as_bytes())?;
    // Both pointers refer to live, NUL-terminated paths for the call.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            dest.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(source.as_ptr(), dest.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_directory(source: &Path, dest: &Path) -> io::Result<()> {
    if dest.symlink_metadata().is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    fs::rename(source, dest)
}
