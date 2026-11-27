use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use object::read::{ReadCache, ReadCacheRange, ReadRef};
use serde::{Deserialize, Serialize};

use crate::{elf, macho};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct BinaryInfo {
    #[serde(serialize_with = "serialize_path")]
    pub file_path: PathBuf,
    pub file_size: u64,
    pub file_modified: DateTime<Utc>,
    pub binary_type: String, // "ELF" or "Mach-O"
    pub architecture: String,
    pub is_64bit: bool,
    pub is_stripped: bool,
    pub has_debug_info: bool,

    // ELF specific
    pub build_id: Option<String>,
    pub gnu_debuglink: Option<String>,
    pub debug_sections: Vec<String>,

    // Mach-O specific
    pub uuid: Option<String>,
    #[serde(serialize_with = "serialize_optional_path")]
    pub dsym_bundle: Option<PathBuf>,

    // Common debug info
    #[serde(serialize_with = "serialize_optional_path")]
    pub debug_file_path: Option<PathBuf>,
    pub debuginfod_available: Option<bool>,
    pub debuginfod_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debuginfod_error: Option<String>,

    // Binary details
    pub entry_point: Option<String>,
    pub interpreter: Option<String>,
    pub is_pie: bool,
    pub is_executable: bool,
    pub is_library: bool,

    // Security features
    pub has_nx: bool,
    pub has_canary: bool,
    pub has_relro: bool,
    pub has_fortify: bool,
}

fn serialize_path<S: serde::Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

fn serialize_optional_path<S: serde::Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match path {
        Some(path) => serialize_path(path, serializer),
        None => serializer.serialize_none(),
    }
}

impl BinaryInfo {
    pub fn has_local_debug_symbols(&self) -> bool {
        self.debug_file_path.is_some() || self.has_debug_info
    }

    pub fn has_remote_debug_symbols(&self) -> bool {
        self.debuginfod_available.unwrap_or(false)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Elf,
    Mach32,
    Mach64,
    Fat32,
    Fat64,
}

pub fn kind(prefix: [u8; 4]) -> Option<Kind> {
    match u32::from_be_bytes(prefix) {
        0x7f454c46 => Some(Kind::Elf),
        0xfeedface | 0xcefaedfe => Some(Kind::Mach32),
        0xfeedfacf | 0xcffaedfe => Some(Kind::Mach64),
        0xcafebabe => Some(Kind::Fat32),
        0xcafebabf => Some(Kind::Fat64),
        _ => None,
    }
}

pub fn open_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    // A concurrent replacement with a FIFO must not leave a worker blocked in open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

pub fn read_magic(file: &mut File) -> io::Result<Option<Kind>> {
    let mut prefix = [0; 4];
    match file.read_exact(&mut prefix) {
        Ok(()) => Ok(kind(prefix)),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn inspect(
    path: &Path,
    security: bool,
    progress: &crate::progress::Progress,
) -> Result<Option<BinaryInfo>> {
    let mut file = open_file(path).context("open file")?;
    let Some(kind) = read_magic(&mut file).context("read file magic")? else {
        return Ok(None);
    };
    let _active = progress.work.enter("inspect", path);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(None);
    }
    let data = Image::new(file, metadata.len());
    let mut binary = BinaryInfo {
        file_path: path.to_owned(),
        file_size: metadata.len(),
        file_modified: metadata.modified()?.into(),
        ..BinaryInfo::default()
    };
    if kind == Kind::Elf {
        elf::inspect(data.data(), &mut binary, security)?;
    } else if !macho::inspect(&data, kind, &mut binary, security)? {
        return Ok(None);
    }
    Ok(Some(binary))
}

pub fn c_string(bytes: &[u8], offset: u32) -> Option<&[u8]> {
    let tail = bytes.get(offset as usize..)?;
    let end = tail.iter().take(4096).position(|byte| *byte == 0)?;
    Some(&tail[..end])
}

/// Read only metadata ranges from the opened file. A finite per-image budget
/// prevents corrupt offsets or enormous advertised tables from exhausting RAM.
pub struct Image {
    data: ReadCache<File>,
    size: u64,
    remaining: Cell<u64>,
}

impl Image {
    pub fn new(file: File, size: u64) -> Self {
        Self {
            data: ReadCache::new(file),
            size,
            remaining: Cell::new(64 * 1024 * 1024),
        }
    }

    pub fn data(&self) -> ImageData<'_> {
        self.range(0, self.size).expect("whole image is in bounds")
    }

    pub fn range(&self, offset: u64, size: u64) -> Option<ImageData<'_>> {
        (offset.checked_add(size)? <= self.size).then(|| ImageData {
            data: self.data.range(offset, size),
            remaining: &self.remaining,
        })
    }
}

#[derive(Clone, Copy)]
pub struct ImageData<'a> {
    data: ReadCacheRange<'a, File>,
    remaining: &'a Cell<u64>,
}

impl<'a> ReadRef<'a> for ImageData<'a> {
    fn len(self) -> std::result::Result<u64, ()> {
        self.data.len()
    }

    fn read_bytes_at(self, offset: u64, size: u64) -> std::result::Result<&'a [u8], ()> {
        let remaining = self.remaining.get().checked_sub(size).ok_or(())?;
        let bytes = self.data.read_bytes_at(offset, size)?;
        self.remaining.set(remaining);
        Ok(bytes)
    }

    fn read_bytes_at_until(
        self,
        range: Range<u64>,
        delimiter: u8,
    ) -> std::result::Result<&'a [u8], ()> {
        let bytes = self.data.read_bytes_at_until(range, delimiter)?;
        let remaining = self
            .remaining
            .get()
            .checked_sub(bytes.len() as u64)
            .ok_or(())?;
        self.remaining.set(remaining);
        Ok(bytes)
    }
}
