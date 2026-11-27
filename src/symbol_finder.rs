use std::collections::HashMap;
use std::fs;
use std::io::{self, Seek};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use walkdir::WalkDir;

use crate::binary::{open_file, read_magic, Kind};
use crate::{elf, macho};

pub fn find_elf(
    binary: &Path,
    build_id: Option<&str>,
    debuglink: Option<(&str, Option<u32>)>,
) -> Option<PathBuf> {
    let parent = binary.parent()?;
    if let Some(id) = build_id.filter(|id| id.len() > 2) {
        let (prefix, suffix) = id.split_at(2);
        for base in ["/usr/lib/debug/.build-id", "/lib/debug/.build-id"] {
            let directory = Path::new(base).join(prefix);
            for path in [
                directory.join(format!("{suffix}.debug")),
                directory.join(suffix),
            ] {
                if path.is_file() && elf::build_id(&path).ok().flatten().as_deref() == Some(id) {
                    return Some(path);
                }
            }
        }
    }
    if let Some((name, crc)) = debuglink {
        let global = parent
            .strip_prefix("/")
            .ok()
            .map(|path| Path::new("/usr/lib/debug").join(path).join(name));
        for path in [
            Some(parent.join(name)),
            Some(parent.join(".debug").join(name)),
            global,
        ]
        .into_iter()
        .flatten()
        {
            if path != binary && matches_elf(&path, build_id, crc) {
                return Some(path);
            }
        }
    }
    let filename = binary.file_name()?;
    let candidates = [
        appended(binary, ".debug"),
        parent.join(".debug").join(filename),
    ];
    candidates
        .into_iter()
        .find(|path| matches_elf(path, build_id, None))
}

fn matches_elf(path: &Path, expected: Option<&str>, crc: Option<u32>) -> bool {
    if !path.is_file() {
        return false;
    }
    if let Some(crc) = crc {
        let result = open_file(path).and_then(|mut file| {
            if read_magic(&mut file)? != Some(Kind::Elf) {
                return Ok(false);
            }
            file.rewind()?;

            let mut hasher = CrcWriter(crc32fast::Hasher::new());
            io::copy(&mut file, &mut hasher)?;
            Ok(hasher.0.finalize() == crc)
        });
        return result.unwrap_or(false);
    }
    elf::build_id(path).is_ok_and(|actual| expected.is_none() || actual.as_deref() == expected)
}

struct CrcWriter(crc32fast::Hasher);

impl io::Write for CrcWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn appended(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[derive(Default)]
pub struct DsymIndex(OnceLock<HashMap<String, PathBuf>>);

impl DsymIndex {
    pub fn find(&self, path: &Path, uuid: &str) -> Option<PathBuf> {
        let adjacent = appended(path, ".dSYM");
        if bundle_uuids(&adjacent).iter().any(|value| value == uuid) {
            return Some(adjacent);
        }
        self.0.get_or_init(index_derived_data).get(uuid).cloned()
    }
}

fn index_derived_data() -> HashMap<String, PathBuf> {
    let mut index = HashMap::new();
    if let Some(home) = std::env::var_os("HOME") {
        let root = Path::new(&home).join("Library/Developer/Xcode/DerivedData");
        for entry in WalkDir::new(root)
            .max_depth(8)
            .sort_by_file_name()
            .into_iter()
            .filter_map(Result::ok)
        {
            if entry.file_type().is_dir()
                && entry.path().extension().is_some_and(|ext| ext == "dSYM")
            {
                for uuid in bundle_uuids(entry.path()) {
                    index.entry(uuid).or_insert_with(|| entry.path().to_owned());
                }
            }
        }
    }
    index
}

fn bundle_uuids(path: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(path.join("Contents/Resources/DWARF")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.path().is_file())
        .flat_map(|entry| macho::uuids(&entry.path()).unwrap_or_default())
        .collect()
}
