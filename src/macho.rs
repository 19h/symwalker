use std::path::Path;

use anyhow::{Context, Result};
use object::macho::*;
use object::read::macho::{
    FatArch, MachHeader, MachOFatFile32, MachOFatFile64, Nlist, Section, Segment,
};
use object::{Endianness, ReadRef};

use crate::binary::{c_string, open_file, read_magic, BinaryInfo, Image, ImageData, Kind};

pub fn inspect(image: &Image, kind: Kind, info: &mut BinaryInfo, security: bool) -> Result<bool> {
    let Some(slice) = slices(image, kind)?.into_iter().next() else {
        return Ok(false);
    };
    match slice_kind(slice)? {
        Kind::Mach32 => inspect_header::<MachHeader32<Endianness>>(slice, info, security)?,
        Kind::Mach64 => inspect_header::<MachHeader64<Endianness>>(slice, info, security)?,
        _ => anyhow::bail!("expected a thin Mach-O slice"),
    }
    Ok(true)
}

pub fn uuids(path: &Path) -> Result<Vec<String>> {
    let mut file = open_file(path)?;
    let Some(kind) = read_magic(&mut file)? else {
        return Ok(Vec::new());
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(Vec::new());
    }
    let image = Image::new(file, metadata.len());
    let mut uuids = Vec::new();
    for slice in slices(&image, kind)? {
        let uuid = match slice_kind(slice)? {
            Kind::Mach32 => dsym_uuid::<MachHeader32<Endianness>>(slice)?,
            Kind::Mach64 => dsym_uuid::<MachHeader64<Endianness>>(slice)?,
            _ => None,
        };
        if let Some(uuid) = uuid {
            uuids.push(format_uuid(uuid));
        }
    }
    Ok(uuids)
}

fn slices(image: &Image, kind: Kind) -> Result<Vec<ImageData<'_>>> {
    let data = image.data();
    match kind {
        Kind::Mach32 | Kind::Mach64 => Ok(vec![data]),
        Kind::Fat32 => {
            // A Java version and constant pool can overlap the fat header.
            // Give a valid architecture table precedence.
            let parsed = MachOFatFile32::parse(data)
                .map_err(anyhow::Error::from)
                .and_then(|fat| fat_slices(image, fat.arches()));
            match parsed {
                Err(_) if java_class_header(data) => Ok(Vec::new()),
                result => result,
            }
        }
        Kind::Fat64 => fat_slices(image, MachOFatFile64::parse(data)?.arches()),
        Kind::Elf => Ok(Vec::new()),
    }
}

fn java_class_header(data: ImageData<'_>) -> bool {
    data.read_bytes_at(4, 7).is_ok_and(|header| {
        let minor = u16::from_be_bytes([header[0], header[1]]);
        let major = u16::from_be_bytes([header[2], header[3]]);
        let constant_pool_count = u16::from_be_bytes([header[4], header[5]]);
        let first_tag = header[6];

        matches!(minor, 0..=3 | 65535)
            && (45..=255).contains(&major)
            && constant_pool_count > 1
            && matches!(first_tag, 1 | 3..=12 | 15..=20)
    })
}

fn fat_slices<'a, F: FatArch>(image: &'a Image, arches: &[F]) -> Result<Vec<ImageData<'a>>> {
    anyhow::ensure!(!arches.is_empty(), "empty fat Mach-O architecture table");

    let table_end = (size_of::<FatHeader>() + std::mem::size_of_val(arches)) as u64;
    let min_slice_size = size_of::<MachHeader32<Endianness>>() as u64;

    arches
        .iter()
        .map(|arch| {
            let (offset, size) = arch.file_range();
            anyhow::ensure!(
                offset >= table_end && size >= min_slice_size,
                "invalid fat Mach-O slice geometry"
            );

            image
                .range(offset, size)
                .context("invalid fat Mach-O slice range")
        })
        .collect()
}

fn slice_kind(data: ImageData<'_>) -> Result<Kind> {
    let magic = data
        .read_bytes_at(0, 4)
        .map_err(|_| anyhow::anyhow!("truncated Mach-O magic"))?;
    crate::binary::kind(magic.try_into().expect("four bytes"))
        .context("unknown Mach-O slice format")
}

fn dsym_uuid<'a, H: MachHeader>(data: impl ReadRef<'a>) -> Result<Option<[u8; 16]>> {
    let header = H::parse(data, 0)?;
    let endian = header.endian()?;
    if header.filetype(endian) == MH_DSYM {
        Ok(header.uuid(endian, data, 0)?)
    } else {
        Ok(None)
    }
}

fn inspect_header<'a, H: MachHeader>(
    data: impl ReadRef<'a>,
    info: &mut BinaryInfo,
    security: bool,
) -> Result<()> {
    let header = H::parse(data, 0)?;
    let endian = header.endian()?;
    let flags = header.flags(endian);
    let cputype = header.cputype(endian);
    info.binary_type = "Mach-O".into();
    info.architecture = match cputype {
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_X86 => "i386",
        CPU_TYPE_ARM => "ARM",
        CPU_TYPE_ARM64 => "ARM64",
        CPU_TYPE_ARM64_32 => "ARM64_32",
        CPU_TYPE_POWERPC => "PowerPC",
        CPU_TYPE_POWERPC64 => "PowerPC64",
        _ => "",
    }
    .to_owned();
    if info.architecture.is_empty() {
        info.architecture = format!("Unknown (0x{cputype:x})");
    }
    info.is_64bit = header.is_type_64();
    info.is_stripped = true;
    info.is_executable = header.filetype(endian) == MH_EXECUTE;
    info.is_library = header.filetype(endian) == MH_DYLIB;
    info.is_pie = flags & MH_PIE != 0;
    info.has_nx = flags & MH_NO_HEAP_EXECUTION != 0;

    let mut commands = header.load_commands(endian, data, 0)?;
    while let Some(command) = commands.next()? {
        if let Some(uuid) = command.uuid()? {
            info.uuid = Some(format_uuid(uuid.uuid));
        } else if let Some(entry) = command.entry_point()? {
            let offset = entry.entryoff.get(endian);
            info.entry_point = Some(format!("0x{offset:x}"));
        } else if let Some((segment, sections)) = H::Segment::from_command(command)? {
            info.has_debug_info |= segment.name() == b"__DWARF"
                || segment
                    .sections(endian, sections)?
                    .iter()
                    .any(|section| section.name().starts_with(b"__debug"));
        } else if let Some(command) = command.symtab()? {
            info.is_stripped = command.nsyms.get(endian) == 0;
            if security && !info.is_stripped {
                let symbols = command.symbols::<H, _>(endian, data)?;
                let strings = data
                    .read_bytes_at(
                        command.stroff.get(endian).into(),
                        command.strsize.get(endian).into(),
                    )
                    .map_err(|_| anyhow::anyhow!("invalid Mach-O string table range"))?;
                info.has_canary = symbols.iter().any(|symbol| {
                    matches!(
                        c_string(strings, symbol.n_strx(endian)),
                        Some(b"___stack_chk_fail" | b"___stack_chk_guard")
                    )
                });
            }
        }
    }
    Ok(())
}

fn format_uuid(uuid: [u8; 16]) -> String {
    uuid::Uuid::from_bytes(uuid)
        .to_string()
        .to_ascii_uppercase()
}
