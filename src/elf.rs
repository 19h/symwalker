use std::path::{Component, Path};

use anyhow::{Context, Result};
use object::elf::*;
use object::read::elf::{FileHeader, NoteIterator, ProgramHeader, SectionHeader, Sym};
use object::{Endianness, ReadRef};

use crate::binary::{c_string, open_file, read_magic, BinaryInfo, Image, ImageData, Kind};
use crate::elf_dynamic::Dynamic;

pub fn inspect(data: ImageData<'_>, info: &mut BinaryInfo, security: bool) -> Result<()> {
    match class(data)? {
        ELFCLASS32 => inspect_header::<FileHeader32<Endianness>>(data, info, security),
        ELFCLASS64 => inspect_header::<FileHeader64<Endianness>>(data, info, security),
        _ => anyhow::bail!("unknown ELF class"),
    }
}

pub fn build_id(path: &Path) -> Result<Option<String>> {
    let mut file = open_file(path)?;
    anyhow::ensure!(
        read_magic(&mut file)? == Some(Kind::Elf),
        "expected an ELF file"
    );
    let metadata = file.metadata()?;
    anyhow::ensure!(metadata.is_file(), "expected a regular file");
    let image = Image::new(file, metadata.len());
    let data = image.data();
    match class(data)? {
        ELFCLASS32 => header_build_id::<FileHeader32<Endianness>>(data),
        ELFCLASS64 => header_build_id::<FileHeader64<Endianness>>(data),
        _ => anyhow::bail!("unknown ELF class"),
    }
}

fn class<'a>(data: impl ReadRef<'a>) -> Result<u8> {
    data.read_bytes_at(4, 1)
        .map(|bytes| bytes[0])
        .map_err(|_| anyhow::anyhow!("truncated ELF identification"))
}

fn header_build_id<'a, H: FileHeader>(data: impl ReadRef<'a>) -> Result<Option<String>> {
    let header = H::parse(data)?;
    let endian = header.endian()?;
    find_build_id::<H>(
        data,
        endian,
        header.section_headers(endian, data)?,
        header.program_headers(endian, data)?,
    )
}

fn inspect_header<'a, H: FileHeader>(
    data: impl ReadRef<'a>,
    info: &mut BinaryInfo,
    security: bool,
) -> Result<()> {
    let header = H::parse(data)?;
    let endian = header.endian()?;
    let sections = header.section_headers(endian, data)?;
    let segments = header.program_headers(endian, data)?;
    let names = match header.section_strings_index(endian, data) {
        Ok(index) => sections
            .get(index.0)
            .context("invalid ELF section name table index")?
            .data(endian, data)
            .map_err(|_| anyhow::anyhow!("invalid ELF section name table range"))?,
        Err(_) if header.e_shstrndx(endian) == 0 => &[],
        Err(error) => return Err(error.into()),
    };

    info.binary_type = "ELF".into();
    let machine = header.e_machine(endian);
    info.architecture = match machine {
        EM_X86_64 => "x86_64",
        EM_386 => "i386",
        EM_ARM => "ARM",
        EM_AARCH64 => "AArch64",
        EM_RISCV => "RISC-V",
        EM_PPC => "PowerPC",
        EM_PPC64 => "PowerPC64",
        EM_MIPS => "MIPS",
        EM_S390 => "S390",
        _ => "",
    }
    .to_owned();
    if info.architecture.is_empty() {
        info.architecture = format!("Unknown (0x{machine:x})");
    }
    info.is_64bit = header.is_class_64();
    info.is_stripped = true;
    let entry: u64 = header.e_entry(endian).into();
    info.entry_point = (entry != 0).then(|| format!("0x{entry:x}"));

    let mut debuglink = None;
    for section in sections {
        if section.sh_type(endian) == SHT_SYMTAB {
            info.is_stripped = false;
        }
        let Some(name) = c_string(names, section.sh_name(endian)) else {
            continue;
        };
        if name.starts_with(b".debug_") || name.starts_with(b".zdebug_") {
            info.debug_sections
                .push(String::from_utf8_lossy(name).into_owned());
        } else if name == b".gnu_debuglink" {
            let bytes = section
                .data(endian, data)
                .map_err(|_| anyhow::anyhow!("invalid ELF debuglink range"))?;
            if let Some(name) = c_string(bytes, 0).and_then(|name| std::str::from_utf8(name).ok()) {
                info.gnu_debuglink = Some(name.to_owned());
                if safe_basename(name) {
                    let offset = (name.len() + 4) & !3;
                    let crc = bytes.get(offset..offset + 4).map(|bytes| {
                        let bytes = bytes.try_into().expect("four bytes");
                        if header.is_little_endian() {
                            u32::from_le_bytes(bytes)
                        } else {
                            u32::from_be_bytes(bytes)
                        }
                    });
                    debuglink = Some((name, crc));
                }
            }
        }
    }
    info.debug_sections.sort_unstable();
    info.has_debug_info = !info.debug_sections.is_empty();
    info.build_id = find_build_id::<H>(data, endian, sections, segments)?;

    let executable_type = header.e_type(endian);
    let section_symbols = sections
        .iter()
        .any(|section| section.sh_type(endian) == SHT_DYNSYM);
    let mut dynamic = Dynamic::default();

    for segment in segments {
        match segment.p_type(endian) {
            PT_INTERP => {
                info.interpreter = segment
                    .interpreter(endian, data)?
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
            }
            PT_DYNAMIC if executable_type == ET_DYN || (security && !section_symbols) => {
                if let Some(entries) = segment.dynamic(endian, data)? {
                    dynamic = Dynamic::read(entries, endian);
                }
            }
            PT_GNU_STACK => info.has_nx = segment.p_flags(endian) & PF_X == 0,
            PT_GNU_RELRO => info.has_relro = true,
            _ => {}
        }
    }
    let shared_object = executable_type == ET_DYN;
    info.is_pie = shared_object && (dynamic.pie || info.interpreter.is_some());
    info.is_executable = executable_type == ET_EXEC || info.is_pie;
    info.is_library = shared_object && !info.is_pie;

    if security {
        if section_symbols {
            inspect_symbols::<H>(data, endian, sections, info)?;
        } else if let Some(symbols) = dynamic.symbols::<H>(data, endian, segments)? {
            symbol_security(symbols.entries, symbols.strings, endian, info);
        }
    }

    info.debug_file_path =
        crate::symbol_finder::find_elf(&info.file_path, info.build_id.as_deref(), debuglink);
    Ok(())
}

fn find_build_id<'a, H: FileHeader>(
    data: impl ReadRef<'a>,
    endian: H::Endian,
    sections: &[H::SectionHeader],
    segments: &[H::ProgramHeader],
) -> Result<Option<String>> {
    for section in sections {
        if let Some(id) = note_build_id(section.notes(endian, data)?, endian)? {
            return Ok(Some(id));
        }
    }
    for segment in segments {
        if let Some(id) = note_build_id(segment.notes(endian, data)?, endian)? {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn note_build_id<H: FileHeader>(
    notes: Option<NoteIterator<'_, H>>,
    endian: H::Endian,
) -> Result<Option<String>> {
    if let Some(mut notes) = notes {
        while let Some(note) = notes.next()? {
            if note.name() == ELF_NOTE_GNU
                && note.n_type(endian) == NT_GNU_BUILD_ID
                && !note.desc().is_empty()
            {
                return Ok(Some(hex::encode(note.desc())));
            }
        }
    }
    Ok(None)
}

fn inspect_symbols<'a, H: FileHeader>(
    data: impl ReadRef<'a>,
    endian: H::Endian,
    sections: &[H::SectionHeader],
    info: &mut BinaryInfo,
) -> Result<()> {
    for section in sections {
        if section.sh_type(endian) != SHT_DYNSYM {
            continue;
        }
        let symbols = section
            .data_as_array::<H::Sym, _>(endian, data)
            .map_err(|_| anyhow::anyhow!("invalid ELF dynamic symbols"))?;
        let strings = sections
            .get(section.sh_link(endian) as usize)
            .context("invalid ELF dynamic string table index")?
            .data(endian, data)
            .map_err(|_| anyhow::anyhow!("invalid ELF dynamic string table range"))?;
        symbol_security(symbols, strings, endian, info);
        if info.has_canary && info.has_fortify {
            break;
        }
    }
    Ok(())
}

fn symbol_security<S: Sym>(
    symbols: &[S],
    strings: &[u8],
    endian: S::Endian,
    info: &mut BinaryInfo,
) {
    for symbol in symbols {
        let Some(name) = c_string(strings, symbol.st_name(endian)) else {
            continue;
        };

        let canary = matches!(
            name,
            b"__stack_chk_fail" | b"__stack_chk_fail_local" | b"__stack_chk_guard"
        );
        info.has_canary |= canary;
        info.has_fortify |= !canary && name.starts_with(b"__") && name.ends_with(b"_chk");
        if info.has_canary && info.has_fortify {
            break;
        }
    }
}

pub fn safe_basename(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(components.next(), Some(Component::Normal(part)) if part == name)
        && components.next().is_none()
        && !name.contains(['\\', ':'])
}
