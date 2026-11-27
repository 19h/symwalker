use std::mem::size_of;

use anyhow::{anyhow, ensure, Context, Result};
use object::elf::*;
use object::read::elf::{Dyn, FileHeader, ProgramHeader};
use object::{Endian, ReadRef, U32};

#[derive(Default)]
pub struct Dynamic {
    pub pie: bool,
    symtab: Option<u64>,
    strtab: Option<u64>,
    strsize: Option<u64>,
    syment: Option<u64>,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
}

pub struct DynamicSymbols<'a, S> {
    pub entries: &'a [S],
    pub strings: &'a [u8],
}

impl Dynamic {
    pub fn read<D: Dyn>(entries: &[D], endian: D::Endian) -> Self {
        let mut dynamic = Self::default();
        for entry in entries {
            let value = entry.d_val(endian).into();
            match entry.tag32(endian) {
                Some(DT_NULL) => break,
                Some(DT_FLAGS_1) => dynamic.pie = value & u64::from(DF_1_PIE) != 0,
                Some(DT_SYMTAB) => dynamic.symtab = Some(value),
                Some(DT_STRTAB) => dynamic.strtab = Some(value),
                Some(DT_STRSZ) => dynamic.strsize = Some(value),
                Some(DT_SYMENT) => dynamic.syment = Some(value),
                Some(DT_HASH) => dynamic.hash = Some(value),
                Some(DT_GNU_HASH) => dynamic.gnu_hash = Some(value),
                _ => {}
            }
        }
        dynamic
    }

    pub fn symbols<'a, H: FileHeader>(
        &self,
        data: impl ReadRef<'a>,
        endian: H::Endian,
        segments: &[H::ProgramHeader],
    ) -> Result<Option<DynamicSymbols<'a, H::Sym>>> {
        let (Some(symtab), Some(strtab), Some(strsize)) = (self.symtab, self.strtab, self.strsize)
        else {
            return Ok(None);
        };

        let count = if let Some(address) = self.hash {
            let (offset, _) = file_range(segments, endian, address, 8)?;
            let hash = words(data, offset, 2)?;
            u64::from(hash[1].get(endian))
        } else if let Some(address) = self.gnu_hash {
            let (offset, available) = file_range(segments, endian, address, 16)?;
            gnu_count(data, endian, offset, available, size_of::<H::Word>() as u64)?
        } else {
            return Ok(None);
        };

        let entry_size = size_of::<H::Sym>() as u64;
        ensure!(self.syment == Some(entry_size), "invalid ELF DT_SYMENT");
        let size = count
            .checked_mul(entry_size)
            .context("ELF dynamic symbol table overflow")?;
        let (symtab, _) = file_range(segments, endian, symtab, size)?;
        let (strtab, _) = file_range(segments, endian, strtab, strsize)?;

        let symbols = data
            .read_slice_at::<H::Sym>(symtab, usize::try_from(count)?)
            .map_err(|_| anyhow!("invalid ELF dynamic symbol table"))?;
        let strings = data
            .read_bytes_at(strtab, strsize)
            .map_err(|_| anyhow!("invalid ELF dynamic string table"))?;

        Ok(Some(DynamicSymbols {
            entries: symbols,
            strings,
        }))
    }
}

fn file_range<P: ProgramHeader>(
    segments: &[P],
    endian: P::Endian,
    address: u64,
    size: u64,
) -> Result<(u64, u64)> {
    segments
        .iter()
        .filter(|segment| segment.p_type(endian) == PT_LOAD)
        .find_map(|segment| {
            let displacement = address.checked_sub(segment.p_vaddr(endian).into())?;
            let (offset, file_size) = segment.file_range(endian);
            let available = file_size.checked_sub(displacement)?;
            (size <= available).then_some((offset.checked_add(displacement)?, available))
        })
        .with_context(|| format!("ELF virtual range {address:#x} + {size:#x} is not file-backed"))
}

fn gnu_count<'a, E: Endian>(
    data: impl ReadRef<'a>,
    endian: E,
    offset: u64,
    available: u64,
    bloom_word_size: u64,
) -> Result<u64> {
    let header = words::<E>(data, offset, 4)?;
    let bucket_count = header[0].get(endian) as usize;
    let first_hashed = u64::from(header[1].get(endian));
    let bloom_count = u64::from(header[2].get(endian));
    let buckets_start = 16 + bloom_count * bloom_word_size;
    let chains_start = buckets_start + bucket_count as u64 * 4;
    ensure!(
        chains_start <= available,
        "invalid ELF GNU hash table ranges"
    );

    let buckets = words::<E>(
        data,
        offset
            .checked_add(buckets_start)
            .context("ELF GNU hash offset overflow")?,
        bucket_count,
    )?;
    let last_bucket = buckets
        .iter()
        .map(|bucket| u64::from(bucket.get(endian)))
        .max()
        .unwrap_or(0);
    if last_bucket == 0 {
        return Ok(first_hashed);
    }
    ensure!(last_bucket >= first_hashed, "invalid ELF GNU hash bucket");

    let mut symbol = last_bucket;
    let mut chain_offset = chains_start + (last_bucket - first_hashed) * 4;
    while chain_offset < available {
        let count = ((available - chain_offset) / 4).min(256) as usize;
        if count == 0 {
            break;
        }
        let file_offset = offset
            .checked_add(chain_offset)
            .context("ELF GNU hash offset overflow")?;
        let chain = words::<E>(data, file_offset, count)?;
        if let Some(last) = chain.iter().position(|entry| entry.get(endian) & 1 != 0) {
            return Ok(symbol + last as u64 + 1);
        }

        symbol += count as u64;
        chain_offset += count as u64 * 4;
    }
    Err(anyhow!("unterminated ELF GNU hash chain"))
}

fn words<'a, E: Endian>(data: impl ReadRef<'a>, offset: u64, count: usize) -> Result<&'a [U32<E>]> {
    data.read_slice_at(offset, count)
        .map_err(|_| anyhow!("invalid ELF hash table"))
}
