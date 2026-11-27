use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::cli::Args;
use crate::engine::Record;
use crate::transfer::{temporary_file, Collection, Transfer};

pub struct Reporter<'a, W> {
    args: &'a Args,
    output: W,
    color: bool,
    manifest: Option<Manifest>,
    last_flush: Instant,
    dirty: bool,
    totals: Totals,
}

#[derive(Default)]
struct Totals {
    selected: u64,
    elf: u64,
    embedded: u64,
    local: u64,
    remote: u64,
    stripped: u64,
}

impl<'a, W: Write> Reporter<'a, W> {
    pub fn new(args: &'a Args, output: W) -> Result<Self> {
        let manifest = args.output.as_deref().map(Manifest::new).transpose()?;
        let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Ok(Self {
            args,
            output,
            color,
            manifest,
            last_flush: Instant::now(),
            dirty: false,
            totals: Totals::default(),
        })
    }

    pub fn report(&mut self, record: &Record) -> Result<()> {
        if self.args.json || self.args.jsonl {
            if self.args.json {
                self.output.write_all(if self.totals.selected == 0 {
                    b"[\n"
                } else {
                    b",\n"
                })?;
            }
            serde_json::to_writer(&mut self.output, record)?;
            if self.args.jsonl {
                writeln!(self.output)?;
            }
        } else {
            self.human(record)?;
        }

        self.dirty = true;
        if self.totals.selected == 0 {
            self.flush()?;
        }
        if let (Some(manifest), Some(collection)) = (&mut self.manifest, &record.output) {
            manifest.record(&record.binary.file_path, collection)?;
        }
        let binary = &record.binary;
        self.totals.selected += 1;
        self.totals.elf += u64::from(binary.binary_type == "ELF");
        self.totals.embedded += u64::from(binary.has_debug_info);
        self.totals.local += u64::from(binary.has_local_debug_symbols());
        self.totals.remote += u64::from(binary.has_remote_debug_symbols());
        self.totals.stripped += u64::from(binary.is_stripped);
        self.flush_if_due()
    }

    pub fn flush_if_due(&mut self) -> Result<()> {
        if self.dirty && self.last_flush.elapsed() >= Duration::from_millis(200) {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.output.flush()?;
        self.dirty = false;
        self.last_flush = Instant::now();
        Ok(())
    }

    pub fn finish(mut self, scanned: u64, elapsed: Duration) -> Result<()> {
        let totals = &self.totals;
        if self.args.json {
            self.output.write_all(if totals.selected == 0 {
                b"[]\n"
            } else {
                b"\n]\n"
            })?;
        } else if !self.args.jsonl {
            writeln!(self.output, "\nSummary")?;
            writeln!(
                self.output,
                "  Binaries: {} selected of {scanned} ({} ELF, {} Mach-O)",
                totals.selected,
                totals.elf,
                totals.selected - totals.elf
            )?;
            writeln!(
                self.output,
                "  Symbols: {} embedded, {} local, {} remotely available, {} stripped",
                totals.embedded, totals.local, totals.remote, totals.stripped
            )?;
            writeln!(self.output, "  Elapsed: {:.2} s", elapsed.as_secs_f64())?;
        }
        self.output.flush()?;
        if let Some(manifest) = self.manifest {
            manifest.finish(totals.selected)?;
        }
        Ok(())
    }

    fn human(&mut self, record: &Record) -> Result<()> {
        let info = &record.binary;
        let tag = if info.is_executable {
            "EXE"
        } else if info.is_library {
            "LIB"
        } else {
            "BIN"
        };
        let (marker, color) = if info.has_local_debug_symbols() {
            ("+", "32")
        } else if info.has_remote_debug_symbols() {
            ("+", "33")
        } else {
            ("-", "90")
        };
        let output = &mut self.output;
        if self.color {
            write!(output, "\x1b[{color}m{marker}\x1b[0m ")?;
        } else {
            write!(output, "{marker} ")?;
        }
        write!(
            output,
            "{:?}  {} {} {tag}",
            info.file_path, info.binary_type, info.architecture
        )?;
        if !self.args.verbose {
            let symbols = if info.has_debug_info {
                "embedded symbols"
            } else if info.has_local_debug_symbols() {
                "local symbols"
            } else if info.has_remote_debug_symbols() {
                "remote symbols"
            } else if info.debuginfod_error.is_some() {
                "remote error"
            } else if info.debuginfod_available == Some(false) {
                "remote missing"
            } else if info.is_stripped {
                "stripped"
            } else {
                "symbol table"
            };
            write!(output, "  {symbols}")?;
        }
        writeln!(output)?;
        if self.args.verbose {
            writeln!(output, "   Size:          {} B", info.file_size)?;
            writeln!(
                output,
                "   Modified:      {}",
                info.file_modified.format("%Y-%m-%d %H:%M:%S UTC")
            )?;
            writeln!(
                output,
                "   Architecture:  {} ({}-bit)",
                info.architecture,
                if info.is_64bit { 64 } else { 32 }
            )?;
            writeln!(
                output,
                "   Symbols:       {}",
                if info.is_stripped {
                    "stripped"
                } else {
                    "symbol table present"
                }
            )?;
            if info.has_debug_info {
                writeln!(output, "   Debug info:    Embedded")?;
            }
            if !info.debug_sections.is_empty() {
                writeln!(
                    output,
                    "   Debug sections: {}",
                    info.debug_sections.join(", ")
                )?;
            }
            for (label, field) in [
                ("Build ID", &info.build_id),
                ("UUID", &info.uuid),
                ("GNU debuglink", &info.gnu_debuglink),
                ("Entry point", &info.entry_point),
                ("Interpreter", &info.interpreter),
                ("Debuginfod", &info.debuginfod_url),
                ("Remote error", &info.debuginfod_error),
            ] {
                if let Some(value) = field {
                    writeln!(output, "   {label:14} {value:?}")?;
                }
            }
            if let Some(value) = &info.debug_file_path {
                writeln!(output, "   Local debug:   {value:?}")?;
            }
            if let Some(available) = info.debuginfod_available {
                writeln!(
                    output,
                    "   Remote debug:  {}",
                    if available { "available" } else { "missing" }
                )?;
            }
        }
        if self.args.verbose || self.args.security {
            let mark = |value| if value { "✓" } else { "✗" };
            write!(
                output,
                "   Security:      PIE {}  NX {}  Canary {}",
                mark(info.is_pie),
                mark(info.has_nx),
                mark(info.has_canary)
            )?;
            if info.binary_type == "ELF" {
                write!(
                    output,
                    "  RELRO {}  Fortify {}",
                    mark(info.has_relro),
                    mark(info.has_fortify)
                )?;
            }
            writeln!(output)?;
        }
        if let Some(transfer) = &record.download {
            write_transfer(output, "Download", transfer)?;
        }
        if let Some(collection) = &record.output {
            if let Some(transfer) = &collection.binary_status {
                write_transfer(output, "Binary copy", transfer)?;
            }
            if let Some(transfer) = &collection.symbols_status {
                write_transfer(output, "Symbol collection", transfer)?;
            }
        }
        if self.args.verbose {
            writeln!(output)?;
        }
        Ok(())
    }
}

fn write_transfer(output: &mut impl Write, label: &str, transfer: &Transfer) -> io::Result<()> {
    write!(output, "   {label:17} {}", transfer.describe())?;
    match transfer {
        Transfer::Written { path }
        | Transfer::Exists { path }
        | Transfer::Shared { path }
        | Transfer::NameConflict { path } => write!(output, " {path:?}")?,
        Transfer::Failed { error } => write!(output, " {error}")?,
        _ => {}
    }
    writeln!(output)
}

struct Manifest {
    file: BufWriter<tempfile::NamedTempFile>,
    destination: std::path::PathBuf,
    first: bool,
}

impl Manifest {
    fn new(directory: &Path) -> Result<Self> {
        let mut file =
            BufWriter::new(temporary_file(directory).context("create temporary manifest")?);
        writeln!(file, "{{\"files\":[")?;
        Ok(Self {
            file,
            destination: directory.join("manifest.json"),
            first: true,
        })
    }

    fn record(&mut self, binary: &Path, collection: &Collection) -> Result<()> {
        #[derive(serde::Serialize)]
        struct Entry<'a> {
            binary: String,
            #[serde(flatten)]
            collection: &'a Collection,
        }
        if !self.first {
            writeln!(self.file, ",")?;
        }
        serde_json::to_writer(
            &mut self.file,
            &Entry {
                binary: binary.display().to_string(),
                collection,
            },
        )?;
        self.first = false;
        Ok(())
    }

    fn finish(mut self, count: u64) -> Result<()> {
        writeln!(self.file, "\n],\"count\":{count}}}")?;
        self.file.flush()?;
        let file = self.file.into_inner().map_err(|error| error.into_error())?;
        if let Ok(metadata) = self.destination.symlink_metadata() {
            anyhow::ensure!(
                metadata.is_file(),
                "refusing to replace non-regular manifest {:?}",
                self.destination
            );
        }
        file.persist(&self.destination)
            .context("publish manifest")?;
        Ok(())
    }
}
