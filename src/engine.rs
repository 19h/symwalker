use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;

use anyhow::anyhow;
use serde::Serialize;

use crate::binary::BinaryInfo;
use crate::cli::Args;
use crate::debuginfod::{Lookup, Server};
use crate::progress::Progress;
use crate::symbol_finder::appended;
use crate::transfer::{prepare_subdirectory, Collection, Transfer, Transfers};

#[derive(Serialize)]
pub struct Record {
    #[serde(flatten)]
    pub binary: BinaryInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<Transfer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Collection>,
}

pub struct Engine<'a> {
    pub args: &'a Args,
    pub server: Option<&'a Server>,
    pub staging: Option<&'a Path>,
    pub progress: &'a Progress,
    pub transfers: Transfers,
}

impl Engine<'_> {
    pub fn process(&self, mut binary: BinaryInfo, output_subdir: Option<&Path>) -> Option<Record> {
        let args = self.args;
        if !self.selects(&binary) {
            return None;
        }

        let mut collection = args.output.as_ref().map(|_| Collection::default());
        let mut availability = None;

        let mut directory = None;
        if !args.requires_available() {
            if let Some(collection) = &mut collection {
                directory = self.output_directory(&binary, output_subdir, collection);
                if let Some(directory) = directory.as_deref() {
                    self.copy_binary(&binary, directory, collection);
                }
            }
        }

        let download = args
            .download
            .then(|| self.download_in_place(&mut binary, &mut availability));

        // For flat output the GET can establish availability without preparing
        // a directory for each candidate that a server-side filter may reject.
        if let Some(collection) = &mut collection {
            let target = directory.as_deref().or_else(|| {
                if args.requires_available() && output_subdir.is_none() {
                    args.output.as_deref()
                } else {
                    None
                }
            });

            if let Some(target) = target {
                self.collect_remote(&binary, target, collection, &mut availability);
            }
        }

        if args.probes_server() && availability.is_none() {
            availability = self.probe(&binary);
        }
        match &availability {
            Some(Lookup::Found { url, .. }) => {
                binary.debuginfod_available = Some(true);
                binary.debuginfod_url = Some(url.clone());
            }
            Some(Lookup::Missing) => binary.debuginfod_available = Some(false),
            Some(Lookup::Failed(error)) => binary.debuginfod_error = Some(error.to_string()),
            None => {}
        }
        if args.requires_available() && !binary.has_remote_debug_symbols() {
            return None;
        }

        if let Some(collection) = &mut collection {
            if args.requires_available() {
                directory = self.output_directory(&binary, output_subdir, collection);
            }
            if let Some(directory) = &directory {
                if args.requires_available() {
                    self.copy_binary(&binary, directory, collection);
                }
                self.collect_remote(&binary, directory, collection, &mut availability);
                self.collect_local(&binary, directory, collection);
            }
        }

        self.progress.selected.fetch_add(1, Relaxed);
        Some(Record {
            binary,
            download,
            output: collection,
        })
    }

    fn selects(&self, binary: &BinaryInfo) -> bool {
        let args = self.args;
        let has_local = binary.has_local_debug_symbols();
        if args.local_only && !has_local {
            return false;
        }
        if (args.remote_only || args.search) && binary.build_id.is_none() {
            return false;
        }
        !binary.is_stripped
            || has_local
            || args.show_stripped
            || args.uses_network()
            || args.remote_only
            || args.copy_binaries
    }

    fn output_directory(
        &self,
        binary: &BinaryInfo,
        relative: Option<&Path>,
        collection: &mut Collection,
    ) -> Option<PathBuf> {
        let root = self.args.output.as_deref()?;
        let Some(relative) = relative else {
            return Some(root.to_owned());
        };
        if !self.args.copy_binaries
            && !self.args.download_remote
            && !self.args.download
            && binary.debug_file_path.is_none()
        {
            return None;
        }

        match prepare_subdirectory(root, relative) {
            Ok(path) => Some(path),
            Err(error) => {
                let error = format!("{error:#}");
                self.progress.error(&binary.file_path, &error);
                if self.args.copy_binaries {
                    collection.binary_status = Some(Transfer::Failed {
                        error: error.clone(),
                    });
                }
                collection.symbols_status = Some(Transfer::Failed { error });
                None
            }
        }
    }

    fn download_in_place(
        &self,
        binary: &mut BinaryInfo,
        availability: &mut Option<Lookup<()>>,
    ) -> Transfer {
        if binary.has_local_debug_symbols() {
            return Transfer::LocalSymbols;
        }
        let Some(id) = &binary.build_id else {
            return Transfer::NoBuildId;
        };

        let path = &binary.file_path;
        let dest = original_name(binary, self.args)
            .map(|name| path.with_file_name(name))
            .filter(|dest| dest != path)
            .unwrap_or_else(|| appended(path, ".debug"));
        let transfer = self.fetch(id, path, &dest, availability);
        if matches!(transfer, Transfer::Written { .. } | Transfer::Shared { .. }) {
            binary.debug_file_path = Some(dest);
        }
        transfer
    }

    fn collect_remote(
        &self,
        binary: &BinaryInfo,
        directory: &Path,
        collection: &mut Collection,
        availability: &mut Option<Lookup<()>>,
    ) {
        if !self.args.download_remote
            || binary.has_local_debug_symbols()
            || collection.symbols_status.is_some()
        {
            return;
        }

        let transfer = if let Some(id) = &binary.build_id {
            let name = original_name(binary, self.args)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{id}.debug"));
            self.fetch(id, &binary.file_path, &directory.join(name), availability)
        } else {
            Transfer::NoBuildId
        };
        collection.symbols_downloaded = transfer.done().map(str::to_owned);
        collection.symbols_status = Some(transfer);
    }

    fn copy_binary(&self, binary: &BinaryInfo, directory: &Path, collection: &mut Collection) {
        if self.args.copy_binaries {
            let source = &binary.file_path;
            let dest = directory.join(source.file_name().expect("binary filename"));
            let transfer = self
                .transfers
                .copy(source, &dest, self.args.force, self.progress);
            collection.binary_copied = transfer.done().map(str::to_owned);
            collection.binary_status = Some(transfer);
        }
    }

    fn collect_local(&self, binary: &BinaryInfo, directory: &Path, collection: &mut Collection) {
        if let Some(source) = &binary.debug_file_path {
            let dest = directory.join(source.file_name().expect("debug filename"));
            let transfer = self
                .transfers
                .copy(source, &dest, self.args.force, self.progress);
            collection.symbols_copied = transfer.done().map(str::to_owned);
            collection.symbols_status = Some(transfer);
        } else if self.args.download_remote && binary.has_debug_info {
            collection.symbols_status = Some(Transfer::LocalSymbols);
        }
    }

    fn probe(&self, binary: &BinaryInfo) -> Option<Lookup<()>> {
        let id = binary.build_id.as_deref()?;
        let server = self.server?;
        let _active = self
            .progress
            .work
            .enter("debuginfod probe", &binary.file_path);

        let result = server.probe(id, self.progress);
        if let Lookup::Failed(error) = &result {
            self.progress.error(&binary.file_path, error);
        }
        Some(result)
    }

    fn fetch(
        &self,
        id: &str,
        path: &Path,
        dest: &Path,
        availability: &mut Option<Lookup<()>>,
    ) -> Transfer {
        let transfer = self
            .transfers
            .download(id, dest, self.args.force, self.progress, || {
                let _active = self.progress.work.enter("debuginfod download", path);
                let server = self.server.expect("download has a debuginfod client");
                let staging = self.staging.expect("download has a staging directory");
                match server.fetch(id, staging, self.progress) {
                    Lookup::Found { url, value } => {
                        *availability = Some(Lookup::Found { url, value: () });
                        Ok(Some(value))
                    }
                    Lookup::Missing => {
                        if !matches!(availability, Some(Lookup::Found { .. })) {
                            *availability = Some(Lookup::Missing);
                        }
                        Ok(None)
                    }
                    Lookup::Failed(error) => {
                        if !matches!(availability, Some(Lookup::Found { .. })) {
                            *availability = Some(Lookup::Failed(error.clone()));
                        }
                        Err(anyhow!("{error}"))
                    }
                }
            });
        if availability.is_none()
            && matches!(
                transfer,
                Transfer::Shared { .. } | Transfer::NotOnServer | Transfer::Failed { .. }
            )
        {
            if let Some(server) = self.server {
                *availability = server.cached_availability(id);
            }
        }
        transfer
    }
}

fn original_name<'a>(binary: &'a BinaryInfo, args: &Args) -> Option<&'a str> {
    binary
        .gnu_debuglink
        .as_deref()
        .filter(|name| args.original_names && crate::elf::safe_basename(name))
}
