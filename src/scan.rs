use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::thread;
use std::time::Duration;

use anyhow::Result;
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender};
use walkdir::WalkDir;

use crate::binary::{self, BinaryInfo};
use crate::cli::Args;
use crate::engine::Engine;
use crate::output::Reporter;
use crate::progress::Progress;
use crate::symbol_finder::DsymIndex;
use crate::transfer::TEMP_PREFIX;

const BATCH_SIZE: usize = 32;

struct Candidate {
    path: PathBuf,
    output_subdir: Option<PathBuf>,
}

pub fn run<'a, W: std::io::Write>(
    engine: &Engine<'_>,
    output: Option<&Path>,
    mut reporter: Reporter<'a, W>,
) -> Result<Reporter<'a, W>> {
    let args = engine.args;
    let progress = engine.progress;
    let scan_jobs = args.scan_workers();
    let work_jobs = if args.uses_network() || args.output.is_some() {
        usize::from(args.jobs)
    } else {
        1
    };

    let (files_tx, files_rx) = bounded(scan_jobs * 2);
    let (bins_tx, bins_rx) = bounded::<(BinaryInfo, Option<PathBuf>)>(work_jobs * 4);
    let (results_tx, results_rx) = bounded(work_jobs * 4);
    let dsym = DsymIndex::default();

    thread::scope(|scope| {
        // Start consumers before the producer and drop the coordinator's
        // handles so each channel closes when its stage is finished.
        for _ in 0..work_jobs {
            let input = bins_rx.clone();
            let output = results_tx.clone();
            scope.spawn(move || {
                for (binary, subdir) in input {
                    if progress.cancelled.load(Relaxed) {
                        break;
                    }

                    let record = engine.process(binary, subdir.as_deref());
                    progress.processed.fetch_add(1, Relaxed);
                    if let Some(record) = record {
                        if output.send(record).is_err() {
                            break;
                        }
                    }
                }
            });
        }
        drop(bins_rx);
        drop(results_tx);

        for _ in 0..scan_jobs {
            let input = files_rx.clone();
            let output = bins_tx.clone();
            let dsym = &dsym;
            scope.spawn(move || inspect(input, output, args, dsym, progress));
        }
        drop(files_rx);
        drop(bins_tx);

        scope.spawn(move || discover(engine, output, files_tx));
        let result = loop {
            let result = match results_rx.recv_timeout(Duration::from_millis(200)) {
                Ok(record) => reporter.report(&record),
                Err(RecvTimeoutError::Timeout) => reporter.flush_if_due(),
                Err(RecvTimeoutError::Disconnected) => break Ok(()),
            };
            if let Err(error) = result {
                progress.cancelled.store(true, Relaxed);
                break Err(error);
            }
        };
        drop(results_rx);
        result
    })?;
    Ok(reporter)
}

fn inspect(
    input: Receiver<Vec<Candidate>>,
    output: Sender<(BinaryInfo, Option<PathBuf>)>,
    args: &Args,
    dsym: &DsymIndex,
    progress: &Progress,
) {
    let security = args.show_security();
    for batch in input {
        if progress.cancelled.load(Relaxed) {
            return;
        }

        let mut inspected = 0;
        let mut other = 0;
        for Candidate {
            path,
            output_subdir,
        } in batch
        {
            let result = binary::inspect(&path, security, progress);
            inspected += 1;
            match result {
                Ok(Some(mut binary)) => {
                    progress.inspected.fetch_add(inspected, Relaxed);
                    progress.non_binaries.fetch_add(other, Relaxed);
                    inspected = 0;
                    other = 0;

                    if args.check_dsym {
                        if let Some(uuid) = &binary.uuid {
                            let _active = progress.work.enter("find dSYM", &path);
                            binary.dsym_bundle = dsym.find(&path, uuid);
                            binary.debug_file_path.clone_from(&binary.dsym_bundle);
                        }
                    }
                    progress.binaries.fetch_add(1, Relaxed);
                    if output.send((binary, output_subdir)).is_err() {
                        return;
                    }
                }
                Ok(None) => other += 1,
                Err(error) => {
                    progress.scan_errors.fetch_add(1, Relaxed);
                    progress.error(&path, error);
                }
            }
        }
        progress.inspected.fetch_add(inspected, Relaxed);
        progress.non_binaries.fetch_add(other, Relaxed);
    }
}

fn discover(engine: &Engine<'_>, output: Option<&Path>, sender: Sender<Vec<Candidate>>) {
    let args = engine.args;
    let progress = engine.progress;
    let extensions: Vec<_> = args
        .extensions
        .iter()
        .map(|ext| ext.trim_start_matches('.').to_ascii_lowercase())
        .collect();
    let mut roots = HashSet::new();
    for (index, root) in args.paths.iter().enumerate() {
        let canonical = match root.canonicalize() {
            Ok(path) => path,
            Err(error) => {
                progress.error(root, error);
                continue;
            }
        };
        if !roots.insert(canonical.clone()) {
            continue;
        }
        let layout = args.preserve_tree.then(|| {
            let base = PathBuf::from("tree");
            if args.paths.len() > 1 {
                base.join(format!("root-{}", index + 1))
            } else {
                base
            }
        });
        match fs::metadata(&canonical) {
            Ok(metadata) if metadata.is_file() => {
                progress.files.fetch_add(1, Relaxed);
                progress.candidates.fetch_add(1, Relaxed);
                if sender
                    .send(vec![Candidate {
                        path: root.to_owned(),
                        output_subdir: layout,
                    }])
                    .is_err()
                {
                    return;
                }
            }
            Ok(metadata) if metadata.is_dir() => {
                let nested_output = output
                    .and_then(|output| output.strip_prefix(&canonical).ok())
                    .and_then(|relative| {
                        if !relative.as_os_str().is_empty() {
                            Some(root.join(relative))
                        } else {
                            args.preserve_tree.then(|| root.join("tree"))
                        }
                    });
                let walk = WalkDir::new(root)
                    .follow_links(args.follow_symlinks)
                    .max_depth(args.max_depth.unwrap_or(usize::MAX));
                let entries = walk.into_iter().filter_entry(|entry| {
                    let staged = entry.depth() != 0
                        && entry
                            .file_name()
                            .to_str()
                            .is_some_and(|name| name.starts_with(TEMP_PREFIX));
                    if staged || nested_output.as_deref() == Some(entry.path()) {
                        return false;
                    }
                    !(args.follow_symlinks
                        && entry.depth() != 0
                        && entry.path_is_symlink()
                        && entry.file_type().is_dir()
                        && output.is_some_and(|out| {
                            entry.path().canonicalize().is_ok_and(|path| path == out)
                        }))
                });
                let mut batch = Vec::with_capacity(BATCH_SIZE);
                let mut batch_size = 1;
                for result in entries {
                    let entry = match result {
                        Ok(entry) => entry,
                        Err(error) => {
                            progress.error(error.path().unwrap_or(root), &error);
                            continue;
                        }
                    };
                    if entry.file_type().is_dir() {
                        progress.directories.fetch_add(1, Relaxed);
                    } else if entry.file_type().is_file() {
                        let path = entry.path();
                        let matches_extension = extensions.is_empty()
                            || path
                                .extension()
                                .and_then(|ext| ext.to_str())
                                .is_some_and(|ext| {
                                    extensions
                                        .iter()
                                        .any(|choice| ext.eq_ignore_ascii_case(choice))
                                });
                        progress.files.fetch_add(1, Relaxed);
                        if !matches_extension {
                            continue;
                        }
                        if (args.download || output == Some(canonical.as_path()))
                            && engine.transfers.is_generated(
                                &canonical,
                                root,
                                path,
                                args.follow_symlinks,
                            )
                        {
                            continue;
                        }
                        let output_subdir = layout.as_ref().map(|base| {
                            let relative = path.strip_prefix(root).expect("walk path under root");
                            base.join(relative.parent().expect("relative file path"))
                        });
                        progress.candidates.fetch_add(1, Relaxed);
                        batch.push(Candidate {
                            path: entry.into_path(),
                            output_subdir,
                        });
                        if batch.len() == batch_size {
                            if sender
                                .send(std::mem::replace(
                                    &mut batch,
                                    Vec::with_capacity(BATCH_SIZE),
                                ))
                                .is_err()
                            {
                                return;
                            }
                            batch_size = BATCH_SIZE;
                        }
                    }
                }
                if !batch.is_empty() && sender.send(batch).is_err() {
                    return;
                }
            }
            Ok(_) => progress.error(root, "expected a regular file or directory"),
            Err(error) => progress.error(root, error),
        }
    }
    progress.discovery_done.store(true, Relaxed);
}
