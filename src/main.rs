mod binary;
mod cli;
mod debuginfod;
mod elf;
mod elf_dynamic;
mod engine;
mod macho;
mod output;
mod progress;
mod scan;
mod symbol_finder;
mod transfer;

use std::fs;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;
use std::sync::atomic::Ordering::Relaxed;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;

use crate::cli::Args;
use crate::debuginfod::Server;
use crate::engine::Engine;
use crate::output::Reporter;
use crate::progress::Progress;
use crate::transfer::TEMP_PREFIX;

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
                    || cause
                        .downcast_ref::<serde_json::Error>()
                        .and_then(serde_json::Error::io_error_kind)
                        == Some(io::ErrorKind::BrokenPipe)
            }) =>
        {
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "symwalker: error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<bool> {
    let start = Instant::now();
    if !args.quiet {
        let _ = writeln!(
            io::stderr().lock(),
            "symwalker: scanning {:?} | {} inspection workers, {} symbol/output workers{}",
            args.paths,
            args.scan_workers(),
            if args.uses_network() || args.output.is_some() {
                args.jobs
            } else {
                1
            },
            if args.uses_network() {
                " | debuginfod enabled"
            } else {
                ""
            },
        );
    }
    let output = args
        .output
        .as_ref()
        .map(|directory| {
            fs::create_dir_all(directory)
                .and_then(|()| directory.canonicalize())
                .with_context(|| format!("prepare output directory {directory:?}"))
        })
        .transpose()?;
    let staging = if args.download || args.download_remote {
        let mut builder = tempfile::Builder::new();
        builder.prefix(TEMP_PREFIX);
        Some(match &output {
            Some(directory) => builder.tempdir_in(directory)?,
            None => builder.tempdir()?,
        })
    } else {
        None
    };
    let server = args.uses_network().then(|| Server::new(args)).transpose()?;
    let progress = Progress::default();
    let stdout = io::stdout();
    let reporter = Reporter::new(args, BufWriter::with_capacity(64 * 1024, stdout.lock()))?;

    thread::scope(|scope| {
        let (stop, stopped) = crossbeam_channel::bounded::<()>(0);
        if !args.quiet {
            let progress = &progress;
            scope.spawn(move || {
                let interval = Duration::from_secs(args.progress_interval);
                while let Err(crossbeam_channel::RecvTimeoutError::Timeout) =
                    stopped.recv_timeout(interval)
                {
                    progress.report(start, false);
                }
            });
        }

        let engine = Engine {
            args,
            server: server.as_ref(),
            staging: staging.as_ref().map(|directory| directory.path()),
            progress: &progress,
            transfers: Default::default(),
        };
        let result = scan::run(&engine, output.as_deref(), reporter)
            .and_then(|reporter| reporter.finish(progress.binaries.load(Relaxed), start.elapsed()));

        drop(engine);
        drop(server);
        if let Some(staging) = staging {
            let path = staging.path().to_owned();
            let _active = progress.work.enter("remove staging directory", &path);
            if let Err(error) = staging.close() {
                progress.error(&path, error);
            }
        }

        drop(stop);
        result
    })?;

    if !args.quiet {
        progress.report(start, true);
    }
    Ok(progress.errors.load(Relaxed) == 0)
}
