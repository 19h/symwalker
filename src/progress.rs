use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Default)]
pub struct Progress {
    pub directories: AtomicU64,
    pub files: AtomicU64,
    pub candidates: AtomicU64,
    pub inspected: AtomicU64,
    pub binaries: AtomicU64,
    pub non_binaries: AtomicU64,
    pub scan_errors: AtomicU64,
    pub processed: AtomicU64,
    pub selected: AtomicU64,
    pub requests: AtomicU64,
    pub downloaded_bytes: AtomicU64,
    pub copies: AtomicU64,
    pub downloads: AtomicU64,
    pub errors: AtomicU64,
    pub discovery_done: AtomicBool,
    pub cancelled: AtomicBool,
    pub work: Active,
}

#[derive(Default)]
pub struct Active(Mutex<Vec<(std::thread::ThreadId, &'static str, PathBuf)>>);

impl Active {
    pub fn enter(&self, stage: &'static str, path: &Path) -> ActiveGuard<'_> {
        let id = std::thread::current().id();
        self.0.lock().unwrap().push((id, stage, path.to_owned()));
        ActiveGuard(self, id)
    }
}

pub struct ActiveGuard<'a>(&'a Active, std::thread::ThreadId);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        let mut active = self.0 .0.lock().unwrap();
        if let Some(index) = active.iter().position(|(id, _, _)| *id == self.1) {
            active.swap_remove(index);
        }
    }
}

impl Progress {
    pub fn report(&self, start: Instant, final_report: bool) {
        let elapsed = start.elapsed().as_secs_f64();
        let files = self.inspected.load(Relaxed);
        let work = self.work.0.lock().unwrap();
        let mut current = String::new();
        let mut stages = std::collections::BTreeMap::new();
        for (_, stage, path) in &*work {
            stages
                .entry(*stage)
                .and_modify(|(count, _)| *count += 1)
                .or_insert((1, path));
        }
        for (stage, (count, path)) in stages {
            use std::fmt::Write;
            let _ = write!(current, " | {stage} x{count} {path:?}");
        }
        let active = work.len();
        drop(work);
        let _ = writeln!(
            io::stderr().lock(),
            "symwalker: {} {elapsed:.1}s | walk {}: {} dirs, {} files | inspected {files}/{} ({:.0}/s), {} binaries, {} other, {} inspection errors | processed {}, selected {} | HTTP {} attempts, {} B received | copied {}, downloaded {} | active {}, errors {}{}",
            if final_report { "done" } else { "progress" },
            if self.discovery_done.load(Relaxed) { "done" } else { "running" },
            self.directories.load(Relaxed),
            self.files.load(Relaxed),
            self.candidates.load(Relaxed),
            files as f64 / elapsed.max(0.001),
            self.binaries.load(Relaxed),
            self.non_binaries.load(Relaxed),
            self.scan_errors.load(Relaxed),
            self.processed.load(Relaxed),
            self.selected.load(Relaxed),
            self.requests.load(Relaxed),
            self.downloaded_bytes.load(Relaxed),
            self.copies.load(Relaxed),
            self.downloads.load(Relaxed),
            active,
            self.errors.load(Relaxed),
            current,
        );
    }

    pub fn error(&self, path: &Path, error: impl std::fmt::Display) {
        self.errors.fetch_add(1, Relaxed);
        let _ = writeln!(io::stderr().lock(), "symwalker: error: {path:?}: {error:#}");
    }
}
