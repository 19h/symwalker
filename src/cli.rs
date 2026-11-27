use std::path::PathBuf;

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Scan ELF and Mach-O binaries and collect their debug symbols"
)]
pub struct Args {
    /// Directories or binary files to scan
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Show detailed information about each binary
    #[arg(short, long)]
    pub verbose: bool,

    /// Write a JSON array to stdout
    #[arg(long, conflicts_with = "jsonl")]
    pub json: bool,

    /// Stream one JSON object per binary to stdout
    #[arg(long)]
    pub jsonl: bool,

    /// Suppress progress updates
    #[arg(short, long)]
    pub quiet: bool,

    /// Seconds between stderr progress updates
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub progress_interval: u64,

    /// Maximum recursion depth (unlimited by default)
    #[arg(long, value_name = "N", help_heading = "Scanning")]
    pub max_depth: Option<usize>,

    /// Follow symbolic links during directory traversal
    #[arg(long, help_heading = "Scanning")]
    pub follow_symlinks: bool,

    /// Limit discovery to these extensions (explicit file arguments always get probed)
    #[arg(
        short = 'e',
        long = "ext",
        value_name = "EXT",
        value_delimiter = ',',
        conflicts_with = "all_files",
        help_heading = "Scanning"
    )]
    pub extensions: Vec<String>,

    /// Probe files by magic regardless of extension (the default)
    #[arg(short, long, help_heading = "Scanning")]
    pub all_files: bool,

    /// Number of parallel file inspection workers (default: available CPUs, at most 16)
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=256), help_heading = "Scanning")]
    pub scan_jobs: Option<u16>,

    /// Check adjacent dSYM bundles and index Xcode DerivedData by UUID
    #[arg(long, help_heading = "Scanning")]
    pub check_dsym: bool,

    /// Report security features (NX, PIE, RELRO, stack canaries, etc.)
    #[arg(long, help_heading = "Scanning")]
    pub security: bool,

    /// Only report binaries with local debug symbols
    #[arg(long, help_heading = "Filters")]
    pub local_only: bool,

    /// Select ELF binaries with a build ID, or confirmed symbols with --check-remote
    #[arg(long, help_heading = "Filters")]
    pub remote_only: bool,

    /// Include stripped binaries without known symbols
    #[arg(long, help_heading = "Filters")]
    pub show_stripped: bool,

    /// Only report binaries whose debug symbols are available from debuginfod
    #[arg(short, long, help_heading = "Symbol server")]
    pub search: bool,

    /// Check remote availability through debuginfod
    #[arg(long, help_heading = "Symbol server")]
    pub check_remote: bool,

    /// Download missing ELF symbols alongside the source binary
    #[arg(short, long, help_heading = "Symbol server")]
    pub download: bool,

    /// Use the ELF debuglink basename for downloaded symbols when present
    #[arg(short = 'n', long, help_heading = "Symbol server")]
    pub original_names: bool,

    /// Debuginfod server URLs (comma-separated)
    #[arg(
        long,
        visible_alias = "symbol-server",
        value_name = "URLS",
        value_delimiter = ',',
        help_heading = "Symbol server"
    )]
    pub debuginfod_urls: Vec<String>,

    /// Number of parallel symbol and output workers
    #[arg(short, long, value_name = "N", default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=256), help_heading = "Symbol server")]
    pub jobs: u16,

    /// Maximum seconds per HTTP attempt, including the response body
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=86400), help_heading = "Symbol server")]
    pub remote_timeout: u64,

    /// Collect symbols in this directory and write manifest.json
    #[arg(short, long, value_name = "DIR", help_heading = "Output directory")]
    pub output: Option<PathBuf>,

    /// Copy selected binaries to the output directory
    #[arg(
        short = 'b',
        long,
        requires = "output",
        help_heading = "Output directory"
    )]
    pub copy_binaries: bool,

    /// Download missing ELF symbols to the output directory
    #[arg(long, requires = "output", help_heading = "Output directory")]
    pub download_remote: bool,

    /// Mirror input subdirectories under the output directory's tree/ subdirectory
    #[arg(long, requires = "output", help_heading = "Output directory")]
    pub preserve_tree: bool,

    /// Replace existing regular output files atomically
    #[arg(short, long, help_heading = "Output directory")]
    pub force: bool,
}

impl Args {
    pub fn scan_workers(&self) -> usize {
        self.scan_jobs.map(usize::from).unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(16)
        })
    }

    pub fn probes_server(&self) -> bool {
        self.check_remote || self.search
    }

    pub fn requires_available(&self) -> bool {
        self.search || (self.remote_only && self.probes_server())
    }

    pub fn uses_network(&self) -> bool {
        self.probes_server() || self.download || self.download_remote
    }

    pub fn show_security(&self) -> bool {
        self.verbose || self.security || self.json || self.jsonl
    }
}
