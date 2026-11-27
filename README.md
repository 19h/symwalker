<h1 align="center">symwalker</h1>

<h5 align="center">Advanced ELF/Mach-O binary scanner with intelligent debug symbol detection and analysis</h5>

<div align="center">
  <a href="https://crates.io/crates/symwalker">
    crates.io
  </a>
  —
  <a href="https://github.com/19h/symwalker">
    Github
  </a>
</div>

<br />

`symwalker` scans files and directory trees for ELF and Mach-O binaries,
reports their debug symbols and security features, and collects matching symbol
files. Version 3.0.0 adds parallel inspection and debuginfod requests with
live progress on stderr, in-place downloads, and streaming JSON Lines.

## Features

### Core Capabilities

- Scan multiple inputs by file magic with independent local and network worker limits.
- Report architecture, entry points, dynamic interpreters, and PIE, NX, RELRO,
  canary, and Fortify indicators.
- Find ELF debug files by build ID or GNU debuglink CRC and match Mach-O dSYMs by UUID.
- Search debuginfod, retry transient errors, and verify downloaded ELF build IDs.
- Copy binaries and symbols atomically into a collection with a manifest.
  Preserve directory layout when inputs reuse basenames.
- Stream human-readable output, JSON arrays, or JSON Lines. Progress and
  diagnostics go to stderr.

### Symbol Discovery Heuristics

#### ELF Binaries
*   **Build-ID Based:** `/usr/lib/debug/.build-id/XX/YYYYYYYY.debug`
*   **GNU Debuglink:** Adjacent `.debug` files and standard debug directories
*   **Embedded Sections:** Detects `.debug_*` sections within binaries
*   **Debuginfod Protocol:** Queries multiple public symbol servers
*   **Strip Detection:** Identifies binaries with removed symbol tables

#### Mach-O Binaries
*   **UUID Matching:** Extracts and matches LC_UUID load commands
*   **dSYM Bundles:** Locates `.dSYM` bundles in adjacent and standard locations
*   **Xcode Integration:** Searches `~/Library/Developer/Xcode/DerivedData`
*   **DWARF Sections:** Detects embedded `__DWARF` segments
*   **Symbol Table Analysis:** Checks for stripped symbol tables

## Installation

```shell
cargo install symwalker
```

Or build from source:

```shell
git clone https://github.com/19h/symwalker
cd symwalker
cargo build --release
```

## Usage

### Basic Usage

```shell
# Scan a directory (shows all binaries with debug info)
symwalker /usr/bin

# Verbose output with detailed information
symwalker -v /usr/local/bin

# Check remote symbol availability via debuginfod
symwalker --check-remote /usr/bin

# Only show binaries with local debug symbols
symwalker --local-only ~/my-project/target/debug

# Only show binaries with remote symbols available
symwalker --remote-only --check-remote /usr/bin

# Show all binaries including stripped ones
symwalker --show-stripped /usr/bin
```

### macOS-Specific Usage

```shell
# Check for dSYM bundles in standard locations
symwalker --check-dsym /Applications/MyApp.app/Contents/MacOS

# Verbose security analysis
symwalker -v --security /usr/local/bin

# Scan Xcode build products
symwalker --check-dsym ~/Library/Developer/Xcode/DerivedData/*/Build/Products
```

### Advanced Usage

```shell
# Copy binaries and debug symbols to output directory
symwalker --copy-binaries -o ./analysis /usr/bin

# Download remote debug symbols via debuginfod
symwalker --check-remote --download-remote -o ./symbols /usr/bin

# JSON output for scripting
symwalker --json /usr/bin > binaries.json

# Custom debuginfod servers
symwalker --check-remote --debuginfod-urls https://my-server.com/debuginfod /usr/bin

# Limit recursion depth
symwalker --max-depth 2 /usr

# Follow symbolic links
symwalker --follow-symlinks /usr/bin
```

## Large scans

```shell
# Collect binaries and symbols from a firmware corpus
symwalker -b --download-remote --check-remote --security -v -o ./analysis ../firmwares/

# Preserve separate copies of repeated names such as bin/busybox
symwalker -b --download-remote --preserve-tree -o ./analysis ../firmwares/

# Probe several input paths and download matching symbols alongside each ELF
symwalker --search --download --original-names ./bin ./drivers/vmlinux
```

Progress goes to stderr from the start of the scan, including when stdout is redirected.
Each update reports discovery and inspection counts, selected binaries, HTTP attempts and
received bytes, completed transfers, errors, and a sample active path for each stage.
Use `--progress-interval` to change the reporting period and `--quiet` to suppress
progress while keeping errors. Human-readable reports and machine-readable records
are emitted in completion order.

### JSON Output

```shell
symwalker --json --check-remote /usr/bin/ls
```

Use `--jsonl` for independent records that consumers can process as soon as they
arrive. `--json` emits the same records inside an array. A failed remote lookup
sets `debuginfod_error` and leaves `debuginfod_available` null. A successful lookup
that confirms absence sets availability to false.

```json
[
  {
    "file_path": "/usr/bin/ls",
    "file_size": 147480,
    "file_modified": "2024-03-15T14:32:10Z",
    "binary_type": "ELF",
    "architecture": "x86_64",
    "is_64bit": true,
    "is_stripped": false,
    "has_debug_info": true,
    "build_id": "4c3c4698f3e7e1d8b8f9a8c2d5e6f7a8b9c0d1e2",
    "gnu_debuglink": null,
    "debug_sections": [".debug_info", ".debug_abbrev", ".debug_line"],
    "uuid": null,
    "dsym_bundle": null,
    "debug_file_path": "/usr/lib/debug/usr/bin/ls.debug",
    "debuginfod_available": true,
    "debuginfod_url": "https://debuginfod.ubuntu.com/buildid/4c3c4698f3e7e1d8b8f9a8c2d5e6f7a8b9c0d1e2/debuginfo",
    "entry_point": "0x5850",
    "interpreter": "/lib64/ld-linux-x86-64.so.2",
    "is_pie": true,
    "is_executable": true,
    "is_library": false,
    "has_nx": true,
    "has_canary": true,
    "has_relro": true,
    "has_fortify": true
  }
]
```

## Command-line options

Run `symwalker --help` for the complete list. Each input can be a directory or a
file. Directory scans probe file magic regardless of extension by default.
`-e/--ext` limits directory discovery to the given extensions, and explicit file
arguments bypass that filter. `--max-depth` and `--follow-symlinks` control traversal.

| Option | Behavior |
|--------|----------|
| `-s, --search` | Include only ELF binaries with server-confirmed symbols. |
| `--check-remote` | Annotate remote availability. |
| `--remote-only` | Select ELF binaries with a build ID. With `--check-remote`, require server confirmation. |
| `-d, --download` | Save missing ELF symbols beside the binary as `<binary>.debug`. |
| `-n, --original-names` | Use a valid recorded GNU debuglink basename for downloads. |
| `--download-remote -o DIR` | Collect missing ELF symbols in `DIR`. The default name is `<build-id>.debug`. A successful GET also establishes availability. |
| `-b, --copy-binaries` | Copy selected binaries as well as their symbols. Requires `-o`. |
| `--preserve-tree` | Mirror input subdirectories under `DIR/tree/`. Multiple inputs get numbered root directories in argument order. |
| `-j, --jobs N` | Set the number of symbol and output workers. Defaults to 16. |
| `--scan-jobs N` | Set the number of local inspection workers. Defaults to the number of available CPUs, capped at 16. |
| `--remote-timeout S` | Limit each download attempt to `S` seconds, including the response body. Defaults to 60. Probes and connection attempts use at most 5 seconds. |

The default local listing omits stripped binaries without local symbols.
`--show-stripped` includes them. Remote selection, remote operations, and
`--copy-binaries` also include stripped binaries that pass the requested filters.

| Exit code | Meaning |
|-----------|---------|
| 0 | The scan completed. Confirmed absence from a symbol server is a normal result. |
| 1 | One or more paths, binary inspections, remote lookups, or transfers failed. Independent work continues and successful results are reported. |
| 2 | Invalid command line. |

## Use Cases

### Linux Development & Debugging

```shell
# Verify debug symbols for your build
symwalker --local-only ~/project/target/debug

# Find which system libraries have debug info available
symwalker --check-remote --remote-only /usr/lib

# Download debug symbols for offline debugging
symwalker --check-remote --download-remote -o ./debug-symbols /usr/lib
```

### macOS Application Analysis

```shell
# Check if app bundles have dSYM files
symwalker --check-dsym /Applications

# Analyze security features of system binaries
symwalker -v --security /usr/local/bin

# Find all ARM64 binaries
symwalker /Applications | grep ARM64
```

### Security Research

```shell
# Analyze security mitigations in system binaries
symwalker -v --security /usr/bin

# Find binaries without PIE/NX
symwalker --show-stripped --security /usr/bin | grep "✗"

# Export security analysis as JSON
symwalker --json --security /usr/bin > security-audit.json
```

### Reverse Engineering

```shell
# Find binaries with embedded debug info
symwalker --jsonl --show-stripped /usr/bin | jq 'select(.has_debug_info)'

# Collect binaries and symbols for analysis
symwalker --copy-binaries --check-remote --download-remote -o ./re-analysis /target/dir

# Search for specific architectures
symwalker --json /usr/bin | jq '.[] | select(.architecture == "ARM64")'
```

### Build System Verification

```shell
# Check if release builds are properly stripped
symwalker target/release | grep "Stripped"

# Verify debug builds have symbols
symwalker --local-only target/debug

# Compare debug info across builds
diff <(symwalker --json target/debug) <(symwalker --json target/release)
```

## Technical Background

### ELF Debug Information

ELF binaries store debug information in multiple ways:

1. **Embedded Sections:** `.debug_*` sections containing DWARF data
2. **Build-ID:** Unique identifier in `.note.gnu.build-id` section
3. **GNU Debuglink:** Reference to external `.debug` file
4. **Symbol Table:** `.symtab` section (removed when stripped)

### Build-ID Resolution

Build-IDs follow this format:
```
/usr/lib/debug/.build-id/XX/YYYYYYYY.debug
```

Where `XXYYYYYYYY` is the hex build-id, with first 2 chars as directory.

### Debuginfod Protocol

Debuginfod is a web service providing debug resources indexed by build-id:
```
https://debuginfod.example.com/buildid/<buildid>/debuginfo
https://debuginfod.example.com/buildid/<buildid>/executable
```

Default servers:
- `https://debuginfod.elfutils.org/`
- `https://debuginfod.ubuntu.com/`
- `https://debuginfod.fedoraproject.org/`
- `https://debuginfod.debian.net/`

### Mach-O Debug Information

Mach-O binaries use different mechanisms:

1. **UUID:** Unique identifier in `LC_UUID` load command
2. **dSYM Bundles:** Separate `.dSYM` directory containing debug info
3. **DWARF Sections:** `__DWARF` segment with debug data
4. **Symbol Table:** `LC_SYMTAB` load command (stripped in release builds)

### dSYM Bundle Structure

```
MyApp.dSYM/
└── Contents/
    ├── Info.plist
    └── Resources/
        └── DWARF/
            └── MyApp  (contains debug info)
```

### Security Features Detection

**ELF:**
- **PIE:** ET_DYN with a PT_INTERP segment or the DF_1_PIE flag
- **NX:** PT_GNU_STACK segment without execute permission
- **RELRO:** PT_GNU_RELRO segment
- **Canary:** `__stack_chk_fail` symbol present
- **FORTIFY:** `*_chk` function variants

**Mach-O:**
- **PIE:** MH_PIE flag in header
- **NX:** MH_NO_HEAP_EXECUTION flag
- **Canary:** Stack guard symbols

## Performance

Discovery, header inspection, and symbol or output work overlap through bounded
queues. Ordinary files require only a magic read. For candidates, the parser reads
header and metadata ranges within a 64 MiB per-image budget. DWARF payloads and
relocation tables stay on disk. The ELF security pass uses dynamic symbols and can
locate them through program headers when section headers are absent.

For a tree with `F` visited entries, `M` bytes of inspected metadata or
checksummed symbols, and `T` bytes transferred, local work is proportional to
`F + M + T`, plus path handling and result encoding. The file queue holds two
batches of up to 32 paths per inspection worker. The binary and result queues
each hold up to four records per symbol and output worker. Lookup and destination
indexes grow with the number of distinct build IDs and output destinations.

One HTTP client shares connections across workers. Build-ID lookup results are
reused within a run. Successful download bodies are staged on disk and reused
within a cache of up to 512 MiB and 256 entries, plus active downloads. Connection
failures, timeouts, and transient HTTP statuses receive up to two retries per
endpoint. A download is published only after its ELF build ID matches the request.

## Environment Variables

```shell
# Custom debuginfod servers
export DEBUGINFOD_URLS="https://debuginfod.example.com/ https://debuginfod.company.net/"

# Disable colors
export NO_COLOR=1
```

## Output Files

By default `--output` collects files by basename. If different sources claim the
same destination, the first claim owns that name and subsequent claims receive
`name_conflict`. Use `--preserve-tree` for corpora with repeated basenames. An
output directory nested beneath an input is skipped during discovery.

Regular files are staged before publication. Existing destinations are kept by
default. `--force` permits replacement of regular files. Collected dSYM bundles
are staged as directories and published together. The completed run publishes
`manifest.json` with operation paths and statuses.

```
output_directory/
├── binary1
├── binary1.debug      (ELF debug file)
├── binary2
├── binary2.dSYM/      (Mach-O dSYM bundle)
│   └── Contents/
│       └── Resources/
│           └── DWARF/
└── manifest.json
```

The `manifest.json` contains metadata:

```json
{
  "files": [
    {
      "binary": "/usr/bin/ls",
      "binary_copied": "output_directory/ls",
      "symbols_copied": "output_directory/ls.debug",
      "symbols_downloaded": null
    }
  ],
  "count": 1
}
```

## Compatibility

*   **Platforms:** Linux, macOS, *BSD (any platform with ELF or Mach-O binaries)
*   **Architectures:** x86, x86_64, ARM, AArch64, RISC-V, PowerPC, MIPS, S390
*   **Binary Formats:** ELF (32/64-bit), Mach-O (32/64-bit, Universal/Fat)

## Notes

*   Debuginfod requires internet connectivity; corporate firewalls may block access
*   `--check-dsym` checks adjacent bundles by UUID and indexes Xcode DerivedData once per run when needed.
*   Universal Mach-O binaries report their first slice. dSYM lookup searches its debug files and their slices for the reported UUID.
*   Some binaries may fail to parse if corrupted, packed, or use non-standard structures
*   Strip detection is based on symbol table presence, not section removal
*   Security feature detection is heuristic-based and may not catch all variants

## Comparison with Similar Tools

| Feature | symwalker | pdbwalker | eu-unstrip | dsymutil |
|---------|-----------|-----------|------------|----------|
| ELF Support | ✓ | ✗ | ✓ | ✗ |
| Mach-O Support | ✓ | ✗ | ✗ | ✓ |
| PE Support | ✗ | ✓ | ✗ | ✗ |
| Build-ID | ✓ | N/A | ✓ | N/A |
| Debuginfod | ✓ | N/A | ✓ | N/A |
| dSYM Detection | ✓ | N/A | N/A | ✓ |
| Security Analysis | ✓ | ✗ | ✗ | ✗ |
| JSON Output | ✓ | ✓ | ✗ | ✗ |
| Color Output | ✓ | ✓ | ✗ | ✗ |
| Recursive Scan | ✓ | ✓ | ✗ | ✗ |

## License

MIT License

Copyright (c) 2025 Kenan Sulayman

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

