# unegg

[![crates.io](https://img.shields.io/crates/v/unegg.svg)](https://crates.io/crates/unegg)
[![docs.rs](https://img.shields.io/docsrs/unegg)](https://docs.rs/unegg)
[![CI](https://github.com/alkegi/unegg/actions/workflows/ci.yml/badge.svg)](https://github.com/alkegi/unegg/actions/workflows/ci.yml)

EGG archive extractor and Rust library.

## Usage

```
unegg archive.egg                 # extract all files
unegg archive.egg file.txt        # extract a specific file
unegg -d output/ archive.egg      # extract into a directory
unegg -P SECRET archive.egg       # extract an encrypted archive
unegg -l archive.egg              # list contents
unegg -t archive.egg              # test integrity without extracting
unegg -p archive.egg file.txt     # extract to stdout
cat archive.egg | unegg -l -      # read from stdin
```

| Option | | Description |
|--------|--|-------------|
| `-l` | `--list` | list contents instead of extracting |
| `-t` | `--test` | test archive integrity without writing files |
| `-d` | `--output-dir DIR` | extract into DIR (default: current directory) |
| `-p` | `--pipe` | extract to stdout |
| `-P` | `--password PW` | decryption password |
| `-f` | `--force` | overwrite existing files (default) |
| `-n` | `--no-clobber` | skip existing files |
| `-q` | `--quiet` | suppress progress messages |
| `-h` | `--help` | show help and exit |
| `-V` | `--version` | show version and exit |

## Library Usage

```rust
use unegg::{EggArchive, ExtractOptions, OverwritePolicy};

let mut archive = EggArchive::open_path("archive.egg")?;
for i in 0..archive.len() {
    if !archive.entries()[i].is_directory() {
        let data = archive.read_entry(i, None)?;
        println!("{}: {} bytes", archive.entries()[i].file_name, data.len());
    }
}
let opts = ExtractOptions::new().overwrite(OverwritePolicy::Skip);
archive.extract_all("output", &opts)?;
```

## Install

```
cargo install unegg
```

## Supported Features

### Compression
- Store (no compression)
- Deflate
- Bzip2
- LZMA
- AZO

### Encryption
- ZipCrypto (32-bit variant)
- AES-128 / AES-256 (CTR mode, PBKDF2-HMAC-SHA1)
- LEA-128 / LEA-256 (CTR mode, PBKDF2-HMAC-SHA1)

### Archive types
- Solid archives (continuous compressed stream across files)
- Split (multi-volume) archives (automatic volume discovery)

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | archive or extraction error |
| 2 | invalid CLI usage |

## Docs

[https://github.com/alkegi/docs](https://github.com/alkegi/docs)

---

Part of the [alkegi (알깨기)](https://github.com/alkegi) project.
