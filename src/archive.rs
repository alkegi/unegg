//! EGG archive parsing: headers, entries, blocks, and relative path resolution.

use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::encoding;
use crate::error::{EggError, EggResult};
use crate::extract::{self, ExtractOptions};
use crate::volume::{ArchiveReader, MultiVolumeReader};

// Signatures
const SIG_EGG_HEADER: u32 = 0x41474745;
const SIG_SPLIT_INFO: u32 = 0x24F5A262;
const SIG_SOLID_INFO: u32 = 0x24E5A060;
const SIG_FILE_HEADER: u32 = 0x0A8590E3;
const SIG_FILENAME: u32 = 0x0A8591AC;
const SIG_COMMENT: u32 = 0x04C63672;
const SIG_WINDOWS_FILE_INFO: u32 = 0x2C86950B;
const SIG_ENCRYPT_INFO: u32 = 0x08D1470F;
const SIG_BLOCK_HEADER: u32 = 0x02B50C13;
const SIG_DUMMY: u32 = 0x07463307;
const SIG_END_MARKER: u32 = 0x08E28222;
const SIG_SKIP: u32 = 0xFFFF0000;
const SIG_GLOBAL_ENCRYPT: u32 = 0x08D144A8;
const SIG_POSIX_FILE_INFO: u32 = 0x1EE922E5;

/// Windows/EGG directory attribute flag.
pub const ATTR_DIRECTORY: u8 = 0x80;

// Filename sub-header flag bits: 0x04 encrypted, 0x08 area-code, 0x10 relative
// path. Bit 0x01 is the size-field width, consumed by `read_extra_field`.
const FN_ENCRYPTED: u8 = 0x04;
const FN_AREA_CODE: u8 = 0x08;
const FN_RELATIVE: u8 = 0x10;

// POSIX mode bits, for the Unix-side file info header.
const S_IFMT: u32 = 0xF000;
const S_IFDIR: u32 = 0x4000;

/// Seconds between the FILETIME epoch (1601) and the Unix epoch.
const FILETIME_EPOCH_DIFF: i128 = 11_644_473_600;

/// Unix seconds to the 100 ns FILETIME ticks the entry time is stored in.
/// Returns `None` if the timestamp falls outside the unsigned FILETIME range
/// (before 1601-01-01 or overflowing `u64`).
fn unix_to_filetime(unix_secs: i64) -> Option<u64> {
    let ticks = (unix_secs as i128)
        .checked_add(FILETIME_EPOCH_DIFF)?
        .checked_mul(10_000_000)?;
    u64::try_from(ticks).ok()
}

/// Bound entry count by archive size (and an absolute ceiling) so a stream of
/// tiny headers cannot trigger unbounded vector growth.
fn max_entries_for(total_size: u64) -> u64 {
    // Minimum file entry: SIG_FILE_HEADER(4) + file_id(4) + size(8) + SIG_END_MARKER(4) = 20 bytes.
    const MIN_ENTRY_ON_DISK: u64 = 20;
    const MAX_ENTRIES: u64 = 1_000_000;
    (total_size / MIN_ENTRY_ON_DISK + 16).min(MAX_ENTRIES)
}

/// Convert Windows FILETIME (100 ns ticks since 1601-01-01 UTC) to [`SystemTime`].
/// Returns `None` for zero timestamps or values outside `SystemTime`'s range.
pub(crate) fn filetime_to_systime(filetime_val: u64) -> Option<SystemTime> {
    const TICKS_PER_SEC: u64 = 10_000_000;
    if filetime_val == 0 {
        return None;
    }
    let total_secs = (filetime_val / TICKS_PER_SEC) as i128 - FILETIME_EPOCH_DIFF;
    let nanos = ((filetime_val % TICKS_PER_SEC) * 100) as u32;
    if total_secs >= 0 {
        let secs = u64::try_from(total_secs).ok()?;
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    } else {
        // Negative Unix seconds + positive sub-second nanoseconds:
        // e.g. total_secs = -1, nanos = 200_000_000 -> -0.8s before UNIX_EPOCH.
        let abs_secs = u64::try_from(-total_secs).ok()?;
        let sub = if nanos == 0 {
            Duration::new(abs_secs, 0)
        } else {
            Duration::new(abs_secs - 1, 1_000_000_000 - nanos)
        };
        SystemTime::UNIX_EPOCH.checked_sub(sub)
    }
}

/// Compression method stored in an EGG block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompressionMethod {
    /// No compression (method byte 0).
    Store,
    /// Raw DEFLATE (method byte 1).
    Deflate,
    /// Standard bzip2 (method byte 2).
    Bzip2,
    /// AZO (method byte 3).
    Azo,
    /// LZMA (method byte 4).
    Lzma,
    /// Unrecognized method byte.
    Unknown(u8),
}

impl CompressionMethod {
    fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Store,
            1 => Self::Deflate,
            2 => Self::Bzip2,
            3 => Self::Azo,
            4 => Self::Lzma,
            n => Self::Unknown(n),
        }
    }

    /// Human-readable compression method name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Store => "Store",
            Self::Deflate => "Deflate",
            Self::Bzip2 => "Bzip2",
            Self::Azo => "AZO",
            Self::Lzma => "LZMA",
            Self::Unknown(_) => "Unknown",
        }
    }
}

impl std::fmt::Display for CompressionMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Encryption method stored in an EGG Encrypt Info sub-header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptionMethod {
    /// Traditional EGG 32-bit ZipCrypto (method byte 0).
    ZipCrypto,
    /// WinZip AE-2 AES-128-CTR (method byte 1).
    Aes128,
    /// WinZip AE-2 AES-256-CTR (method byte 2).
    Aes256,
    /// KS X 3246 LEA-128-CTR (method byte 5).
    Lea128,
    /// KS X 3246 LEA-256-CTR (method byte 6).
    Lea256,
    /// Unrecognized encryption method byte.
    Unknown(u8),
}

impl EncryptionMethod {
    fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::ZipCrypto,
            1 => Self::Aes128,
            2 => Self::Aes256,
            5 => Self::Lea128,
            6 => Self::Lea256,
            n => Self::Unknown(n),
        }
    }

    /// Human-readable encryption method name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ZipCrypto => "ZipCrypto",
            Self::Aes128 => "AES-128",
            Self::Aes256 => "AES-256",
            Self::Lea128 => "LEA-128",
            Self::Lea256 => "LEA-256",
            Self::Unknown(_) => "Unknown",
        }
    }

    /// Byte lengths the crypto payload can take, longest first. ZipCrypto is a
    /// 12-byte verifier plus a 4-byte CRC; AES/LEA are salt + 2-byte verifier,
    /// optionally followed by a 10-byte AE-2 HMAC.
    fn payload_lengths(&self) -> &'static [usize] {
        match self {
            Self::ZipCrypto => &[16],
            Self::Aes128 | Self::Lea128 => &[20, 10],
            Self::Aes256 | Self::Lea256 => &[28, 18],
            Self::Unknown(_) => &[],
        }
    }
}

/// Per-file encryption metadata parsed from an Encrypt Info sub-header.
#[derive(Debug, Clone)]
pub struct EncryptInfo {
    /// Encryption algorithm.
    pub method: EncryptionMethod,
    /// Raw verifier/salt/footer payload bytes.
    pub data: Vec<u8>,
}

/// A single compressed data block belonging to an entry.
#[derive(Debug, Clone)]
pub struct EggBlock {
    /// Compression algorithm used for this block.
    pub compression_method: CompressionMethod,
    /// Declared uncompressed byte length of this block.
    pub uncompressed_size: u32,
    /// Compressed byte length stored in the archive.
    pub compressed_size: u32,
    /// Expected IEEE CRC-32 of this block's uncompressed bytes.
    pub crc32: u32,
    /// Stream offset where this block's compressed bytes start.
    pub data_pos: u64,
}

/// One file or directory entry parsed from an EGG archive.
#[derive(Debug, Clone)]
pub struct EggFileEntry {
    /// Normalized entry path (UTF-8, forward slashes, control characters stripped).
    pub file_name: String,
    /// Archive-assigned numeric file identifier.
    pub file_id: u32,
    /// Declared uncompressed byte length of the entry.
    pub uncompressed_size: u64,
    /// Data blocks belonging to this entry.
    pub blocks: Vec<EggBlock>,
    /// Optional per-entry encryption metadata.
    pub encrypt_info: Option<EncryptInfo>,
    /// Modification time as Windows FILETIME (100 ns ticks since 1601-01-01 UTC).
    pub file_time: Option<u64>,
    /// File attribute bitmask (`ATTR_DIRECTORY` = `0x80`).
    pub file_attr: u8,
    /// File ID of the entry holding this entry's parent-path prefix, set when
    /// the filename uses the relative-path flag (bit 4). Resolved into
    /// `file_name` after all entries are parsed; `None` for absolute names.
    pub parent_id: Option<u32>,
}

impl EggFileEntry {
    /// Whether this entry represents a directory.
    pub fn is_directory(&self) -> bool {
        self.file_attr & ATTR_DIRECTORY != 0
    }

    /// Whether this entry is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.encrypt_info.is_some()
    }

    /// Total compressed byte size across all blocks belonging to this entry.
    pub fn compressed_size(&self) -> u64 {
        self.blocks
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.compressed_size as u64))
    }

    /// Modification timestamp converted to [`SystemTime`], if present and valid.
    pub fn modified_time(&self) -> Option<SystemTime> {
        self.file_time.and_then(filetime_to_systime)
    }
}

/// Multi-volume linkage metadata from a Split Info prefix sub-header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitInfo {
    /// Header ID of the previous volume (`0` for the first volume).
    pub prev_id: u32,
    /// Header ID of the next volume (`0` for the last volume).
    pub next_id: u32,
}

/// A parsed EGG archive wrapping a seekable reader and its entry table.
pub struct EggArchive<R: Read + Seek> {
    /// Underlying seekable archive stream.
    pub reader: R,
    /// Parsed entries in archive order.
    pub entries: Vec<EggFileEntry>,
    /// Whether any entry in the archive is encrypted.
    pub is_encrypted: bool,
    /// Whether blocks form a single continuous solid stream.
    pub is_solid: bool,
    /// Archive header identifier.
    pub header_id: u32,
    /// Split volume linkage metadata, if present.
    pub split_info: Option<SplitInfo>,
}

impl EggArchive<ArchiveReader> {
    /// Open an EGG archive from a filesystem path, automatically discovering
    /// and chaining multi-volume splits (`.vol1.egg`, `.vol2.egg`, ...).
    pub fn open_path<P: AsRef<Path>>(path: P) -> EggResult<Self> {
        let path = path.as_ref();
        if let Some(mvr) = MultiVolumeReader::try_open(path)? {
            return EggArchive::open(ArchiveReader::Split(mvr));
        }
        let file = File::open(path).map_err(EggError::CantOpenFile)?;
        EggArchive::open(ArchiveReader::Single(BufReader::new(file)))
    }

    /// Number of backing volumes (`1` for a single file).
    pub fn volume_count(&self) -> usize {
        self.reader.volume_count()
    }
}

impl EggArchive<Cursor<Vec<u8>>> {
    /// Parse an EGG archive already loaded into memory.
    pub fn from_bytes(data: Vec<u8>) -> EggResult<Self> {
        EggArchive::open(Cursor::new(data))
    }
}

impl<R: Read + Seek> EggArchive<R> {
    /// Parse an EGG archive from any seekable reader.
    pub fn open(mut reader: R) -> EggResult<Self> {
        // Read EGG Header signature
        let sig = read_u32(&mut reader)?;
        if sig != SIG_EGG_HEADER {
            return Err(EggError::NotEggFile);
        }

        let _version = read_u16(&mut reader)?;
        let header_id = read_u32(&mut reader)?;
        let _reserved = read_u32(&mut reader)?;

        let cur = reader.stream_position()?;
        let stream_len = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(cur))?;
        let max_entries = max_entries_for(stream_len);

        let mut is_solid = false;
        let mut split_info = None;
        let mut is_encrypted = false;
        let mut entries = Vec::new();

        // Parse prefix section until End Marker
        loop {
            let sig = read_u32(&mut reader)?;
            match sig {
                SIG_SPLIT_INFO => {
                    let (_flags, size) = read_extra_field(&mut reader)?;
                    if size < 8 {
                        return Err(EggError::CorruptedFile);
                    }
                    let prev_id = read_u32(&mut reader)?;
                    let next_id = read_u32(&mut reader)?;
                    // Honor the declared size so extra bytes don't desync parsing.
                    skip(&mut reader, (size - 8) as u64)?;
                    split_info = Some(SplitInfo { prev_id, next_id });
                }
                SIG_SOLID_INFO => {
                    let (_flags, size) = read_extra_field(&mut reader)?;
                    skip(&mut reader, size as u64)?;
                    is_solid = true;
                }
                SIG_SKIP => {
                    let (_flags, size) = read_extra_field(&mut reader)?;
                    skip(&mut reader, size as u64)?;
                }
                SIG_GLOBAL_ENCRYPT => {
                    let (_flags, size) = read_extra_field(&mut reader)?;
                    if size == 0 {
                        return Err(EggError::CorruptedFile);
                    }
                    let method_byte = read_u8(&mut reader)?;
                    return Err(EggError::UnsupportedEncryption(method_byte));
                }
                SIG_END_MARKER => break,
                _ => return Err(EggError::CorruptedFile),
            }
        }

        // Parse file entries
        loop {
            let sig = read_u32(&mut reader)?;
            match sig {
                SIG_FILE_HEADER => {
                    if entries.len() as u64 >= max_entries {
                        return Err(EggError::CorruptedFile);
                    }
                    let entry = parse_file_entry(&mut reader, &mut is_encrypted)?;
                    entries.push(entry);
                }
                SIG_COMMENT => {
                    // Archive-level comment, skip it
                    let (_flags, size) = read_extra_field(&mut reader)?;
                    skip(&mut reader, size as u64)?;
                }
                SIG_DUMMY => {
                    let (_flags, size) = read_extra_field(&mut reader)?;
                    skip(&mut reader, size as u64)?;
                }
                SIG_END_MARKER => {
                    // In multi-volume archives, this may be a volume boundary
                    // rather than the true end. Peek at the next signature.
                    match read_u32(&mut reader) {
                        Ok(next)
                            if next == SIG_FILE_HEADER
                                || next == SIG_COMMENT
                                || next == SIG_DUMMY =>
                        {
                            reader.seek(SeekFrom::Current(-4))?;
                        }
                        Ok(_) => {
                            reader.seek(SeekFrom::Current(-4))?;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(EggError::Io(e)),
                    }
                }
                _ => return Err(EggError::CorruptedFile),
            }
        }

        resolve_relative_paths(&mut entries)?;

        Ok(EggArchive {
            reader,
            entries,
            is_encrypted,
            is_solid,
            header_id,
            split_info,
        })
    }

    /// Slice of all entries in archive order.
    pub fn entries(&self) -> &[EggFileEntry] {
        &self.entries
    }

    /// Number of entries in the archive.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the archive contains zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether this is a solid archive.
    pub fn is_solid(&self) -> bool {
        self.is_solid
    }

    /// Whether any entry in this archive is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }

    /// Verify `password` against the first encrypted entry in the archive.
    pub fn verify_password(&self, password: &str) -> EggResult<bool> {
        extract::verify_password(&self.entries, password)
    }

    /// Extract entry `index` into any [`Write`] sink, verifying decryption,
    /// AE-2 HMAC, exact size, and CRC-32. Works for both non-solid and solid
    /// archives (on solid archives, streams through the solid group and writes
    /// only entry `index`).
    pub fn extract_to<W: Write>(
        &mut self,
        index: usize,
        writer: &mut W,
        password: Option<&str>,
    ) -> EggResult<()> {
        extract::extract_entry_to(self, index, writer, password)
    }

    /// Decompress entry `index` into a `Vec<u8>`. Works for both non-solid and
    /// solid archives; directory entries return an empty `Vec`.
    pub fn read_entry(&mut self, index: usize, password: Option<&str>) -> EggResult<Vec<u8>> {
        let entry = self.entries.get(index).ok_or(EggError::IndexOutOfBounds {
            index,
            len: self.entries.len(),
        })?;
        if entry.is_directory() {
            return Ok(Vec::new());
        }
        let cap = usize::try_from(entry.uncompressed_size.min(64 * 1024 * 1024)).unwrap_or(0);
        let mut out = Vec::with_capacity(cap);
        self.extract_to(index, &mut out, password)?;
        Ok(out)
    }

    /// Stream every non-directory entry through a caller-supplied writer
    /// factory. Return `Ok(Some(writer))` to receive the entry's bytes or
    /// `Ok(None)` to skip writing it (integrity/CRCs are still verified).
    /// Works uniformly for both non-solid and solid archives in a single pass.
    pub fn extract_with<F>(&mut self, password: Option<&str>, open_writer: F) -> EggResult<()>
    where
        F: FnMut(&EggFileEntry) -> EggResult<Option<Box<dyn Write>>>,
    {
        extract::extract_with(self, password, open_writer)
    }

    /// Verify every entry in the archive (decryption, AE-2 HMAC, decompression,
    /// and CRC-32) without writing any files to disk.
    pub fn test_all(&mut self, password: Option<&str>) -> EggResult<()> {
        self.extract_with(password, |_| Ok(Some(Box::new(io::sink()))))
    }

    /// Extract all entries safely into `dest_dir`.
    pub fn extract_all(
        &mut self,
        dest_dir: impl AsRef<Path>,
        options: &ExtractOptions<'_>,
    ) -> EggResult<()> {
        extract::extract_all(self, dest_dir.as_ref(), options)
    }

    /// Extract entries matching `files` safely into `dest_dir`.
    /// Returns the number of matched entries extracted.
    pub fn extract_files(
        &mut self,
        dest_dir: impl AsRef<Path>,
        files: &[String],
        options: &ExtractOptions<'_>,
    ) -> EggResult<usize> {
        extract::extract_files(self, dest_dir.as_ref(), files, options)
    }
}

/// Sum the uncompressed/compressed sizes and file count of a set of entries
/// using saturating arithmetic so forged sizes cannot overflow.
pub fn archive_totals(entries: &[EggFileEntry]) -> (u64, u64, u32) {
    let mut total_uncompressed: u64 = 0;
    let mut total_compressed: u64 = 0;
    let mut count: u32 = 0;
    for entry in entries {
        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_size);
        total_compressed = total_compressed.saturating_add(entry.compressed_size());
        count = count.saturating_add(1);
    }
    (total_uncompressed, total_compressed, count)
}

fn parse_file_entry<R: Read + Seek>(
    reader: &mut R,
    is_encrypted: &mut bool,
) -> EggResult<EggFileEntry> {
    let file_id = read_u32(reader)?;
    let uncompressed_size = read_u64(reader)?;

    let mut file_name = String::new();
    let mut file_time: Option<u64> = None;
    let mut file_attr: u8 = 0;
    let mut encrypt_info: Option<EncryptInfo> = None;
    let mut parent_id: Option<u32> = None;

    // Parse sub-headers until End Marker
    loop {
        let sig = read_u32(reader)?;
        match sig {
            SIG_FILENAME => {
                let (flags, size) = read_extra_field(reader)?;
                let mut remaining = size as usize;
                let use_area_code = flags & FN_AREA_CODE != 0;
                let is_relative = flags & FN_RELATIVE != 0;
                let is_encrypted_name = flags & FN_ENCRYPTED != 0;

                let locale_code = if use_area_code {
                    let lc = read_u16(reader)?;
                    remaining = remaining.checked_sub(2).ok_or(EggError::CorruptedFile)?;
                    Some(lc)
                } else {
                    None
                };

                // Bit 4: relative path. Keep the parent File ID so the full path
                // can be reconstructed from the referenced entry after parsing.
                if is_relative {
                    parent_id = Some(read_u32(reader)?);
                    remaining = remaining.checked_sub(4).ok_or(EggError::CorruptedFile)?;
                }

                let name_buf = read_exact_capped(reader, remaining)?;

                // Bit 2: the filename bytes are encrypted. Decryption needs the
                // password, which is not available at parse time, and no sample
                // observed sets it, so the name is decoded best-effort as-is.
                let _ = is_encrypted_name;

                let decoded = encoding::decode_filename(use_area_code, locale_code, &name_buf);
                file_name = encoding::normalize_path(&decoded);
            }
            SIG_COMMENT => {
                let (_flags, size) = read_extra_field(reader)?;
                skip(reader, size as u64)?;
            }
            SIG_WINDOWS_FILE_INFO => {
                let (_flags, size) = read_extra_field(reader)?;
                // Read the fixed 9 bytes (time + attr) but honor the declared
                // field length so a crafted size can't desync later parsing.
                if size < 9 {
                    return Err(EggError::CorruptedFile);
                }
                file_time = Some(read_u64(reader)?);
                // OR in, so the flag is order-independent if a POSIX header (the
                // other producer of file_attr) also appears on the same entry.
                file_attr |= read_u8(reader)?;
                skip(reader, (size - 9) as u64)?;
            }
            SIG_POSIX_FILE_INFO => {
                let (_flags, size) = read_extra_field(reader)?;
                // mode (u32), uid (u32), gid (u32), then mtime as signed Unix
                // seconds (i64). Archives written on Unix carry this instead of
                // the Windows file info header.
                if size < 20 {
                    return Err(EggError::CorruptedFile);
                }
                let mode = read_u32(reader)?;
                let _uid = read_u32(reader)?;
                let _gid = read_u32(reader)?;
                let mtime = read_i64(reader)?;
                skip(reader, (size - 20) as u64)?;

                if mode & S_IFMT == S_IFDIR {
                    file_attr |= ATTR_DIRECTORY;
                }
                if file_time.is_none() {
                    file_time = unix_to_filetime(mtime);
                }
            }
            SIG_ENCRYPT_INFO => {
                let (_flags, size) = read_extra_field(reader)?;
                // At least the 1-byte method must be present; a zero size would
                // otherwise read the following signature's byte as the method.
                if size == 0 {
                    return Err(EggError::CorruptedFile);
                }
                let method_byte = read_u8(reader)?;
                let method = EncryptionMethod::from_byte(method_byte);
                if let EncryptionMethod::Unknown(n) = method {
                    return Err(EggError::UnsupportedEncryption(n));
                }
                let declared = (size as usize).saturating_sub(1);
                let data = read_encrypt_payload(reader, method, declared)?;
                *is_encrypted = true;
                encrypt_info = Some(EncryptInfo { method, data });
            }
            SIG_END_MARKER => break,
            _ => return Err(EggError::CorruptedFile),
        }
    }

    // Parse blocks
    let mut blocks = Vec::new();
    loop {
        let sig = read_u32(reader)?;
        match sig {
            SIG_BLOCK_HEADER => {
                let block = parse_block(reader)?;
                blocks.push(block);
            }
            SIG_COMMENT | SIG_FILE_HEADER | SIG_END_MARKER | SIG_DUMMY => {
                // Unread the signature
                reader.seek(SeekFrom::Current(-4))?;
                break;
            }
            _ => return Err(EggError::CorruptedFile),
        }
    }

    Ok(EggFileEntry {
        file_name,
        file_id,
        uncompressed_size,
        blocks,
        encrypt_info,
        file_time,
        file_attr,
        parent_id,
    })
}

/// Resolve relative-path entries (filename flag bit 4) by prepending the path of
/// the entry referenced by `parent_id`. Done once, after all entries are parsed,
/// so both backward and forward references, as well as multi-level parent
/// chains, resolve while cycles are ignored. Enforces per-path and total-name
/// byte limits before allocating so deep `parent_id` chains cannot cause
/// quadratic O(N^2) memory amplification.
fn resolve_relative_paths(entries: &mut [EggFileEntry]) -> EggResult<()> {
    use std::collections::HashMap;
    const MAX_RESOLVED_PATH_BYTES: usize = 32 * 1024;
    const MAX_TOTAL_NAME_BYTES: usize = 16 * 1024 * 1024;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Unvisited,
        Visiting,
        Done,
    }

    let by_id: HashMap<u32, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.file_id, i))
        .collect();

    let n = entries.len();
    let mut state = vec![State::Unvisited; n];
    let mut names: Vec<String> = entries.iter().map(|e| e.file_name.clone()).collect();
    let mut total_bytes: usize = names
        .iter()
        .try_fold(0usize, |acc, s| acc.checked_add(s.len()))
        .ok_or(EggError::CorruptedFile)?;

    for start in 0..n {
        if state[start] != State::Unvisited {
            continue;
        }
        let mut chain: Vec<(usize, Option<usize>)> = Vec::new();
        let mut cur = start;
        let mut cyclic = false;

        loop {
            state[cur] = State::Visiting;
            let parent = entries[cur]
                .parent_id
                .and_then(|pid| by_id.get(&pid).copied());
            chain.push((cur, parent));

            let Some(pi) = parent else {
                break;
            };
            match state[pi] {
                State::Unvisited => cur = pi,
                State::Visiting => {
                    cyclic = true;
                    break;
                }
                State::Done => break,
            }
        }

        if cyclic {
            for &(idx, _) in &chain {
                state[idx] = State::Done;
            }
        } else {
            for &(idx, parent) in chain.iter().rev() {
                if let Some(pi) = parent {
                    let prefix = names[pi].trim_end_matches('/');
                    if !prefix.is_empty() {
                        let old_len = names[idx].len();
                        let new_len = prefix
                            .len()
                            .checked_add(1)
                            .and_then(|len| len.checked_add(old_len))
                            .ok_or(EggError::CorruptedFile)?;
                        if new_len > MAX_RESOLVED_PATH_BYTES {
                            return Err(EggError::CorruptedFile);
                        }
                        total_bytes = total_bytes
                            .saturating_sub(old_len)
                            .checked_add(new_len)
                            .ok_or(EggError::CorruptedFile)?;
                        if total_bytes > MAX_TOTAL_NAME_BYTES {
                            return Err(EggError::CorruptedFile);
                        }
                        names[idx] = format!("{prefix}/{}", names[idx]);
                    }
                }
                state[idx] = State::Done;
            }
        }
    }

    for (entry, name) in entries.iter_mut().zip(names) {
        entry.file_name = name;
    }
    Ok(())
}

fn parse_block<R: Read + Seek>(reader: &mut R) -> EggResult<EggBlock> {
    let method_byte = read_u8(reader)?;
    let _hint = read_u8(reader)?;
    let uncompressed_size = read_u32(reader)?;
    let compressed_size = read_u32(reader)?;
    let crc32 = read_u32(reader)?;

    // End Marker must follow
    let end_sig = read_u32(reader)?;
    if end_sig != SIG_END_MARKER {
        return Err(EggError::CorruptedFile);
    }

    let data_pos = reader.stream_position()?;

    // Skip over compressed data
    skip(reader, compressed_size as u64)?;

    Ok(EggBlock {
        compression_method: CompressionMethod::from_byte(method_byte),
        uncompressed_size,
        compressed_size,
        crc32,
        data_pos,
    })
}

/// Read an encryption sub-header's crypto payload. Some producers overstate the
/// declared size, so the length is chosen to land on the following end marker
/// (the encrypt sub-header is always the last one). `declared` (size minus the
/// method byte) is the fallback when no fixed length fits.
fn read_encrypt_payload<R: Read + Seek>(
    reader: &mut R,
    method: EncryptionMethod,
    declared: usize,
) -> EggResult<Vec<u8>> {
    let start = reader.stream_position()?;
    let mut lands_on_end_marker = |len: usize| -> EggResult<bool> {
        reader.seek(SeekFrom::Start(start + len as u64))?;
        let ok = matches!(read_u32(reader), Ok(sig) if sig == SIG_END_MARKER);
        reader.seek(SeekFrom::Start(start))?;
        Ok(ok)
    };
    let candidates = method.payload_lengths();
    // Trust the declared size when it is itself a valid payload length and lands
    // on the end marker; only overstated sizes fall through to the fixed
    // candidates, so a correct short payload is never mistaken for a longer one.
    if candidates.contains(&declared) && lands_on_end_marker(declared)? {
        return read_exact_capped(reader, declared);
    }
    for &len in candidates {
        if lands_on_end_marker(len)? {
            return read_exact_capped(reader, len);
        }
    }
    read_exact_capped(reader, declared)
}

/// Read the extra field prefix: flags byte + size (u16 or u32).
fn read_extra_field<R: Read>(reader: &mut R) -> EggResult<(u8, u32)> {
    let flags = read_u8(reader)?;
    let size = if flags & 0x01 != 0 {
        read_u32(reader)?
    } else {
        read_u16(reader)? as u32
    };
    Ok((flags, size))
}

fn skip<R: Read + Seek>(reader: &mut R, n: u64) -> EggResult<()> {
    let offset = i64::try_from(n).map_err(|_| EggError::CorruptedFile)?;
    reader.seek(SeekFrom::Current(offset))?;
    Ok(())
}

/// Read exactly `n` bytes, but grow the buffer from the data actually present
/// rather than pre-allocating `n`. A crafted header declaring a huge size thus
/// fails with a short read instead of triggering a multi-gigabyte allocation.
fn read_exact_capped<R: Read>(reader: &mut R, n: usize) -> EggResult<Vec<u8>> {
    let mut buf = Vec::new();
    let read = (&mut *reader).take(n as u64).read_to_end(&mut buf)?;
    if read != n {
        return Err(EggError::CorruptedFile);
    }
    Ok(buf)
}

fn read_u8<R: Read>(reader: &mut R) -> io::Result<u8> {
    let mut buf = [0u8; 1];
    reader.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn read_u16<R: Read>(reader: &mut R) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32<R: Read>(reader: &mut R) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64<R: Read>(reader: &mut R) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn read_i64<R: Read>(reader: &mut R) -> io::Result<i64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(i64::from_le_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_exact_capped_exact() {
        let mut c = Cursor::new(vec![1u8, 2, 3, 4]);
        assert_eq!(read_exact_capped(&mut c, 4).unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn read_exact_capped_short_read_errors() {
        // A huge declared size with little data behind it must error, not
        // attempt to allocate the declared amount.
        let mut c = Cursor::new(vec![1u8, 2, 3]);
        assert!(matches!(
            read_exact_capped(&mut c, 1 << 30),
            Err(EggError::CorruptedFile)
        ));
    }

    /// Build `<payload><end marker>` and read it back with a given declared size.
    fn payload_case(method: EncryptionMethod, payload: &[u8], declared: usize) -> Vec<u8> {
        let mut buf = payload.to_vec();
        buf.extend_from_slice(&SIG_END_MARKER.to_le_bytes());
        buf.extend_from_slice(&[0x13, 0x0c, 0xb5]); // start of the next block magic
        let mut c = Cursor::new(buf);
        read_encrypt_payload(&mut c, method, declared).unwrap()
    }

    #[test]
    fn encrypt_payload_trusts_end_marker_over_declared_size() {
        // AES-128 with the 10-byte HMAC footer: 8 salt + 2 verifier + 10 mac.
        let full = [0xABu8; 20];
        // An overstated size (here 7 too many) must still stop at 20.
        assert_eq!(payload_case(EncryptionMethod::Aes128, &full, 27), full);
        assert_eq!(payload_case(EncryptionMethod::Aes128, &full, 20), full);
    }

    #[test]
    fn encrypt_payload_handles_missing_hmac_footer() {
        // A producer that omits the AE-2 footer leaves only 8 salt + 2 verifier.
        let short = [0xCDu8; 10];
        assert_eq!(payload_case(EncryptionMethod::Aes128, &short, 10), short);
    }

    #[test]
    fn encrypt_payload_zipcrypto_fixed_length() {
        // ZipCrypto is always 12-byte verifier + 4-byte CRC, whatever the
        // declared size says.
        let z = [0x5Au8; 16];
        assert_eq!(payload_case(EncryptionMethod::ZipCrypto, &z, 23), z);
    }

    #[test]
    fn max_entries_bounds() {
        assert_eq!(max_entries_for(0), 16);
        assert_eq!(max_entries_for(2000), 2000 / 20 + 16);
        assert_eq!(max_entries_for(u64::MAX), 1_000_000);
    }

    #[test]
    fn resolve_relative_paths_multilevel_and_cycles() {
        let make = |id, name: &str, parent_id| EggFileEntry {
            file_name: name.to_string(),
            file_id: id,
            uncompressed_size: 0,
            blocks: Vec::new(),
            encrypt_info: None,
            file_time: None,
            file_attr: 0,
            parent_id,
        };

        // Multi-level chain with forward reference: child appears before parents.
        let mut entries = vec![
            make(3, "leaf.txt", Some(2)),
            make(2, "sub/", Some(1)),
            make(1, "root/", None),
            // Self-loop and 2-node cycle must not hang or corrupt.
            make(10, "self.txt", Some(10)),
            make(11, "cyc_a.txt", Some(12)),
            make(12, "cyc_b.txt", Some(11)),
        ];
        resolve_relative_paths(&mut entries).unwrap();
        assert_eq!(entries[0].file_name, "root/sub/leaf.txt");
        assert_eq!(entries[1].file_name, "root/sub/");
        assert_eq!(entries[2].file_name, "root/");
        assert_eq!(entries[3].file_name, "self.txt");
        assert_eq!(entries[4].file_name, "cyc_a.txt");
        assert_eq!(entries[5].file_name, "cyc_b.txt");
    }

    #[test]
    fn unix_to_filetime_signed_bounds() {
        // 1970-01-01 00:00:00 UTC -> FILETIME epoch diff in 100 ns ticks.
        assert_eq!(unix_to_filetime(0), Some(116_444_736_000_000_000));
        // 1969-12-31 00:00:00 UTC (-86400 s) must not wrap to the far future.
        assert_eq!(unix_to_filetime(-86400), Some(116_443_872_000_000_000));
        // Pre-1601 and u64-overflow timestamps yield None safely.
        assert_eq!(unix_to_filetime(i64::MIN), None);
        assert_eq!(unix_to_filetime(i64::MAX), None);
    }

    #[test]
    fn end_marker_peek_propagates_non_eof_io_error() {
        struct FailAfterHeader {
            data: Vec<u8>,
            pos: usize,
            fail_at: usize,
        }

        impl Read for FailAfterHeader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.fail_at {
                    return Err(io::Error::other("simulated disk failure"));
                }
                let avail = (self.fail_at - self.pos).min(self.data.len() - self.pos);
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        impl Seek for FailAfterHeader {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                let target = match pos {
                    SeekFrom::Start(p) => p as i64,
                    SeekFrom::Current(d) => self.pos as i64 + d,
                    SeekFrom::End(d) => self.data.len() as i64 + d,
                };
                self.pos = usize::try_from(target)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad seek"))?;
                Ok(self.pos as u64)
            }
        }

        let mut data = Vec::new();
        data.extend_from_slice(&SIG_EGG_HEADER.to_le_bytes());
        data.extend_from_slice(&0x0100u16.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&SIG_END_MARKER.to_le_bytes()); // end of prefix
        data.extend_from_slice(&SIG_END_MARKER.to_le_bytes()); // end of entries
        let fail_at = data.len();
        data.extend_from_slice(&[0u8; 4]);

        let reader = FailAfterHeader {
            data,
            pos: 0,
            fail_at,
        };
        assert!(matches!(EggArchive::open(reader), Err(EggError::Io(_))));
    }

    #[test]
    fn max_entries_rejects_excess_entries() {
        // Reader that reports stream_len = 0 on SeekFrom::End(0) (cap = 16)
        // while still serving 17 minimal entries.
        struct SpoofedLenReader(Cursor<Vec<u8>>);
        impl Read for SpoofedLenReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Seek for SpoofedLenReader {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                match pos {
                    SeekFrom::End(0) => Ok(0),
                    other => self.0.seek(other),
                }
            }
        }

        let mut data = Vec::new();
        data.extend_from_slice(&SIG_EGG_HEADER.to_le_bytes());
        data.extend_from_slice(&0x0100u16.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&SIG_END_MARKER.to_le_bytes());
        for id in 0..17u32 {
            data.extend_from_slice(&SIG_FILE_HEADER.to_le_bytes());
            data.extend_from_slice(&id.to_le_bytes());
            data.extend_from_slice(&0u64.to_le_bytes());
            data.extend_from_slice(&SIG_END_MARKER.to_le_bytes()); // end subheaders
            data.extend_from_slice(&SIG_END_MARKER.to_le_bytes()); // end blocks (consumed by loop peek? no, unread)
        }
        data.extend_from_slice(&SIG_END_MARKER.to_le_bytes());

        let reader = SpoofedLenReader(Cursor::new(data));
        assert!(matches!(
            EggArchive::open(reader),
            Err(EggError::CorruptedFile)
        ));
    }
}
