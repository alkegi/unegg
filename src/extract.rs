//! Entry extraction: path safety, decompression dispatch, solid streaming, and
//! integrity verification.

use std::cell::RefCell;
use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::aes_ctr::AesCtrDecryptor;
use crate::archive::{
    CompressionMethod, EggArchive, EggBlock, EggFileEntry, EncryptionMethod, filetime_to_systime,
};
use crate::crypto::{Decryptor, ZipCrypto};
use crate::decompress;
use crate::error::{EggError, EggResult};
use crate::lea::LeaCtrDecryptor;

/// How disk extraction behaves when a destination file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OverwritePolicy {
    /// Overwrite existing regular files (pre-existing symlinks are always refused).
    #[default]
    Overwrite,
    /// Leave existing regular files untouched and skip extraction of that entry.
    Skip,
    /// Fail with [`EggError::AlreadyExists`] if the destination file exists.
    Error,
}

/// Options controlling extraction to disk.
#[derive(Debug, Clone, Default)]
pub struct ExtractOptions<'a> {
    /// Optional password for encrypted entries.
    pub password: Option<&'a str>,
    /// Policy when a destination file already exists.
    pub overwrite: OverwritePolicy,
}

impl<'a> ExtractOptions<'a> {
    /// Default extraction options (no password, overwrite existing regular files).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the decryption password.
    pub fn password(mut self, password: Option<&'a str>) -> Self {
        self.password = password;
        self
    }

    /// Set the overwrite policy for existing destination files.
    pub fn overwrite(mut self, policy: OverwritePolicy) -> Self {
        self.overwrite = policy;
        self
    }
}

/// A file's decryptor plus, for AES/LEA, the material needed to verify the
/// WinZip AE-2 HMAC-SHA1 authentication footer.
struct FileCrypto {
    decryptor: Box<dyn Decryptor>,
    auth: Option<AuthInfo>,
}

struct AuthInfo {
    /// PBKDF2-derived HMAC key.
    key: Vec<u8>,
    /// Stored 10-byte authentication footer (truncated HMAC-SHA1 tag).
    tag: Vec<u8>,
}

/// Verify the AE-2 authentication footer: HMAC-SHA1(auth_key, ciphertext) over
/// all of the file's encrypted block bytes, truncated to the stored 10 bytes.
fn verify_hmac<R: Read + Seek>(
    reader: &mut R,
    entry: &EggFileEntry,
    auth: &AuthInfo,
) -> EggResult<()> {
    let mut mac = <Hmac<Sha1>>::new_from_slice(&auth.key).map_err(|_| EggError::CorruptedFile)?;
    let mut buf = [0u8; 8192];
    for block in &entry.blocks {
        reader.seek(SeekFrom::Start(block.data_pos))?;
        let mut remaining = block.compressed_size as usize;
        while remaining > 0 {
            let n = remaining.min(buf.len());
            reader.read_exact(&mut buf[..n])?;
            mac.update(&buf[..n]);
            remaining -= n;
        }
    }
    let computed = mac.finalize().into_bytes();
    if auth.tag.len() != 10 || computed.len() < 10 || computed[..10] != auth.tag[..] {
        return Err(EggError::AuthenticationFailed);
    }
    Ok(())
}

#[cfg(unix)]
const O_NOFOLLOW: i32 = {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "s390x",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )
    ))]
    {
        0o400000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "s390x",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

/// Build a safe relative path from `Normal` components only, rejecting `..`,
/// absolute roots, Windows prefixes, and empty names.
fn safe_rel_path(name: &str) -> EggResult<PathBuf> {
    let mut rel = PathBuf::new();
    for comp in Path::new(name).components() {
        match comp {
            Component::Normal(c) => rel.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(EggError::PathTraversal(name.to_string()));
            }
        }
    }
    if rel.as_os_str().is_empty() {
        return Err(EggError::CorruptedFile);
    }
    Ok(rel)
}

#[cfg(test)]
fn safe_join(dest: &Path, name: &str) -> EggResult<PathBuf> {
    Ok(dest.join(safe_rel_path(name)?))
}

fn prepare_dest_dir(dest_dir: &Path) -> EggResult<PathBuf> {
    fs::create_dir_all(dest_dir).map_err(EggError::CantOpenDestFile)?;
    fs::canonicalize(dest_dir).map_err(EggError::CantOpenDestFile)
}

/// Create parent directories for `rel` inside `canonical_dest`, refusing any
/// pre-existing symlink component along the parent path so extraction cannot
/// traverse or create subdirectories through symlinks.
fn ensure_safe_parent(canonical_dest: &Path, rel: &Path, name: &str) -> EggResult<PathBuf> {
    let file_name = rel.file_name().ok_or(EggError::CorruptedFile)?;
    let mut cur = canonical_dest.to_path_buf();

    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            let Component::Normal(c) = comp else {
                return Err(EggError::PathTraversal(name.to_string()));
            };
            cur.push(c);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(EggError::PathTraversal(name.to_string()));
                    }
                    if !meta.is_dir() {
                        return Err(EggError::CantOpenDestFile(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "parent path exists and is not a directory",
                        )));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        let meta =
                            fs::symlink_metadata(&cur).map_err(EggError::CantOpenDestFile)?;
                        if meta.file_type().is_symlink() {
                            return Err(EggError::PathTraversal(name.to_string()));
                        }
                        if !meta.is_dir() {
                            return Err(EggError::CantOpenDestFile(err));
                        }
                    }
                    Err(err) => return Err(EggError::CantOpenDestFile(err)),
                },
                Err(e) => return Err(EggError::CantOpenDestFile(e)),
            }
        }
    }

    let canonical_parent = fs::canonicalize(&cur).map_err(EggError::CantOpenDestFile)?;
    if !canonical_parent.starts_with(canonical_dest) {
        return Err(EggError::PathTraversal(name.to_string()));
    }
    Ok(canonical_parent.join(file_name))
}

fn safe_create_dir(canonical_dest: &Path, name: &str) -> EggResult<()> {
    let rel = safe_rel_path(name)?;
    let safe_target = ensure_safe_parent(canonical_dest, &rel, name)?;
    match fs::symlink_metadata(&safe_target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(EggError::CantOpenDestFile(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to follow symlink at target directory",
                )));
            }
            if !meta.is_dir() {
                return Err(EggError::CantOpenDestFile(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "target exists and is not a directory",
                )));
            }
            let canon = fs::canonicalize(&safe_target).map_err(EggError::CantOpenDestFile)?;
            if !canon.starts_with(canonical_dest) {
                return Err(EggError::PathTraversal(name.to_string()));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&safe_target).map_err(EggError::CantOpenDestFile)
        }
        Err(e) => Err(EggError::CantOpenDestFile(e)),
    }
}

/// Create a regular file inside `canonical_dest`, refusing symlinks and
/// applying `overwrite`. Returns `Ok(None)` when skipped under
/// [`OverwritePolicy::Skip`].
fn safe_create_file(
    canonical_dest: &Path,
    name: &str,
    overwrite: OverwritePolicy,
) -> EggResult<Option<(PathBuf, fs::File)>> {
    let rel = safe_rel_path(name)?;
    let safe_target = ensure_safe_parent(canonical_dest, &rel, name)?;
    match fs::symlink_metadata(&safe_target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(EggError::CantOpenDestFile(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to overwrite symlink",
            )));
        }
        Ok(_) => match overwrite {
            OverwritePolicy::Overwrite => {}
            OverwritePolicy::Skip => return Ok(None),
            OverwritePolicy::Error => return Err(EggError::AlreadyExists(safe_target)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(EggError::CantOpenDestFile(e)),
    }

    let mut opts = fs::OpenOptions::new();
    match overwrite {
        OverwritePolicy::Overwrite => {
            opts.write(true).create(true).truncate(true);
        }
        OverwritePolicy::Skip | OverwritePolicy::Error => {
            opts.write(true).create_new(true);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if O_NOFOLLOW != 0 {
            opts.custom_flags(O_NOFOLLOW);
        }
    }
    let file = match opts.open(&safe_target) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match overwrite {
            OverwritePolicy::Skip => return Ok(None),
            OverwritePolicy::Error => return Err(EggError::AlreadyExists(safe_target)),
            OverwritePolicy::Overwrite => return Err(EggError::CantOpenDestFile(e)),
        },
        Err(e) => return Err(EggError::CantOpenDestFile(e)),
    };
    Ok(Some((safe_target, file)))
}

/// File wrapper that sets `mtime` directly on the open file handle before
/// closing, avoiding post-close path re-resolution (zero TOCTOU).
struct MtimeFile {
    file: fs::File,
    mtime: Option<SystemTime>,
}

impl Write for MtimeFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for MtimeFile {
    fn drop(&mut self) {
        let _ = self.file.flush();
        if let Some(st) = self.mtime {
            let _ = self.file.set_modified(st);
        }
    }
}

/// The 10-byte AE-2 authentication footer follows salt + 2-byte verifier in the
/// Encrypt Info data. Returns None if the archive omitted it (older layout).
fn auth_footer(data: &[u8], salt_size: usize) -> Option<Vec<u8>> {
    let start = salt_size + 2;
    data.get(start..start + 10).map(<[u8]>::to_vec)
}

fn setup_decryptor(entry: &EggFileEntry, password: Option<&str>) -> EggResult<Option<FileCrypto>> {
    let ei = match entry.encrypt_info {
        Some(ref ei) => ei,
        None => return Ok(None),
    };
    let pwd = password.ok_or(EggError::PasswordNotSet)?;

    let build_aes = |salt_size: usize, mode: u8| -> EggResult<FileCrypto> {
        if ei.data.len() < salt_size + 2 {
            return Err(EggError::CorruptedFile);
        }
        let salt = &ei.data[..salt_size];
        let verifier: [u8; 2] = ei.data[salt_size..salt_size + 2].try_into().unwrap();
        let dec = AesCtrDecryptor::new(mode, pwd, salt, &verifier)?;
        let auth = auth_footer(&ei.data, salt_size).map(|tag| AuthInfo {
            key: dec.auth_key().to_vec(),
            tag,
        });
        Ok(FileCrypto {
            decryptor: Box::new(dec),
            auth,
        })
    };

    let build_lea = |salt_size: usize, mode: u8| -> EggResult<FileCrypto> {
        if ei.data.len() < salt_size + 2 {
            return Err(EggError::CorruptedFile);
        }
        let salt = &ei.data[..salt_size];
        let verifier: [u8; 2] = ei.data[salt_size..salt_size + 2].try_into().unwrap();
        let dec = LeaCtrDecryptor::new(mode, pwd, salt, &verifier)?;
        let auth = auth_footer(&ei.data, salt_size).map(|tag| AuthInfo {
            key: dec.auth_key().to_vec(),
            tag,
        });
        Ok(FileCrypto {
            decryptor: Box::new(dec),
            auth,
        })
    };

    match ei.method {
        EncryptionMethod::ZipCrypto => {
            let mut zc = ZipCrypto::new(pwd.as_bytes());
            if ei.data.len() < 16 {
                return Err(EggError::CorruptedFile);
            }
            let verify: [u8; 12] = ei.data[..12].try_into().unwrap();
            let stored_crc = u32::from_le_bytes(ei.data[12..16].try_into().unwrap());
            if !zc.check_password(&verify, stored_crc) {
                return Err(EggError::InvalidPassword);
            }
            Ok(Some(FileCrypto {
                decryptor: Box::new(zc),
                auth: None,
            }))
        }
        EncryptionMethod::Aes128 => Ok(Some(build_aes(8, 1)?)),
        EncryptionMethod::Aes256 => Ok(Some(build_aes(16, 3)?)),
        EncryptionMethod::Lea128 => Ok(Some(build_lea(8, 1)?)),
        EncryptionMethod::Lea256 => Ok(Some(build_lea(16, 3)?)),
        EncryptionMethod::Unknown(n) => Err(EggError::UnsupportedEncryption(n)),
    }
}

/// Check `password` against the archive's encryption by verifying it on the
/// first encrypted entry. Returns `Ok(false)` for a wrong password, `Ok(true)`
/// if it matches or nothing is encrypted.
pub fn verify_password(entries: &[EggFileEntry], password: &str) -> EggResult<bool> {
    for entry in entries {
        if entry.encrypt_info.is_some() {
            return match setup_decryptor(entry, Some(password)) {
                Ok(_) => Ok(true),
                Err(EggError::InvalidPassword) => Ok(false),
                Err(e) => Err(e),
            };
        }
    }
    Ok(true)
}

fn validate_entry_rel_path(entry: &EggFileEntry) -> EggResult<PathBuf> {
    if !entry.is_directory() && (entry.file_name.ends_with('/') || entry.file_name.ends_with("/."))
    {
        return Err(EggError::CorruptedFile);
    }
    safe_rel_path(&entry.file_name)
}

/// Shared `Vec<u8>` writer used to capture a single target entry from a solid
/// stream without exposing interior mutability in public signatures.
struct SharedVecWriter(Rc<RefCell<Vec<u8>>>);

impl Write for SharedVecWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn extract_nonsolid_entry_to<R: Read + Seek, W: Write>(
    reader: &mut R,
    entry: &EggFileEntry,
    writer: &mut W,
    password: Option<&str>,
) -> EggResult<()> {
    if entry.is_directory() {
        return Ok(());
    }

    if entry.blocks.is_empty() {
        if entry.uncompressed_size != 0 {
            return Err(EggError::CorruptedFile);
        }
        return Ok(());
    }

    // Verify block uncompressed sizes sum to the declared entry size before
    // emitting any bytes.
    let block_total: u64 = entry
        .blocks
        .iter()
        .try_fold(0u64, |acc, b| acc.checked_add(b.uncompressed_size as u64))
        .ok_or(EggError::CorruptedFile)?;
    if block_total != entry.uncompressed_size {
        return Err(EggError::CorruptedFile);
    }

    let mut crypto = setup_decryptor(entry, password)?;
    if let Some(fc) = &crypto
        && let Some(auth) = &fc.auth
    {
        verify_hmac(reader, entry, auth)?;
    }

    for block in &entry.blocks {
        reader.seek(SeekFrom::Start(block.data_pos))?;
        let mut bounded = (&mut *reader).take(block.compressed_size as u64);

        let crypto_ref = crypto
            .as_mut()
            .map(|c| &mut *c.decryptor as &mut dyn Decryptor);
        let crc = decompress_block(&mut bounded, writer, block, crypto_ref)?;

        if crc != block.crc32 {
            return Err(EggError::InvalidFileCrc {
                expected: block.crc32,
                got: crc,
            });
        }
    }

    Ok(())
}

/// Extract entry `index` directly into `writer`, verifying decryption, AE-2
/// HMAC, exact uncompressed size, and CRC-32. Works for both non-solid and
/// solid archives.
pub fn extract_entry_to<R: Read + Seek, W: Write>(
    archive: &mut EggArchive<R>,
    index: usize,
    writer: &mut W,
    password: Option<&str>,
) -> EggResult<()> {
    let entry = archive
        .entries
        .get(index)
        .ok_or(EggError::IndexOutOfBounds {
            index,
            len: archive.entries.len(),
        })?
        .clone();

    if entry.is_directory() {
        return Ok(());
    }

    if !archive.is_solid {
        return extract_nonsolid_entry_to(&mut archive.reader, &entry, writer, password);
    }

    // Solid archive: stream the solid group once and capture only `index`.
    let target_id = index;
    let buf = Rc::new(RefCell::new(Vec::new()));
    let mut cur_idx = 0usize;
    let entries = archive.entries.clone();
    extract_solid_with(archive, &entries, password, |_e| {
        let idx = cur_idx;
        cur_idx += 1;
        if idx == target_id {
            Ok(Some(Box::new(SharedVecWriter(Rc::clone(&buf)))))
        } else {
            Ok(None)
        }
    })?;
    writer.write_all(&buf.borrow())?;
    Ok(())
}

/// Extract a single non-solid entry safely into `dest_dir`.
///
/// Returns [`EggError::SolidArchive`] if called on a solid archive (use
/// [`extract_all`], [`extract_files`], [`extract_with`], or [`extract_entry_to`]
/// instead).
pub fn extract_entry_to_dir<R: Read + Seek>(
    archive: &mut EggArchive<R>,
    index: usize,
    dest_dir: &Path,
    options: &ExtractOptions<'_>,
) -> EggResult<()> {
    if archive.is_solid {
        return Err(EggError::SolidArchive);
    }

    let entry = archive
        .entries
        .get(index)
        .ok_or(EggError::IndexOutOfBounds {
            index,
            len: archive.entries.len(),
        })?
        .clone();

    let _ = validate_entry_rel_path(&entry)?;

    let canonical_dest = prepare_dest_dir(dest_dir)?;
    if entry.is_directory() {
        return safe_create_dir(&canonical_dest, &entry.file_name);
    }

    if entry.blocks.is_empty() {
        if entry.uncompressed_size != 0 {
            return Err(EggError::CorruptedFile);
        }
        if let Some((_target, file)) =
            safe_create_file(&canonical_dest, &entry.file_name, options.overwrite)?
            && let Some(st) = entry.file_time.and_then(filetime_to_systime)
        {
            let _ = file.set_modified(st);
        }
        return Ok(());
    }

    // Verify block total & AE-2 HMAC before touching the filesystem.
    let block_total: u64 = entry
        .blocks
        .iter()
        .try_fold(0u64, |acc, b| acc.checked_add(b.uncompressed_size as u64))
        .ok_or(EggError::CorruptedFile)?;
    if block_total != entry.uncompressed_size {
        return Err(EggError::CorruptedFile);
    }

    let mut crypto = setup_decryptor(&entry, options.password)?;
    if let Some(fc) = &crypto
        && let Some(auth) = &fc.auth
    {
        verify_hmac(&mut archive.reader, &entry, auth)?;
    }

    let Some((target, mut file)) =
        safe_create_file(&canonical_dest, &entry.file_name, options.overwrite)?
    else {
        return Ok(());
    };

    let result = (|| {
        for block in &entry.blocks {
            archive.reader.seek(SeekFrom::Start(block.data_pos))?;
            let mut bounded = (&mut archive.reader).take(block.compressed_size as u64);

            let crypto_ref = crypto
                .as_mut()
                .map(|c| &mut *c.decryptor as &mut dyn Decryptor);
            let crc = decompress_block(&mut bounded, &mut file, block, crypto_ref)?;

            if crc != block.crc32 {
                return Err(EggError::InvalidFileCrc {
                    expected: block.crc32,
                    got: crc,
                });
            }
        }
        file.flush().map_err(EggError::CantOpenDestFile)?;
        if let Some(st) = entry.file_time.and_then(filetime_to_systime) {
            let _ = file.set_modified(st);
        }
        Ok(())
    })();

    drop(file);

    if let Err(e) = result {
        let _ = fs::remove_file(&target);
        return Err(e);
    }

    Ok(())
}

/// Stream every non-directory entry through `open_writer`. Works uniformly for
/// both non-solid and solid archives without writing to disk.
///
/// For each entry, `open_writer(entry)` is invoked in archive order:
/// - Return `Ok(Some(writer))` to receive the decompressed bytes.
/// - Return `Ok(None)` to skip writing the entry's bytes (for solid archives,
///   per-block CRCs are still verified across the whole stream).
pub fn extract_with<R: Read + Seek, F>(
    archive: &mut EggArchive<R>,
    password: Option<&str>,
    mut open_writer: F,
) -> EggResult<()>
where
    F: FnMut(&EggFileEntry) -> EggResult<Option<Box<dyn Write>>>,
{
    let entries = archive.entries.clone();
    if archive.is_solid {
        extract_solid_with(archive, &entries, password, |e| open_writer(e))
    } else {
        for entry in &entries {
            if entry.is_directory() {
                continue;
            }
            if let Some(mut writer) = open_writer(entry)? {
                extract_nonsolid_entry_to(&mut archive.reader, entry, &mut writer, password)?;
            }
        }
        Ok(())
    }
}

/// Extract all entries safely into `dest_dir`.
pub fn extract_all<R: Read + Seek>(
    archive: &mut EggArchive<R>,
    dest_dir: &Path,
    options: &ExtractOptions<'_>,
) -> EggResult<()> {
    if archive.is_solid {
        let entries = archive.entries.clone();
        extract_all_solid_to_dir(archive, &entries, dest_dir, options, None)?;
        Ok(())
    } else {
        for i in 0..archive.entries.len() {
            extract_entry_to_dir(archive, i, dest_dir, options)?;
        }
        Ok(())
    }
}

/// Extract entries matching `files` safely into `dest_dir`.
///
/// Validates that every requested name matches at least one entry before
/// writing any files (`Err(EggError::FileNotFound)` if unmatched). Returns the
/// number of matched entries extracted.
pub fn extract_files<R: Read + Seek>(
    archive: &mut EggArchive<R>,
    dest_dir: &Path,
    files: &[String],
    options: &ExtractOptions<'_>,
) -> EggResult<usize> {
    let indices = resolve_filter_indices(archive, files)?;
    let count = indices.len();
    if archive.is_solid {
        let entries = archive.entries.clone();
        extract_all_solid_to_dir(archive, &entries, dest_dir, options, Some(files))?;
    } else {
        for i in indices {
            extract_entry_to_dir(archive, i, dest_dir, options)?;
        }
    }
    Ok(count)
}

/// Pipe selected (or all) entries to `writer`, verifying all CRCs/HMACs.
pub fn pipe_entries<R: Read + Seek, W: Write>(
    archive: &mut EggArchive<R>,
    files: Option<&[String]>,
    password: Option<&str>,
    writer: &mut W,
) -> EggResult<()> {
    if let Some(filter) = files {
        let _ = resolve_filter_indices(archive, filter)?;
    }

    if !archive.is_solid {
        let entries = archive.entries.clone();
        for entry in &entries {
            if entry.is_directory() || !should_extract(entry, files) {
                continue;
            }
            let _ = validate_entry_rel_path(entry)?;
            extract_nonsolid_entry_to(&mut archive.reader, entry, writer, password)?;
        }
        return Ok(());
    }

    // Solid pipe mode: validate all paths up front, then stream directly into
    // `writer` for every matched entry (no disk files created).
    let entries = archive.entries.clone();
    for entry in &entries {
        if !entry.is_directory() {
            let _ = validate_entry_rel_path(entry)?;
        }
    }

    extract_solid_with_borrowed(
        archive,
        &entries,
        password,
        |entry| should_extract(entry, files),
        writer,
    )
}

fn extract_all_solid_to_dir<R: Read + Seek>(
    archive: &mut EggArchive<R>,
    entries: &[EggFileEntry],
    dest_dir: &Path,
    options: &ExtractOptions<'_>,
    filter: Option<&[String]>,
) -> EggResult<()> {
    let canonical_dest = prepare_dest_dir(dest_dir)?;

    for entry in entries {
        if entry.is_directory() {
            if should_extract(entry, filter) {
                safe_create_dir(&canonical_dest, &entry.file_name)?;
            }
        } else {
            let _ = validate_entry_rel_path(entry)?;
        }
    }

    let created = Rc::new(RefCell::new(Vec::<PathBuf>::new()));
    let created_cb = Rc::clone(&created);
    let overwrite = options.overwrite;

    let res = extract_solid_with(archive, entries, options.password, move |entry| {
        if !should_extract(entry, filter) {
            return Ok(None);
        }
        let Some((path, file)) = safe_create_file(&canonical_dest, &entry.file_name, overwrite)?
        else {
            return Ok(None);
        };
        created_cb.borrow_mut().push(path);
        Ok(Some(Box::new(MtimeFile {
            file,
            mtime: entry.file_time.and_then(filetime_to_systime),
        })))
    });

    if let Err(e) = res {
        for path in created.borrow().iter() {
            let _ = fs::remove_file(path);
        }
        return Err(e);
    }

    Ok(())
}

struct SolidBlockRead {
    file_idx: usize,
    compressed_size: u32,
    data_pos: u64,
    method: CompressionMethod,
}

struct SolidLayout {
    file_spans: Vec<(usize, u64)>,
    crc_spans: Vec<(u64, u32)>,
    block_reads: Vec<SolidBlockRead>,
}

fn collect_solid_layout(entries: &[EggFileEntry]) -> EggResult<SolidLayout> {
    let mut file_spans: Vec<(usize, u64)> = Vec::new();
    let mut crc_spans: Vec<(u64, u32)> = Vec::new();
    let mut block_reads: Vec<SolidBlockRead> = Vec::new();

    for (fi, entry) in entries.iter().enumerate() {
        if entry.is_directory() {
            continue;
        }
        file_spans.push((fi, entry.uncompressed_size));
        for block in &entry.blocks {
            crc_spans.push((block.uncompressed_size as u64, block.crc32));
            block_reads.push(SolidBlockRead {
                file_idx: fi,
                compressed_size: block.compressed_size,
                data_pos: block.data_pos,
                method: block.compression_method,
            });
        }
    }

    // All blocks in one continuous solid stream must share the same compression
    // method; mixed methods within a single solid group are malformed.
    if let Some(first) = block_reads.first() {
        let expected = first.method;
        if block_reads.iter().any(|b| b.method != expected) {
            return Err(EggError::CorruptedFile);
        }
    }

    Ok(SolidLayout {
        file_spans,
        crc_spans,
        block_reads,
    })
}

fn read_solid_compressed<R: Read + Seek>(
    reader: &mut R,
    entries: &[EggFileEntry],
    block_reads: &[SolidBlockRead],
    password: Option<&str>,
) -> EggResult<Vec<u8>> {
    let mut all_compressed = Vec::new();
    let mut current_file_idx = usize::MAX;
    let mut crypto: Option<FileCrypto> = None;

    for br in block_reads {
        if br.file_idx != current_file_idx {
            current_file_idx = br.file_idx;
            crypto = setup_decryptor(&entries[br.file_idx], password)?;
            if let Some(fc) = &crypto
                && let Some(auth) = &fc.auth
            {
                verify_hmac(reader, &entries[br.file_idx], auth)?;
            }
        }

        reader.seek(SeekFrom::Start(br.data_pos))?;
        let want = br.compressed_size as u64;
        let start = all_compressed.len();
        if (&mut *reader).take(want).read_to_end(&mut all_compressed)? as u64 != want {
            return Err(EggError::CorruptedFile);
        }
        if let Some(fc) = crypto.as_mut() {
            fc.decryptor.decrypt(&mut all_compressed[start..]);
        }
    }

    Ok(all_compressed)
}

fn decompress_solid_stream<W: Write>(
    method: CompressionMethod,
    all_compressed: &[u8],
    total_uncompressed: u64,
    sink: &mut W,
) -> EggResult<()> {
    let mut cursor = Cursor::new(all_compressed);
    let len = all_compressed.len() as u64;
    match method {
        CompressionMethod::Store => {
            io::copy(&mut cursor, sink).map_err(EggError::Io)?;
        }
        CompressionMethod::Deflate => {
            decompress::deflate::extract_deflate(&mut cursor, sink, len, None)?;
        }
        CompressionMethod::Bzip2 => {
            decompress::bzip2::extract_bzip2(&mut cursor, sink, len, None)?;
        }
        CompressionMethod::Lzma => {
            decompress::lzma::extract_lzma(&mut cursor, sink, len, total_uncompressed, None)?;
        }
        CompressionMethod::Azo => {
            decompress::azo::extract_azo(&mut cursor, sink, len, total_uncompressed, None)?;
        }
        CompressionMethod::Unknown(n) => return Err(EggError::UnknownCompressionMethod(n)),
    }
    Ok(())
}

/// Core solid extraction driver that invokes `open_writer(entry)` for each
/// non-directory entry in archive order.
fn extract_solid_with<R: Read + Seek, F>(
    archive: &mut EggArchive<R>,
    entries: &[EggFileEntry],
    password: Option<&str>,
    mut open_writer: F,
) -> EggResult<()>
where
    F: FnMut(&EggFileEntry) -> EggResult<Option<Box<dyn Write>>>,
{
    let SolidLayout {
        file_spans,
        crc_spans,
        block_reads,
    } = collect_solid_layout(entries)?;

    if block_reads.is_empty() {
        if file_spans.iter().any(|&(_, size)| size != 0) {
            return Err(EggError::CorruptedFile);
        }
        for &(fi, _) in &file_spans {
            let _w = open_writer(&entries[fi])?;
        }
        return Ok(());
    }

    let all_compressed =
        read_solid_compressed(&mut archive.reader, entries, &block_reads, password)?;
    let method = block_reads[0].method;
    let total_uncompressed: u64 = crc_spans
        .iter()
        .try_fold(0u64, |acc, &(size, _)| acc.checked_add(size))
        .ok_or(EggError::CorruptedFile)?;

    let mut sink = SolidSink::new(&file_spans, &crc_spans, entries, open_writer);
    let outcome = (|| -> EggResult<()> {
        decompress_solid_stream(method, &all_compressed, total_uncompressed, &mut sink)?;
        sink.finish()
    })();
    if let Err(e) = outcome {
        return Err(sink.take_error().unwrap_or(e));
    }
    Ok(())
}

/// Solid extraction driver for piping selected entries directly into a single
/// borrowed `writer` without requiring `writer: 'static`.
fn extract_solid_with_borrowed<R: Read + Seek, W: Write, P>(
    archive: &mut EggArchive<R>,
    entries: &[EggFileEntry],
    password: Option<&str>,
    mut predicate: P,
    writer: &mut W,
) -> EggResult<()>
where
    P: FnMut(&EggFileEntry) -> bool,
{
    let SolidLayout {
        file_spans,
        crc_spans,
        block_reads,
    } = collect_solid_layout(entries)?;

    if block_reads.is_empty() {
        if file_spans.iter().any(|&(_, size)| size != 0) {
            return Err(EggError::CorruptedFile);
        }
        return Ok(());
    }

    let all_compressed =
        read_solid_compressed(&mut archive.reader, entries, &block_reads, password)?;
    let method = block_reads[0].method;
    let total_uncompressed: u64 = crc_spans
        .iter()
        .try_fold(0u64, |acc, &(size, _)| acc.checked_add(size))
        .ok_or(EggError::CorruptedFile)?;

    let mut sink = BorrowedSolidSink {
        file_spans: &file_spans,
        crc_spans: &crc_spans,
        entries,
        predicate: &mut predicate,
        writer,
        file_idx: 0,
        file_written: 0,
        active: false,
        file_open: false,
        crc_idx: 0,
        crc_written: 0,
        hasher: crc32fast::Hasher::new(),
        error: None,
    };

    let outcome = (|| -> EggResult<()> {
        decompress_solid_stream(method, &all_compressed, total_uncompressed, &mut sink)?;
        sink.finish()
    })();
    if let Err(e) = outcome {
        return Err(sink.error.take().unwrap_or(e));
    }
    Ok(())
}

struct BorrowedSolidSink<'a, W: Write, P: FnMut(&EggFileEntry) -> bool> {
    file_spans: &'a [(usize, u64)],
    crc_spans: &'a [(u64, u32)],
    entries: &'a [EggFileEntry],
    predicate: &'a mut P,
    writer: &'a mut W,
    file_idx: usize,
    file_written: u64,
    active: bool,
    file_open: bool,
    crc_idx: usize,
    crc_written: u64,
    hasher: crc32fast::Hasher,
    error: Option<EggError>,
}

impl<W: Write, P: FnMut(&EggFileEntry) -> bool> BorrowedSolidSink<'_, W, P> {
    fn ensure_file_open(&mut self) {
        if self.file_open {
            return;
        }
        self.file_open = true;
        let (fi, _) = self.file_spans[self.file_idx];
        self.active = (self.predicate)(&self.entries[fi]);
    }

    fn advance_full_files(&mut self) {
        while self.file_idx < self.file_spans.len() {
            let (_, size) = self.file_spans[self.file_idx];
            if self.file_written < size {
                break;
            }
            self.ensure_file_open();
            self.active = false;
            self.file_idx += 1;
            self.file_written = 0;
            self.file_open = false;
        }
    }

    fn finish(&mut self) -> EggResult<()> {
        self.advance_full_files();
        if self.file_idx != self.file_spans.len()
            || self.crc_idx != self.crc_spans.len()
            || self.crc_written != 0
        {
            return Err(EggError::CorruptedFile);
        }
        Ok(())
    }
}

impl<W: Write, P: FnMut(&EggFileEntry) -> bool> Write for BorrowedSolidSink<'_, W, P> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        let mut rest = buf;
        while !rest.is_empty() {
            self.advance_full_files();
            let Some(&(_, file_size)) = self.file_spans.get(self.file_idx) else {
                self.error = Some(EggError::CorruptedFile);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "solid output exceeds declared uncompressed size",
                ));
            };
            let Some(&(crc_size, crc32)) = self.crc_spans.get(self.crc_idx) else {
                self.error = Some(EggError::CorruptedFile);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "solid output exceeds declared block size",
                ));
            };
            self.ensure_file_open();

            let rest_len = rest.len() as u64;
            let file_need = (file_size - self.file_written).min(rest_len) as usize;
            let crc_need = (crc_size - self.crc_written).min(rest_len) as usize;
            let take = rest.len().min(file_need).min(crc_need);
            let chunk = &rest[..take];
            self.hasher.update(chunk);
            if self.active {
                self.writer.write_all(chunk)?;
            }
            self.file_written += take as u64;
            self.crc_written += take as u64;
            rest = &rest[take..];

            if self.crc_written == crc_size {
                let crc = std::mem::replace(&mut self.hasher, crc32fast::Hasher::new()).finalize();
                if crc != crc32 {
                    self.error = Some(EggError::InvalidFileCrc {
                        expected: crc32,
                        got: crc,
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "solid block CRC mismatch",
                    ));
                }
                self.crc_idx += 1;
                self.crc_written = 0;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Streaming sink for solid decompression: splits one decompressed stream back
/// into individual files by entry boundary, verifying each block's CRC-32 as it
/// completes and rejecting any output beyond the declared total (bomb guard).
struct SolidSink<'a, F>
where
    F: FnMut(&EggFileEntry) -> EggResult<Option<Box<dyn Write>>>,
{
    file_spans: &'a [(usize, u64)],
    crc_spans: &'a [(u64, u32)],
    entries: &'a [EggFileEntry],
    open_writer: F,
    file_idx: usize,
    file_written: u64,
    file_open: bool,
    writer: Option<Box<dyn Write>>,
    crc_idx: usize,
    crc_written: u64,
    hasher: crc32fast::Hasher,
    error: Option<EggError>,
}

impl<'a, F> SolidSink<'a, F>
where
    F: FnMut(&EggFileEntry) -> EggResult<Option<Box<dyn Write>>>,
{
    fn new(
        file_spans: &'a [(usize, u64)],
        crc_spans: &'a [(u64, u32)],
        entries: &'a [EggFileEntry],
        open_writer: F,
    ) -> Self {
        SolidSink {
            file_spans,
            crc_spans,
            entries,
            open_writer,
            file_idx: 0,
            file_written: 0,
            file_open: false,
            writer: None,
            crc_idx: 0,
            crc_written: 0,
            hasher: crc32fast::Hasher::new(),
            error: None,
        }
    }

    fn take_error(&mut self) -> Option<EggError> {
        self.error.take()
    }

    fn ensure_file_open(&mut self) -> io::Result<()> {
        if self.file_open {
            return Ok(());
        }
        self.file_open = true;
        let (fi, _) = self.file_spans[self.file_idx];
        let entry = &self.entries[fi];
        match (self.open_writer)(entry) {
            Ok(w) => {
                self.writer = w;
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                self.error = Some(e);
                Err(io::Error::new(io::ErrorKind::InvalidData, msg))
            }
        }
    }

    fn advance_full_files(&mut self) -> io::Result<()> {
        while self.file_idx < self.file_spans.len() {
            let (_, size) = self.file_spans[self.file_idx];
            if self.file_written < size {
                break;
            }
            self.ensure_file_open()?;
            self.writer = None; // drop/flush/set_modified
            self.file_idx += 1;
            self.file_written = 0;
            self.file_open = false;
        }
        Ok(())
    }

    fn finish(&mut self) -> EggResult<()> {
        self.advance_full_files().map_err(EggError::Io)?;
        if self.file_idx != self.file_spans.len()
            || self.crc_idx != self.crc_spans.len()
            || self.crc_written != 0
        {
            return Err(EggError::CorruptedFile);
        }
        Ok(())
    }
}

impl<F> Write for SolidSink<'_, F>
where
    F: FnMut(&EggFileEntry) -> EggResult<Option<Box<dyn Write>>>,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        let mut rest = buf;
        while !rest.is_empty() {
            self.advance_full_files()?;
            let Some(&(_, file_size)) = self.file_spans.get(self.file_idx) else {
                self.error = Some(EggError::CorruptedFile);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "solid output exceeds declared uncompressed size",
                ));
            };
            let Some(&(crc_size, crc32)) = self.crc_spans.get(self.crc_idx) else {
                self.error = Some(EggError::CorruptedFile);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "solid output exceeds declared block size",
                ));
            };
            self.ensure_file_open()?;

            let rest_len = rest.len() as u64;
            let file_need = (file_size - self.file_written).min(rest_len) as usize;
            let crc_need = (crc_size - self.crc_written).min(rest_len) as usize;
            let take = rest.len().min(file_need).min(crc_need);
            let chunk = &rest[..take];
            self.hasher.update(chunk);
            if let Some(w) = self.writer.as_mut() {
                w.write_all(chunk)?;
            }
            self.file_written += take as u64;
            self.crc_written += take as u64;
            rest = &rest[take..];

            if self.crc_written == crc_size {
                let crc = std::mem::replace(&mut self.hasher, crc32fast::Hasher::new()).finalize();
                if crc != crc32 {
                    self.error = Some(EggError::InvalidFileCrc {
                        expected: crc32,
                        got: crc,
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "solid block CRC mismatch",
                    ));
                }
                self.crc_idx += 1;
                self.crc_written = 0;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(w) => w.flush(),
            None => Ok(()),
        }
    }
}

fn should_extract(entry: &EggFileEntry, filter: Option<&[String]>) -> bool {
    match filter {
        None => true,
        Some(files) => files.iter().any(|f| entry_matches_filter(entry, f)),
    }
}

/// Whether `entry` matches a requested filter name (exact path, or a directory
/// prefix such as `subdir` / `subdir/` matching `subdir/file.txt`). A filter
/// ending with `/` only matches directory entries or descendants under that
/// directory, never a regular file with the same stem.
pub fn entry_matches_filter(entry: &EggFileEntry, pat: &str) -> bool {
    let norm_entry = entry.file_name.replace('\\', "/");
    let norm_pat = pat.replace('\\', "/");
    let entry_trimmed = norm_entry.trim_end_matches('/');

    if let Some(dir_prefix) = norm_pat.strip_suffix('/') {
        let dir_prefix = dir_prefix.trim_end_matches('/');
        if dir_prefix.is_empty() {
            return false;
        }
        (entry.is_directory() && entry_trimmed == dir_prefix)
            || norm_entry
                .strip_prefix(dir_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        entry_trimmed == norm_pat
            || norm_entry
                .strip_prefix(norm_pat.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Return entry indices matching any of `files`. Fails with
/// [`EggError::FileNotFound`] if any requested name matches no entry.
pub fn resolve_filter_indices<R: Read + Seek>(
    archive: &EggArchive<R>,
    files: &[String],
) -> EggResult<Vec<usize>> {
    for name in files {
        if !archive
            .entries
            .iter()
            .any(|e| entry_matches_filter(e, name))
        {
            return Err(EggError::FileNotFound(name.clone()));
        }
    }
    Ok(archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| files.iter().any(|f| entry_matches_filter(e, f)))
        .map(|(i, _)| i)
        .collect())
}

fn decompress_block<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    block: &EggBlock,
    crypto: Option<&mut dyn Decryptor>,
) -> EggResult<u32> {
    // Cap output at the block's declared uncompressed size to stop bombs.
    let cs = block.compressed_size as u64;
    let mut w = decompress::LimitWriter::new(writer, block.uncompressed_size as u64);
    let crc = match block.compression_method {
        CompressionMethod::Store => decompress::store::extract_store(reader, &mut w, cs, crypto)?,
        CompressionMethod::Deflate => {
            decompress::deflate::extract_deflate(reader, &mut w, cs, crypto)?
        }
        CompressionMethod::Bzip2 => decompress::bzip2::extract_bzip2(reader, &mut w, cs, crypto)?,
        CompressionMethod::Lzma => decompress::lzma::extract_lzma(
            reader,
            &mut w,
            cs,
            block.uncompressed_size as u64,
            crypto,
        )?,
        CompressionMethod::Azo => decompress::azo::extract_azo(
            reader,
            &mut w,
            cs,
            block.uncompressed_size as u64,
            crypto,
        )?,
        CompressionMethod::Unknown(n) => return Err(EggError::UnknownCompressionMethod(n)),
    };
    w.finish()?;
    Ok(crc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_entry(name: &str, is_dir: bool) -> EggFileEntry {
        EggFileEntry {
            file_name: name.to_string(),
            file_id: 0,
            uncompressed_size: 0,
            blocks: Vec::new(),
            encrypt_info: None,
            file_time: None,
            file_attr: if is_dir {
                crate::archive::ATTR_DIRECTORY
            } else {
                0
            },
            parent_id: None,
        }
    }

    #[test]
    fn safe_join_keeps_normal_paths() {
        let dest = Path::new("/out");
        assert_eq!(
            safe_join(dest, "a/b/c.txt").unwrap(),
            Path::new("/out/a/b/c.txt")
        );
        assert_eq!(safe_join(dest, "./a/./b").unwrap(), Path::new("/out/a/b"));
    }

    #[test]
    fn safe_join_rejects_nameless_entry() {
        let dest = Path::new("/out");
        for name in ["", ".", "./."] {
            assert!(
                matches!(safe_join(dest, name), Err(EggError::CorruptedFile)),
                "should reject {name:?}"
            );
        }
    }

    #[test]
    fn safe_join_rejects_traversal() {
        let dest = Path::new("/out");
        for bad in ["../etc/passwd", "a/../../etc/passwd", "..", "a/.."] {
            assert!(matches!(
                safe_join(dest, bad),
                Err(EggError::PathTraversal(_))
            ));
        }
    }

    #[test]
    fn safe_join_rejects_absolute() {
        let dest = Path::new("/out");
        assert!(matches!(
            safe_join(dest, "/etc/passwd"),
            Err(EggError::PathTraversal(_))
        ));
    }

    #[test]
    fn filter_matches_exact_and_directory_only() {
        let file = fake_entry("dir/file.txt", false);
        let top = fake_entry("text.txt", false);
        let dir = fake_entry("dir/", true);
        let other = fake_entry("mydir/file.txt", false);
        let bak = fake_entry("dir/file.txt.bak", false);

        assert!(entry_matches_filter(&file, "dir/file.txt"));
        assert!(!entry_matches_filter(&top, "text.txt/"));
        assert!(entry_matches_filter(&file, "dir"));
        assert!(entry_matches_filter(&file, "dir/"));
        assert!(entry_matches_filter(&dir, "dir"));
        assert!(entry_matches_filter(&dir, "dir/"));
        assert!(!entry_matches_filter(&other, "dir"));
        assert!(!entry_matches_filter(&bak, "dir/file.txt"));
    }

    #[test]
    fn limit_writer_caps_output() {
        let mut sink = Vec::new();
        let mut w = decompress::LimitWriter::new(&mut sink, 4);
        assert!(w.write_all(b"abcd").is_ok());
        let mut sink2 = Vec::new();
        let mut w2 = decompress::LimitWriter::new(&mut sink2, 4);
        assert!(w2.write_all(b"abcde").is_err());
    }
}
