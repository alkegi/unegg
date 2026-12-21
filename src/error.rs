//! Error type returned across the crate.

use std::fmt;
use std::path::PathBuf;

/// An error from opening, parsing, or extracting an EGG archive.
#[derive(Debug)]
#[non_exhaustive]
pub enum EggError {
    /// The input does not start with an EGG signature.
    NotEggFile,
    /// A header, block, or structural field is malformed or inconsistent.
    CorruptedFile,
    /// The archive file (or a split volume) could not be opened.
    CantOpenFile(std::io::Error),
    /// A destination file or directory could not be created or written.
    CantOpenDestFile(std::io::Error),
    /// Decompressed data did not match the stored CRC-32.
    InvalidFileCrc {
        /// CRC-32 stored in the archive.
        expected: u32,
        /// CRC-32 computed over decompressed data.
        got: u32,
    },
    /// The entry uses an unrecognized compression method byte.
    UnknownCompressionMethod(u8),
    /// The entry or archive uses an unsupported encryption method byte.
    UnsupportedEncryption(u8),
    /// An encrypted entry was reached without a password.
    PasswordNotSet,
    /// The supplied password failed header verification.
    InvalidPassword,
    /// The WinZip AE-2 HMAC-SHA1 footer did not match the ciphertext.
    AuthenticationFailed,
    /// An entry name would escape the destination directory or target a symlink.
    PathTraversal(String),
    /// Bzip2 decompression failed.
    Bzip2Failed(String),
    /// DEFLATE decompression failed.
    InflateFailed(String),
    /// LZMA decompression failed.
    LzmaFailed(String),
    /// AZO decompression failed.
    AzoFailed(String),
    /// A requested entry name matched no entry in the archive.
    FileNotFound(String),
    /// The entry index is out of range for the archive.
    IndexOutOfBounds {
        /// Requested entry index.
        index: usize,
        /// Number of entries in the archive.
        len: usize,
    },
    /// A single-entry disk extraction API was called on a solid archive.
    SolidArchive,
    /// A split archive was opened from a continuation volume instead of volume 1.
    NotFirstVolume,
    /// A destination file already exists under [`crate::OverwritePolicy::Error`].
    AlreadyExists(PathBuf),
    /// An underlying I/O error.
    Io(std::io::Error),
}

/// Convenience `Result` alias using [`EggError`].
pub type EggResult<T> = Result<T, EggError>;

impl fmt::Display for EggError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEggFile => write!(f, "not an EGG file"),
            Self::CorruptedFile => write!(f, "corrupted file"),
            Self::CantOpenFile(e) => write!(f, "can't open file: {e}"),
            Self::CantOpenDestFile(e) => write!(f, "can't open destination file: {e}"),
            Self::InvalidFileCrc { expected, got } => {
                write!(f, "CRC mismatch: expected {expected:08x}, got {got:08x}")
            }
            Self::UnknownCompressionMethod(m) => {
                write!(f, "unknown compression method: {m}")
            }
            Self::UnsupportedEncryption(m) => {
                write!(f, "unsupported encryption method: {m}")
            }
            Self::PasswordNotSet => write!(f, "password not set"),
            Self::InvalidPassword => write!(f, "invalid password"),
            Self::AuthenticationFailed => write!(f, "authentication failed (HMAC mismatch)"),
            Self::PathTraversal(p) => write!(f, "path traversal: {p}"),
            Self::Bzip2Failed(e) => write!(f, "bzip2 failed: {e}"),
            Self::InflateFailed(e) => write!(f, "inflate failed: {e}"),
            Self::LzmaFailed(e) => write!(f, "LZMA failed: {e}"),
            Self::AzoFailed(e) => write!(f, "AZO failed: {e}"),
            Self::FileNotFound(name) => write!(f, "file not found in archive: {name}"),
            Self::IndexOutOfBounds { index, len } => {
                write!(f, "entry index {index} out of bounds (len {len})")
            }
            Self::SolidArchive => write!(
                f,
                "cannot extract a single entry from a solid archive directly; use extract_all, extract_with, or read_entry"
            ),
            Self::NotFirstVolume => {
                write!(f, "split archive must be opened from the first volume")
            }
            Self::AlreadyExists(p) => write!(f, "destination already exists: {}", p.display()),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl EggError {
    /// True when this ultimately came from writing to a closed pipe, whichever
    /// I/O-carrying variant wrapped it.
    pub fn is_broken_pipe(&self) -> bool {
        matches!(
            self,
            Self::Io(e) | Self::CantOpenFile(e) | Self::CantOpenDestFile(e)
            if e.kind() == std::io::ErrorKind::BrokenPipe
        )
    }
}

impl std::error::Error for EggError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CantOpenFile(e) | Self::CantOpenDestFile(e) | Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for EggError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
