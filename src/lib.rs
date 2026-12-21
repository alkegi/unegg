//! Extractor for the EGG archive format.
//!
//! Opens EGG archives (Store, Deflate, Bzip2, LZMA, and AZO entries, with
//! optional ZipCrypto/AES/LEA encryption, solid and split archives) and
//! extracts them to any [`std::io::Write`] sink, into memory, or safely to
//! disk.
//!
//! # Examples
//!
//! ```no_run
//! use unegg::{EggArchive, ExtractOptions};
//!
//! let mut archive = EggArchive::open_path("sample.egg")?;
//! for i in 0..archive.len() {
//!     if !archive.entries()[i].is_directory() {
//!         let bytes = archive.read_entry(i, None)?;
//!         println!("{}: {} bytes", archive.entries()[i].file_name, bytes.len());
//!     }
//! }
//! archive.extract_all("out", &ExtractOptions::default())?;
//! # Ok::<(), unegg::EggError>(())
//! ```

pub(crate) mod aes_ctr;
pub mod archive;
pub(crate) mod crypto;
pub(crate) mod decompress;
pub(crate) mod encoding;
pub mod error;
pub mod extract;
pub(crate) mod lea;
pub mod volume;

pub use archive::{
    ATTR_DIRECTORY, CompressionMethod, EggArchive, EggBlock, EggFileEntry, EncryptInfo,
    EncryptionMethod, SplitInfo,
};
pub use error::{EggError, EggResult};
pub use extract::{ExtractOptions, OverwritePolicy};
pub use volume::{ArchiveReader, MultiVolumeReader};
