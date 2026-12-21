//! Multi-volume EGG archive reader and unified file/split reader wrapper.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::error::{EggError, EggResult};

const SIG_EGG_HEADER: u32 = 0x41474745;
const SIG_SPLIT_INFO: u32 = 0x24F5A262;
const SIG_END_MARKER: u32 = 0x08E28222;

struct Segment {
    file: File,
    phys_start: u64,
    logical_start: u64,
    data_size: u64,
}

/// Unified seekable reader returned by [`crate::EggArchive::open_path`],
/// transparently wrapping either a single `.egg` file or a multi-volume split.
pub enum ArchiveReader {
    /// Single-volume file reader.
    Single(BufReader<File>),
    /// Multi-volume split archive reader.
    Split(MultiVolumeReader),
}

impl ArchiveReader {
    /// Number of backing volumes (`1` for a single file).
    pub fn volume_count(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Split(mvr) => mvr.volume_count(),
        }
    }

    /// Whether this archive spans multiple split volumes.
    pub fn is_split(&self) -> bool {
        matches!(self, Self::Split(_))
    }
}

impl Read for ArchiveReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Single(r) => r.read(buf),
            Self::Split(r) => r.read(buf),
        }
    }
}

impl Seek for ArchiveReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Single(r) => r.seek(pos),
            Self::Split(r) => r.seek(pos),
        }
    }
}

/// Reader that chains multiple EGG volumes into one contiguous stream.
/// Continuation volume headers are transparently skipped.
pub struct MultiVolumeReader {
    segments: Vec<Segment>,
    current: usize,
    logical_pos: u64,
    total_size: u64,
}

impl MultiVolumeReader {
    /// Open a multi-volume archive starting from the first volume.
    ///
    /// Returns `Ok(None)` if the file is not a split archive, or
    /// `Err(EggError::NotFirstVolume)` if opened on a continuation volume
    /// (`prev_id != 0`).
    pub fn try_open<P: AsRef<Path>>(first_path: P) -> EggResult<Option<Self>> {
        let first_path = first_path.as_ref();
        let mut file = File::open(first_path).map_err(EggError::CantOpenFile)?;
        let file_size = file.metadata().map_err(EggError::Io)?.len();

        let split = read_split_info(&mut file)?;
        let next_id = match split {
            Some((prev, _)) if prev != 0 => return Err(EggError::NotFirstVolume),
            Some((_, next)) if next != 0 => next,
            _ => return Ok(None),
        };

        file.seek(SeekFrom::Start(0)).map_err(EggError::Io)?;

        let mut segments = vec![Segment {
            file,
            phys_start: 0,
            logical_start: 0,
            data_size: file_size,
        }];

        // `Path::parent()` of a bare filename is `Some("")`, not `None`, so
        // treat an empty parent as the current directory.
        let dir = match first_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };

        // Index EGG header IDs in `dir` once (sorted by filename for
        // deterministic resolution) so multi-volume lookup is O(F + V) rather
        // than O(V * F).
        let id_index = index_dir_header_ids(dir)?;

        // Reject cycles (incl. self-loops) and cap the chain length so a crafted
        // volume set can't spin forever, exhausting file descriptors and memory.
        const MAX_VOLUMES: usize = 10_000;
        let mut seen = HashSet::new();
        if let Some(first_id) = quick_header_id(first_path) {
            seen.insert(first_id);
        }
        let mut next = next_id;

        while next != 0 {
            if !seen.insert(next) {
                return Err(EggError::CorruptedFile);
            }
            if segments.len() >= MAX_VOLUMES {
                return Err(EggError::CorruptedFile);
            }
            let vol_path = id_index.get(&next).ok_or_else(|| {
                EggError::CantOpenFile(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("split volume with ID {next:#010x} not found"),
                ))
            })?;
            let mut vol_file = File::open(vol_path).map_err(EggError::CantOpenFile)?;
            let vol_size = vol_file.metadata().map_err(EggError::Io)?.len();

            let data_start = skip_continuation_header(&mut vol_file)?;

            // Read this volume's split info for the next pointer
            vol_file.seek(SeekFrom::Start(0)).map_err(EggError::Io)?;
            let vol_split = read_split_info(&mut vol_file)?;
            next = vol_split.map_or(0, |(_, n)| n);

            let logical_start = segments.last().map_or(0, |s| s.logical_start + s.data_size);
            let data_size = vol_size
                .checked_sub(data_start)
                .ok_or(EggError::CorruptedFile)?;

            segments.push(Segment {
                file: vol_file,
                phys_start: data_start,
                logical_start,
                data_size,
            });
        }

        let total_size = segments.last().map_or(0, |s| s.logical_start + s.data_size);

        Ok(Some(MultiVolumeReader {
            segments,
            current: 0,
            logical_pos: 0,
            total_size,
        }))
    }

    /// Number of volumes chained in this reader.
    pub fn volume_count(&self) -> usize {
        self.segments.len()
    }
}

impl Read for MultiVolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.current >= self.segments.len() {
                return Ok(0);
            }

            let seg = &self.segments[self.current];
            let seg_end = seg.logical_start + seg.data_size;

            if self.logical_pos >= seg_end {
                self.current += 1;
                if self.current >= self.segments.len() {
                    return Ok(0);
                }
                let next_seg = &mut self.segments[self.current];
                next_seg.file.seek(SeekFrom::Start(next_seg.phys_start))?;
                continue;
            }

            let seg = &mut self.segments[self.current];
            // Clamp in u64 before narrowing so a >4 GiB span cannot truncate to 0
            // (a premature EOF) on a 32-bit target.
            let remaining = seg.logical_start + seg.data_size - self.logical_pos;
            let to_read = remaining.min(buf.len() as u64) as usize;
            let n = seg.file.read(&mut buf[..to_read])?;
            self.logical_pos += n as u64;
            return Ok(n);
        }
    }
}

impl Seek for MultiVolumeReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(delta) => {
                self.logical_pos.checked_add_signed(delta).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "seek overflow or before start")
                })?
            }
            SeekFrom::End(delta) => self.total_size.checked_add_signed(delta).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "seek overflow or before start")
            })?,
        };
        self.logical_pos = target;

        let idx = self
            .segments
            .iter()
            .position(|s| target < s.logical_start + s.data_size)
            .unwrap_or(self.segments.len().saturating_sub(1));

        self.current = idx;
        let seg = &mut self.segments[idx];
        let offset_in_seg = target.saturating_sub(seg.logical_start);
        let phys_target = seg
            .phys_start
            .checked_add(offset_in_seg)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?;
        seg.file.seek(SeekFrom::Start(phys_target))?;

        Ok(self.logical_pos)
    }
}

/// Read header_id from an EGG file (first 10 bytes).
fn quick_header_id(path: &Path) -> Option<u32> {
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 10];
    file.read_exact(&mut buf).ok()?;
    let sig = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if sig != SIG_EGG_HEADER {
        return None;
    }
    Some(u32::from_le_bytes(buf[6..10].try_into().ok()?))
}

/// Index all EGG files in `dir` by their 4-byte `header_id`, sorted by path
/// so duplicate copies resolve deterministically.
fn index_dir_header_ids(dir: &Path) -> EggResult<HashMap<u32, PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(EggError::Io)? {
        let entry = entry.map_err(EggError::Io)?;
        let path = entry.path();
        if path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();

    let mut map = HashMap::new();
    for path in paths {
        if let Some(id) = quick_header_id(&path) {
            map.entry(id).or_insert(path);
        }
    }
    Ok(map)
}

/// Read split info (prev_id, next_id) from an EGG file's prefix section.
fn read_split_info(file: &mut File) -> EggResult<Option<(u32, u32)>> {
    file.seek(SeekFrom::Start(0)).map_err(EggError::Io)?;
    let mut sig = [0u8; 4];
    if file.read_exact(&mut sig).is_err() || u32::from_le_bytes(sig) != SIG_EGG_HEADER {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(14)).map_err(EggError::Io)?;

    loop {
        let sig = read_u32_raw(file)?;

        if sig == SIG_END_MARKER {
            return Ok(None);
        }

        let (_, size) = read_extra_field_raw(file)?;

        if sig == SIG_SPLIT_INFO {
            if size < 8 {
                return Err(EggError::CorruptedFile);
            }
            let prev_id = read_u32_raw(file)?;
            let next_id = read_u32_raw(file)?;
            return Ok(Some((prev_id, next_id)));
        }

        file.seek(SeekFrom::Current(size as i64))
            .map_err(EggError::Io)?;
    }
}

/// Skip past a continuation volume's EGG Header + prefix section.
/// Returns the byte offset where the data stream continues.
fn skip_continuation_header(file: &mut File) -> EggResult<u64> {
    file.seek(SeekFrom::Start(0)).map_err(EggError::Io)?;

    let sig = read_u32_raw(file)?;
    if sig != SIG_EGG_HEADER {
        return Err(EggError::NotEggFile);
    }
    // Skip version(2) + header_id(4) + reserved(4) = 10 bytes
    file.seek(SeekFrom::Current(10)).map_err(EggError::Io)?;

    // Parse prefix section until End Marker
    loop {
        let sig = read_u32_raw(file)?;
        if sig == SIG_END_MARKER {
            break;
        }
        let (_, size) = read_extra_field_raw(file)?;
        file.seek(SeekFrom::Current(size as i64))
            .map_err(EggError::Io)?;
    }

    file.stream_position().map_err(EggError::Io)
}

fn read_u32_raw(r: &mut impl Read) -> EggResult<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf).map_err(EggError::Io)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_extra_field_raw(r: &mut (impl Read + Seek)) -> EggResult<(u8, u32)> {
    let mut flags = [0u8; 1];
    r.read_exact(&mut flags).map_err(EggError::Io)?;
    let size = if flags[0] & 0x01 != 0 {
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf).map_err(EggError::Io)?;
        u32::from_le_bytes(buf)
    } else {
        let mut buf = [0u8; 2];
        r.read_exact(&mut buf).map_err(EggError::Io)?;
        u16::from_le_bytes(buf) as u32
    };
    Ok((flags[0], size))
}
