use std::io::{Cursor, Read, Write};

use crate::crypto::Decryptor;
use crate::error::{EggError, EggResult};

const MAX_LZMA_MEMLIMIT: u64 = 256 * 1024 * 1024;

fn lzma_memlimit(max_output: u64) -> usize {
    max_output
        .saturating_add(1 << 16)
        .min(MAX_LZMA_MEMLIMIT)
        .min(usize::MAX as u64) as usize
}

pub fn extract_lzma<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    compressed_size: u64,
    max_output: u64,
    mut crypto: Option<&mut dyn Decryptor>,
) -> EggResult<u32> {
    if compressed_size < 9 {
        return Err(EggError::LzmaFailed(
            "block too small for LZMA header".into(),
        ));
    }

    // Read EGG's 9-byte LZMA header
    let mut header = [0u8; 9];
    reader.read_exact(&mut header)?;
    if let Some(ref mut c) = crypto {
        c.decrypt(&mut header);
    }

    // Bytes 0..4: reserved (discard)
    // Bytes 4..9: LZMA properties
    let mut std_header = [0u8; 13];
    std_header[..5].copy_from_slice(&header[4..9]);
    std_header[5..13].copy_from_slice(&u64::MAX.to_le_bytes());

    // Read remaining compressed data, growing from the bytes actually present
    // so a bogus compressed_size can't trigger a huge up-front allocation.
    let data_size = compressed_size - 9;
    let mut compressed_data = Vec::new();
    if (&mut *reader)
        .take(data_size)
        .read_to_end(&mut compressed_data)? as u64
        != data_size
    {
        return Err(EggError::LzmaFailed("truncated LZMA block".into()));
    }
    if let Some(ref mut c) = crypto {
        c.decrypt(&mut compressed_data);
    }

    // Cap lzma-rs's buffer to the declared size with a hard ceiling; its
    // default memlimit is unlimited, so a crafted stream or forged
    // uncompressed_size = u32::MAX could otherwise allocate gigabytes before
    // the caller's LimitWriter sees the first byte.
    let memlimit = lzma_memlimit(max_output);
    let options = lzma_rs::decompress::Options {
        unpacked_size: lzma_rs::decompress::UnpackedSize::ReadFromHeader,
        memlimit: Some(memlimit),
        allow_incomplete: false,
    };

    // Chain the 13-byte standard LZMA header onto the compressed slice without
    // allocating a second full copy of `compressed_data`.
    let mut chained = Cursor::new(std_header).chain(Cursor::new(compressed_data.as_slice()));
    let mut hasher = crc32fast::Hasher::new();
    {
        let mut sink = HashingWriter {
            inner: writer,
            hasher: &mut hasher,
        };
        lzma_rs::lzma_decompress_with_options(&mut chained, &mut sink, &options).map_err(|e| {
            match e {
                lzma_rs::error::Error::IoError(io_err) => EggError::Io(io_err),
                other => EggError::LzmaFailed(other.to_string()),
            }
        })?;
    }

    Ok(hasher.finalize())
}

/// Writer adapter that CRC32-hashes bytes as they pass through to `inner`.
struct HashingWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: &'a mut crc32fast::Hasher,
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memlimit_caps_forged_u32_max() {
        assert_eq!(lzma_memlimit(u32::MAX as u64), 256 * 1024 * 1024);
        assert_eq!(lzma_memlimit(u64::MAX), 256 * 1024 * 1024);
        assert_eq!(lzma_memlimit(1024), 1024 + (1 << 16));
    }
}
