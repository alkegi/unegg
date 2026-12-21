pub mod azo;
pub mod bzip2;
pub mod deflate;
pub mod lzma;
pub mod store;

use std::io::{self, Write};

use crate::error::{EggError, EggResult};

/// Writer wrapper that caps total output at a declared size, turning a
/// decompression bomb (unbounded output from a small input) into an error.
pub struct LimitWriter<W: Write> {
    inner: W,
    remaining: u64,
}

impl<W: Write> LimitWriter<W> {
    pub fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }

    #[cfg(test)]
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn finish(self) -> EggResult<()> {
        if self.remaining != 0 {
            return Err(EggError::CorruptedFile);
        }
        Ok(())
    }
}

impl<W: Write> Write for LimitWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed output exceeds declared uncompressed size",
            ));
        }
        let n = self.inner.write(buf)?;
        self.remaining -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_writer_detects_underflow() {
        let mut sink = Vec::new();
        let mut w = LimitWriter::new(&mut sink, 5);
        w.write_all(b"abc").unwrap();
        assert_eq!(w.remaining(), 2);
        assert!(matches!(w.finish(), Err(EggError::CorruptedFile)));

        let mut sink2 = Vec::new();
        let mut w2 = LimitWriter::new(&mut sink2, 3);
        w2.write_all(b"abc").unwrap();
        assert_eq!(w2.remaining(), 0);
        assert!(w2.finish().is_ok());
    }
}
