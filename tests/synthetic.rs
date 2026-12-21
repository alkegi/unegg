//! Tests against minimal EGG archives synthesized in memory.

use std::io::{Cursor, Write};

use unegg::{EggArchive, EggError, ExtractOptions, OverwritePolicy};

struct TestZipCrypto {
    keys: [u32; 3],
}

impl TestZipCrypto {
    fn new(password: &[u8]) -> Self {
        let mut zc = Self {
            keys: [0x1234_5678, 0x2345_6789, 0x3456_7890],
        };
        for &b in password {
            zc.update_keys(b);
        }
        zc
    }

    fn crc32_byte(crc: u32, b: u8) -> u32 {
        let mut c = crc ^ (b as u32);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
        c
    }

    fn update_keys(&mut self, c: u8) {
        self.keys[0] = Self::crc32_byte(self.keys[0], c);
        self.keys[1] = self.keys[1].wrapping_add(self.keys[0] & 0xFF);
        self.keys[1] = self.keys[1].wrapping_mul(134_775_813).wrapping_add(1);
        self.keys[2] = Self::crc32_byte(self.keys[2], (self.keys[1] >> 24) as u8);
    }

    fn decrypt_byte(&self) -> u8 {
        let temp = self.keys[2] | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    fn encrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            let plain = *b;
            *b = plain ^ self.decrypt_byte();
            self.update_keys(plain);
        }
    }
}

fn write_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}

fn write_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

const SIG_EGG_HEADER: u32 = 0x41474745;
const SIG_FILE_HEADER: u32 = 0x0A8590E3;
const SIG_FILENAME: u32 = 0x0A8591AC;
const SIG_WINDOWS_FILE_INFO: u32 = 0x2C86950B;
const SIG_ENCRYPT_INFO: u32 = 0x08D1470F;
const SIG_BLOCK_HEADER: u32 = 0x02B50C13;
const SIG_END_MARKER: u32 = 0x08E28222;

fn egg_header(buf: &mut Vec<u8>, header_id: u32) {
    write_u32(buf, SIG_EGG_HEADER);
    write_u16(buf, 0x0100);
    write_u32(buf, header_id);
    write_u32(buf, 0);
}

fn end_marker(buf: &mut Vec<u8>) {
    write_u32(buf, SIG_END_MARKER);
}

fn file_header(buf: &mut Vec<u8>, file_id: u32, uncompressed_size: u64) {
    write_u32(buf, SIG_FILE_HEADER);
    write_u32(buf, file_id);
    write_u64(buf, uncompressed_size);
}

fn filename_subheader(buf: &mut Vec<u8>, name: &[u8]) {
    write_u32(buf, SIG_FILENAME);
    write_u8(buf, 0x00);
    write_u16(buf, name.len() as u16);
    buf.extend_from_slice(name);
}

fn windows_file_info(buf: &mut Vec<u8>, filetime: u64, attr: u8) {
    write_u32(buf, SIG_WINDOWS_FILE_INFO);
    write_u8(buf, 0x00);
    write_u16(buf, 9);
    write_u64(buf, filetime);
    write_u8(buf, attr);
}

fn encrypt_info_subheader(buf: &mut Vec<u8>, method: u8, data: &[u8]) {
    write_u32(buf, SIG_ENCRYPT_INFO);
    write_u8(buf, 0x00);
    write_u16(buf, (1 + data.len()) as u16);
    write_u8(buf, method);
    buf.extend_from_slice(data);
}

fn block_header(
    buf: &mut Vec<u8>,
    method: u8,
    uncompressed_size: u32,
    compressed_data: &[u8],
    crc: u32,
) {
    write_u32(buf, SIG_BLOCK_HEADER);
    write_u8(buf, method);
    write_u8(buf, 0);
    write_u32(buf, uncompressed_size);
    write_u32(buf, compressed_data.len() as u32);
    write_u32(buf, crc);
    end_marker(buf);
    buf.extend_from_slice(compressed_data);
}

fn compute_crc32(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

fn make_store_egg(filename: &str, content: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let crc = compute_crc32(content);
    egg_header(&mut buf, 0x12345678);
    end_marker(&mut buf);
    file_header(&mut buf, 0, content.len() as u64);
    filename_subheader(&mut buf, filename.as_bytes());
    windows_file_info(&mut buf, 132525744000000000, 0);
    end_marker(&mut buf);
    block_header(&mut buf, 0, content.len() as u32, content, crc);
    end_marker(&mut buf);
    buf
}

fn make_deflate_egg(filename: &str, content: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut buf = Vec::new();
    let crc = compute_crc32(content);
    egg_header(&mut buf, 0x12345679);
    end_marker(&mut buf);
    file_header(&mut buf, 0, content.len() as u64);
    filename_subheader(&mut buf, filename.as_bytes());
    end_marker(&mut buf);
    block_header(&mut buf, 1, content.len() as u32, &compressed, crc);
    end_marker(&mut buf);
    buf
}

fn make_bzip2_egg(filename: &str, content: &[u8]) -> Vec<u8> {
    use bzip2::Compression;
    use bzip2::write::BzEncoder;

    let mut encoder = BzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut buf = Vec::new();
    let crc = compute_crc32(content);
    egg_header(&mut buf, 0x1234567A);
    end_marker(&mut buf);
    file_header(&mut buf, 0, content.len() as u64);
    filename_subheader(&mut buf, filename.as_bytes());
    end_marker(&mut buf);
    block_header(&mut buf, 2, content.len() as u32, &compressed, crc);
    end_marker(&mut buf);
    buf
}

fn make_directory_egg() -> Vec<u8> {
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x1234567B);
    end_marker(&mut buf);

    file_header(&mut buf, 0, 0);
    filename_subheader(&mut buf, b"testdir/");
    windows_file_info(&mut buf, 132525744000000000, 0x80);
    end_marker(&mut buf);

    let content = b"file in directory";
    let crc = compute_crc32(content);
    file_header(&mut buf, 1, content.len() as u64);
    filename_subheader(&mut buf, b"testdir/inner.txt");
    end_marker(&mut buf);
    block_header(&mut buf, 0, content.len() as u32, content, crc);

    end_marker(&mut buf);
    buf
}

fn make_multiblock_egg() -> Vec<u8> {
    let mut buf = Vec::new();
    let part1 = b"Hello, ";
    let part2 = b"world!";
    let total_size = part1.len() + part2.len();

    egg_header(&mut buf, 0x1234567C);
    end_marker(&mut buf);
    file_header(&mut buf, 0, total_size as u64);
    filename_subheader(&mut buf, b"multiblock.txt");
    end_marker(&mut buf);
    block_header(&mut buf, 0, part1.len() as u32, part1, compute_crc32(part1));
    block_header(&mut buf, 0, part2.len() as u32, part2, compute_crc32(part2));
    end_marker(&mut buf);
    buf
}

fn zipcrypto_encrypt(zc: &mut TestZipCrypto, data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    zc.encrypt(&mut out);
    out
}

fn make_zipcrypto_store_egg(filename: &str, content: &[u8], password: &str) -> Vec<u8> {
    let crc = compute_crc32(content);
    let mut zc = TestZipCrypto::new(password.as_bytes());

    // Build verify header: 11 filler bytes + CRC check byte
    let mut verify_plain = [0u8; 12];
    for (i, b) in verify_plain.iter_mut().enumerate().take(11) {
        *b = (i as u8).wrapping_mul(37).wrapping_add(42);
    }
    verify_plain[11] = (crc >> 24) as u8;

    let enc_verify = zipcrypto_encrypt(&mut zc, &verify_plain);
    let enc_data = zipcrypto_encrypt(&mut zc, content);

    // Encrypt info: 12 bytes verify + 4 bytes CRC
    let mut ei_data = Vec::new();
    ei_data.extend_from_slice(&enc_verify);
    ei_data.extend_from_slice(&crc.to_le_bytes());

    let mut buf = Vec::new();
    egg_header(&mut buf, 0x1234567D);
    end_marker(&mut buf);
    file_header(&mut buf, 0, content.len() as u64);
    filename_subheader(&mut buf, filename.as_bytes());
    encrypt_info_subheader(&mut buf, 0, &ei_data);
    end_marker(&mut buf);
    block_header(&mut buf, 0, content.len() as u32, &enc_data, crc);
    end_marker(&mut buf);
    buf
}

const SIG_SPLIT_INFO: u32 = 0x24F5A262;
const SIG_SOLID_INFO: u32 = 0x24E5A060;

fn split_info(buf: &mut Vec<u8>, prev_id: u32, next_id: u32) {
    write_u32(buf, SIG_SPLIT_INFO);
    write_u8(buf, 0x00); // flags
    write_u16(buf, 8); // size = 8 bytes (prev_id + next_id)
    write_u32(buf, prev_id);
    write_u32(buf, next_id);
}

fn solid_info(buf: &mut Vec<u8>) {
    write_u32(buf, SIG_SOLID_INFO);
    write_u8(buf, 0x00); // flags
    write_u16(buf, 0); // size = 0
}

/// Build a solid archive with two Store-compressed files.
/// The compressed data is laid out as one continuous stream:
/// [file1_content][file2_content] -- each block maps to one file.
fn make_solid_store_egg(name1: &str, content1: &[u8], name2: &str, content2: &[u8]) -> Vec<u8> {
    let crc1 = compute_crc32(content1);
    let crc2 = compute_crc32(content2);

    let mut buf = Vec::new();
    egg_header(&mut buf, 0x1234567E);
    solid_info(&mut buf);
    end_marker(&mut buf);

    // File 1
    file_header(&mut buf, 0, content1.len() as u64);
    filename_subheader(&mut buf, name1.as_bytes());
    end_marker(&mut buf);
    block_header(&mut buf, 0, content1.len() as u32, content1, crc1);

    // File 2
    file_header(&mut buf, 1, content2.len() as u64);
    filename_subheader(&mut buf, name2.as_bytes());
    end_marker(&mut buf);
    block_header(&mut buf, 0, content2.len() as u32, content2, crc2);

    end_marker(&mut buf);
    buf
}

/// Build a solid archive with two Deflate-compressed files.
/// The files are compressed together as one continuous deflate stream,
/// then split across two blocks.
fn make_solid_deflate_egg(name1: &str, content1: &[u8], name2: &str, content2: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    // Compress both files as one stream
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content1).unwrap();
    encoder.write_all(content2).unwrap();
    let all_compressed = encoder.finish().unwrap();

    let crc1 = compute_crc32(content1);
    let crc2 = compute_crc32(content2);

    // Split compressed data roughly in half for two blocks.
    // In a real solid archive, the split point is arbitrary --
    // it doesn't need to align with uncompressed boundaries.
    // We put ALL compressed data in block 1 and an empty block 2.
    // This is valid: block 2 has 0 compressed bytes but produces output
    // from the decompressor's buffered state... Actually no.
    //
    // Simpler: put all compressed data in block 1's compressed_size.
    // Block 1 covers file 1's uncompressed output.
    // Block 2 has 0 compressed bytes and covers file 2's uncompressed output.
    //
    // Wait -- that won't work because the decompressor needs the data.
    // Let's just put ALL compressed data into block 1 and make block 2 empty.
    // The decompress_solid function concatenates all block data and
    // decompresses at once, so it works.

    let mut buf = Vec::new();
    egg_header(&mut buf, 0x1234567F);
    solid_info(&mut buf);
    end_marker(&mut buf);

    // File 1 -- block carries all compressed data
    file_header(&mut buf, 0, content1.len() as u64);
    filename_subheader(&mut buf, name1.as_bytes());
    end_marker(&mut buf);
    block_header(&mut buf, 1, content1.len() as u32, &all_compressed, crc1);

    // File 2 -- block has 0 compressed bytes
    file_header(&mut buf, 1, content2.len() as u64);
    filename_subheader(&mut buf, name2.as_bytes());
    end_marker(&mut buf);
    block_header(&mut buf, 1, content2.len() as u32, &[], crc2);

    end_marker(&mut buf);
    buf
}

// ============ Tests ============

#[test]
fn test_store_roundtrip() {
    let content = b"Hello, EGG world!\n";
    let egg_data = make_store_egg("hello.txt", content);

    let cursor = Cursor::new(egg_data);
    let mut archive = unegg::archive::EggArchive::open(cursor).unwrap();

    assert_eq!(archive.entries.len(), 1);
    assert_eq!(archive.entries[0].file_name, "hello.txt");
    assert_eq!(archive.entries[0].uncompressed_size, content.len() as u64);
    assert_eq!(archive.entries[0].blocks.len(), 1);
    assert_eq!(
        archive.entries[0].blocks[0].compression_method,
        unegg::archive::CompressionMethod::Store
    );

    let output = archive.read_entry(0, None).unwrap();
    assert_eq!(&output, content);
}

#[test]
fn test_deflate_roundtrip() {
    let content = b"The quick brown fox jumps over the lazy dog. Repeated text for compression. The quick brown fox jumps over the lazy dog.";
    let egg_data = make_deflate_egg("deflate.txt", content);

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();
    assert_eq!(archive.entries.len(), 1);

    let output = archive.read_entry(0, None).unwrap();
    assert_eq!(&output, &content[..]);
}

#[test]
fn test_bzip2_roundtrip() {
    let content = b"Bzip2 compressed content for testing. AAABBBCCCDDD repeated many times. Bzip2 compressed content.";
    let egg_data = make_bzip2_egg("bzip2.txt", content);

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();
    assert_eq!(archive.entries.len(), 1);

    let output = archive.read_entry(0, None).unwrap();
    assert_eq!(&output, &content[..]);
}

#[test]
fn test_directory_entry() {
    let egg_data = make_directory_egg();
    let cursor = Cursor::new(egg_data);
    let archive = unegg::archive::EggArchive::open(cursor).unwrap();

    assert_eq!(archive.entries.len(), 2);
    assert!(archive.entries[0].is_directory());
    assert_eq!(archive.entries[0].file_name, "testdir/");
    assert!(!archive.entries[1].is_directory());
    assert_eq!(archive.entries[1].file_name, "testdir/inner.txt");
}

#[test]
fn test_multiblock() {
    let egg_data = make_multiblock_egg();
    let cursor = Cursor::new(egg_data);
    let archive = unegg::archive::EggArchive::open(cursor).unwrap();

    assert_eq!(archive.entries.len(), 1);
    assert_eq!(archive.entries[0].blocks.len(), 2);
    assert_eq!(archive.entries[0].uncompressed_size, 13);
}

#[test]
fn test_not_egg_file() {
    let data = b"not an egg file";
    let cursor = Cursor::new(data.to_vec());
    let result = unegg::archive::EggArchive::open(cursor);
    assert!(result.is_err());
}

#[test]
fn test_extract_multiblock_via_api() {
    let egg_data = make_multiblock_egg();
    let cursor = Cursor::new(egg_data);
    let mut archive = unegg::archive::EggArchive::open(cursor).unwrap();

    let tmpdir = std::env::temp_dir().join("unegg_test_multiblock");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    archive
        .extract_all(&tmpdir, &ExtractOptions::default())
        .unwrap();

    let content = std::fs::read_to_string(tmpdir.join("multiblock.txt")).unwrap();
    assert_eq!(content, "Hello, world!");
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_zipcrypto_store_roundtrip() {
    let password = "testpass";
    let content = b"Secret encrypted content!";
    let egg_data = make_zipcrypto_store_egg("secret.txt", content, password);

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();

    assert_eq!(archive.entries.len(), 1);
    assert!(archive.entries[0].encrypt_info.is_some());

    let tmpdir = std::env::temp_dir().join("unegg_test_zipcrypto");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    archive
        .extract_all(&tmpdir, &ExtractOptions::new().password(Some(password)))
        .unwrap();

    let extracted = std::fs::read(tmpdir.join("secret.txt")).unwrap();
    assert_eq!(&extracted, content);
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_zipcrypto_wrong_password() {
    let content = b"Secret encrypted content!";
    let egg_data = make_zipcrypto_store_egg("secret.txt", content, "correctpass");

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();

    let tmpdir = std::env::temp_dir().join("unegg_test_wrongpwd");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    let result = archive.extract_all(&tmpdir, &ExtractOptions::new().password(Some("wrongpass")));
    assert!(result.is_err());
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_zipcrypto_no_password() {
    let content = b"Secret encrypted content!";
    let egg_data = make_zipcrypto_store_egg("secret.txt", content, "testpass");

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();

    let tmpdir = std::env::temp_dir().join("unegg_test_nopwd");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    let result = archive.extract_all(&tmpdir, &ExtractOptions::default());
    assert!(result.is_err());
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_solid_store() {
    let content1 = b"First file content";
    let content2 = b"Second file content";
    let egg_data = make_solid_store_egg("one.txt", content1, "two.txt", content2);

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();

    assert!(archive.is_solid);
    assert_eq!(archive.entries.len(), 2);

    let tmpdir = std::env::temp_dir().join("unegg_test_solid_store");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    archive
        .extract_all(&tmpdir, &ExtractOptions::default())
        .unwrap();

    assert_eq!(std::fs::read(tmpdir.join("one.txt")).unwrap(), content1);
    assert_eq!(std::fs::read(tmpdir.join("two.txt")).unwrap(), content2);
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_solid_deflate() {
    let content1 = b"Solid deflate file one with repeated text repeated text repeated text";
    let content2 = b"Solid deflate file two with different content for testing";
    let egg_data = make_solid_deflate_egg("alpha.txt", content1, "beta.txt", content2);

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();

    assert!(archive.is_solid);
    assert_eq!(archive.entries.len(), 2);

    let tmpdir = std::env::temp_dir().join("unegg_test_solid_deflate");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    archive
        .extract_all(&tmpdir, &ExtractOptions::default())
        .unwrap();

    assert_eq!(std::fs::read(tmpdir.join("alpha.txt")).unwrap(), content1);
    assert_eq!(std::fs::read(tmpdir.join("beta.txt")).unwrap(), content2);
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_solid_extract_filter() {
    let content1 = b"First file";
    let content2 = b"Second file";
    let egg_data = make_solid_store_egg("keep.txt", content1, "skip.txt", content2);

    let cursor = Cursor::new(egg_data);
    let mut archive = EggArchive::open(cursor).unwrap();

    let tmpdir = std::env::temp_dir().join("unegg_test_solid_filter");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    let files = vec!["keep.txt".to_string()];
    let count = archive
        .extract_files(&tmpdir, &files, &ExtractOptions::default())
        .unwrap();
    assert_eq!(count, 1);

    assert_eq!(std::fs::read(tmpdir.join("keep.txt")).unwrap(), content1);
    assert!(!tmpdir.join("skip.txt").exists());
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_multivolume_store() {
    // Create a 2-volume split archive:
    // Volume 1 (header_id=0xAAAA0001): contains file1, split_info points to volume 2
    // Volume 2 (header_id=0xBBBB0002): continuation, contains file2

    let content1 = b"Content of file one";
    let content2 = b"Content of file two";
    let crc1 = compute_crc32(content1);
    let crc2 = compute_crc32(content2);

    let vol1_id: u32 = 0xAAAA0001;
    let vol2_id: u32 = 0xBBBB0002;

    // Volume 1: first volume with one file
    let mut vol1 = Vec::new();
    egg_header(&mut vol1, vol1_id);
    split_info(&mut vol1, 0, vol2_id); // prev=0 (first), next=vol2
    end_marker(&mut vol1);
    file_header(&mut vol1, 0, content1.len() as u64);
    filename_subheader(&mut vol1, b"file1.txt");
    end_marker(&mut vol1);
    block_header(&mut vol1, 0, content1.len() as u32, content1, crc1);
    end_marker(&mut vol1);

    // Volume 2: continuation with one file
    let mut vol2 = Vec::new();
    egg_header(&mut vol2, vol2_id);
    split_info(&mut vol2, vol1_id, 0); // prev=vol1, next=0 (last)
    end_marker(&mut vol2);
    file_header(&mut vol2, 1, content2.len() as u64);
    filename_subheader(&mut vol2, b"file2.txt");
    end_marker(&mut vol2);
    block_header(&mut vol2, 0, content2.len() as u32, content2, crc2);
    end_marker(&mut vol2);

    // Write volumes to temp directory
    let tmpdir = std::env::temp_dir().join("unegg_test_multivolume");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    let vol1_path = tmpdir.join("archive.egg");
    let vol2_path = tmpdir.join("archive.eg1");
    std::fs::write(&vol1_path, &vol1).unwrap();
    std::fs::write(&vol2_path, &vol2).unwrap();

    // Open via MultiVolumeReader
    let mvr = unegg::volume::MultiVolumeReader::try_open(&vol1_path)
        .unwrap()
        .expect("should detect split archive");
    assert_eq!(mvr.volume_count(), 2);

    let mut archive = unegg::archive::EggArchive::open(mvr).unwrap();
    assert_eq!(archive.entries.len(), 2);
    assert_eq!(archive.entries[0].file_name, "file1.txt");
    assert_eq!(archive.entries[1].file_name, "file2.txt");

    // Extract
    let out_dir = tmpdir.join("output");
    std::fs::create_dir_all(&out_dir).unwrap();
    archive
        .extract_all(&out_dir, &ExtractOptions::default())
        .unwrap();

    assert_eq!(std::fs::read(out_dir.join("file1.txt")).unwrap(), content1);
    assert_eq!(std::fs::read(out_dir.join("file2.txt")).unwrap(), content2);

    // Opening via EggArchive::open_path auto-discovers split volumes.
    let mut auto = EggArchive::open_path(&vol1_path).unwrap();
    assert_eq!(auto.volume_count(), 2);
    assert_eq!(auto.read_entry(1, None).unwrap(), content2);

    // Opening continuation volume directly returns NotFirstVolume.
    let err = EggArchive::open_path(&vol2_path).err().unwrap();
    assert!(matches!(err, EggError::NotFirstVolume));

    // Seek overflow and before-start checks on MultiVolumeReader.
    use std::io::{Seek, SeekFrom};
    let mut mvr_seek = unegg::volume::MultiVolumeReader::try_open(&vol1_path)
        .unwrap()
        .unwrap();
    assert!(mvr_seek.seek(SeekFrom::Current(-1)).is_err());
    assert!(mvr_seek.seek(SeekFrom::End(i64::MIN)).is_err());
    assert!(mvr_seek.seek(SeekFrom::Start(u64::MAX)).is_err());

    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_solid_empty_blocks_pipe_mode_rejected() {
    // Solid archive claiming nonzero file size but missing all block headers.
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345680);
    solid_info(&mut buf);
    end_marker(&mut buf);
    file_header(&mut buf, 0, 42);
    filename_subheader(&mut buf, b"missing_blocks.txt");
    end_marker(&mut buf);
    end_marker(&mut buf);

    let mut archive = EggArchive::open(Cursor::new(buf)).unwrap();
    let mut out = Vec::new();
    let res = unegg::extract::pipe_entries(&mut archive, None, None, &mut out);
    assert!(matches!(res, Err(EggError::CorruptedFile)));
}

#[test]
fn test_global_encrypt_rejected() {
    const SIG_GLOBAL_ENCRYPT: u32 = 0x08D144A8;

    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345681);
    write_u32(&mut buf, SIG_GLOBAL_ENCRYPT);
    write_u8(&mut buf, 0x00);
    write_u16(&mut buf, 1);
    write_u8(&mut buf, 2); // AES-256 method byte
    end_marker(&mut buf);
    end_marker(&mut buf);

    let res = unegg::archive::EggArchive::open(Cursor::new(buf));
    assert!(matches!(
        res,
        Err(unegg::error::EggError::UnsupportedEncryption(2))
    ));

    // Zero-sized global encrypt sub-header -> CorruptedFile.
    let mut buf_zero = Vec::new();
    egg_header(&mut buf_zero, 0x12345682);
    write_u32(&mut buf_zero, SIG_GLOBAL_ENCRYPT);
    write_u8(&mut buf_zero, 0x00);
    write_u16(&mut buf_zero, 0);
    end_marker(&mut buf_zero);

    let res_zero = unegg::archive::EggArchive::open(Cursor::new(buf_zero));
    assert!(matches!(
        res_zero,
        Err(unegg::error::EggError::CorruptedFile)
    ));
}

#[test]
fn test_split_info_short_size_rejected() {
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345683);
    write_u32(&mut buf, SIG_SPLIT_INFO);
    write_u8(&mut buf, 0x00);
    write_u16(&mut buf, 4); // < 8 bytes
    write_u32(&mut buf, 0);
    end_marker(&mut buf);
    end_marker(&mut buf);

    assert!(matches!(
        unegg::archive::EggArchive::open(Cursor::new(&buf)),
        Err(unegg::error::EggError::CorruptedFile)
    ));

    let tmpdir = std::env::temp_dir().join("unegg_test_split_short");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();
    let path = tmpdir.join("short.egg");
    std::fs::write(&path, &buf).unwrap();

    assert!(matches!(
        unegg::volume::MultiVolumeReader::try_open(&path),
        Err(unegg::error::EggError::CorruptedFile)
    ));
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_negative_posix_mtime() {
    const SIG_POSIX_FILE_INFO: u32 = 0x1EE922E5;

    let content = b"pre-1970";
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345684);
    end_marker(&mut buf);
    file_header(&mut buf, 0, content.len() as u64);
    filename_subheader(&mut buf, b"old.txt");
    write_u32(&mut buf, SIG_POSIX_FILE_INFO);
    write_u8(&mut buf, 0x00);
    write_u16(&mut buf, 20);
    write_u32(&mut buf, 0o100644); // mode
    write_u32(&mut buf, 1000); // uid
    write_u32(&mut buf, 1000); // gid
    buf.extend_from_slice(&(-86400i64).to_le_bytes()); // 1969-12-31 00:00:00 UTC
    end_marker(&mut buf);
    block_header(
        &mut buf,
        0,
        content.len() as u32,
        content,
        compute_crc32(content),
    );
    end_marker(&mut buf);

    let mut archive = unegg::archive::EggArchive::open(Cursor::new(buf)).unwrap();
    assert_eq!(archive.entries[0].file_time, Some(116_443_872_000_000_000));

    let tmpdir = std::env::temp_dir().join("unegg_test_neg_mtime");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();
    archive
        .extract_all(&tmpdir, &ExtractOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(tmpdir.join("old.txt")).unwrap(), content);
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_limit_writer_underflow_rejected_on_extract() {
    // Store block declares uncompressed_size = 100 but only has 5 bytes with
    // matching CRC for those 5 bytes.
    let content = b"short";
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345685);
    end_marker(&mut buf);
    file_header(&mut buf, 0, 100);
    filename_subheader(&mut buf, b"short.txt");
    end_marker(&mut buf);
    block_header(&mut buf, 0, 100, content, compute_crc32(content));
    end_marker(&mut buf);

    let mut archive = EggArchive::open(Cursor::new(buf)).unwrap();
    let tmpdir = std::env::temp_dir().join("unegg_test_underflow");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    let res = archive.extract_all(&tmpdir, &ExtractOptions::default());
    assert!(matches!(res, Err(EggError::CorruptedFile)));
    assert!(!tmpdir.join("short.txt").exists());
    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_truncated_deflate_and_bzip2_blocks_rejected() {
    use bzip2::write::BzEncoder;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    let payload = b"0123456789abcdef0123456789abcdef";

    let mut d_enc = DeflateEncoder::new(Vec::new(), Compression::default());
    d_enc.write_all(payload).unwrap();
    let d_full = d_enc.finish().unwrap();
    let d_trunc = &d_full[..d_full.len() - 2];

    let mut buf_d = Vec::new();
    egg_header(&mut buf_d, 0x12345686);
    end_marker(&mut buf_d);
    file_header(&mut buf_d, 0, payload.len() as u64);
    filename_subheader(&mut buf_d, b"trunc_deflate.bin");
    end_marker(&mut buf_d);
    block_header(
        &mut buf_d,
        1,
        payload.len() as u32,
        d_trunc,
        compute_crc32(payload),
    );
    end_marker(&mut buf_d);

    let tmpdir = std::env::temp_dir().join("unegg_test_trunc_streams");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    let mut arch_d = EggArchive::open(Cursor::new(buf_d)).unwrap();
    let res_d = arch_d.extract_all(&tmpdir, &ExtractOptions::default());
    assert!(matches!(res_d, Err(EggError::InflateFailed(_))));

    let mut b_enc = BzEncoder::new(Vec::new(), bzip2::Compression::default());
    b_enc.write_all(payload).unwrap();
    let b_full = b_enc.finish().unwrap();
    let b_trunc = &b_full[..b_full.len() - 4];

    let mut buf_b = Vec::new();
    egg_header(&mut buf_b, 0x12345687);
    end_marker(&mut buf_b);
    file_header(&mut buf_b, 0, payload.len() as u64);
    filename_subheader(&mut buf_b, b"trunc_bzip2.bin");
    end_marker(&mut buf_b);
    block_header(
        &mut buf_b,
        2,
        payload.len() as u32,
        b_trunc,
        compute_crc32(payload),
    );
    end_marker(&mut buf_b);

    let mut arch_b = EggArchive::open(Cursor::new(buf_b)).unwrap();
    let res_b = arch_b.extract_all(&tmpdir, &ExtractOptions::default());
    assert!(matches!(res_b, Err(EggError::Bzip2Failed(_))));

    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[cfg(unix)]
#[test]
fn test_symlink_parent_and_target_refused() {
    use std::os::unix::fs::symlink;

    let tmpdir = std::env::temp_dir().join("unegg_test_symlinks");
    let _ = std::fs::remove_dir_all(&tmpdir);
    let outside = tmpdir.join("outside");
    let dest = tmpdir.join("dest");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&dest).unwrap();

    // 1. Symlink parent directory escaping dest_dir (non-solid).
    symlink(&outside, dest.join("escape")).unwrap();
    let egg_escape = make_store_egg("escape/nested/pwn.txt", b"owned");
    let mut arch = EggArchive::open(Cursor::new(egg_escape)).unwrap();
    let res = arch.extract_all(&dest, &ExtractOptions::default());
    assert!(matches!(res, Err(EggError::PathTraversal(_))));
    assert!(!outside.join("nested").exists());

    // 2. Symlink parent directory escaping dest_dir (solid).
    let egg_solid_escape = make_solid_store_egg("escape/pwn.txt", b"owned", "ok.txt", b"fine");
    let mut arch_s = EggArchive::open(Cursor::new(egg_solid_escape)).unwrap();
    let res_s = arch_s.extract_all(&dest, &ExtractOptions::default());
    assert!(matches!(res_s, Err(EggError::PathTraversal(_))));
    assert!(!outside.join("pwn.txt").exists());

    // 3. Pre-existing symlink at target file path (non-solid & solid).
    let victim = outside.join("victim.txt");
    std::fs::write(&victim, b"original").unwrap();
    symlink(&victim, dest.join("linkfile.txt")).unwrap();

    let egg_file_link = make_store_egg("linkfile.txt", b"overwritten");
    let mut arch_fl = EggArchive::open(Cursor::new(egg_file_link)).unwrap();
    assert!(
        arch_fl
            .extract_all(&dest, &ExtractOptions::default())
            .is_err()
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"original");

    let egg_solid_file_link = make_solid_store_egg("linkfile.txt", b"overwritten", "b.txt", b"b");
    let mut arch_sfl = EggArchive::open(Cursor::new(egg_solid_file_link)).unwrap();
    assert!(
        arch_sfl
            .extract_all(&dest, &ExtractOptions::default())
            .is_err()
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"original");

    // 4. Pre-existing symlink at target directory path.
    let outside_dir = outside.join("target_dir");
    std::fs::create_dir_all(&outside_dir).unwrap();
    symlink(&outside_dir, dest.join("dirlink")).unwrap();

    let mut buf_dir = Vec::new();
    egg_header(&mut buf_dir, 0x12345688);
    end_marker(&mut buf_dir);
    file_header(&mut buf_dir, 0, 0);
    filename_subheader(&mut buf_dir, b"dirlink/");
    windows_file_info(&mut buf_dir, 132525744000000000, 0x80);
    end_marker(&mut buf_dir);
    end_marker(&mut buf_dir);

    let mut arch_dl = EggArchive::open(Cursor::new(buf_dir)).unwrap();
    assert!(
        arch_dl
            .extract_all(&dest, &ExtractOptions::default())
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_non_directory_trailing_slash_or_dot_rejected() {
    let tmpdir = std::env::temp_dir().join("unegg_test_nondir_trailing");
    let _ = std::fs::remove_dir_all(&tmpdir);
    std::fs::create_dir_all(&tmpdir).unwrap();

    for bad_name in ["dir/", "a/."] {
        let egg = make_store_egg(bad_name, b"data");
        let mut arch = EggArchive::open(Cursor::new(egg)).unwrap();
        let res = arch.extract_all(&tmpdir, &ExtractOptions::default());
        assert!(
            matches!(res, Err(EggError::CorruptedFile)),
            "expected CorruptedFile for non-dir {bad_name:?}, got {res:?}"
        );

        let solid = make_solid_store_egg(bad_name, b"data", "ok.txt", b"ok");
        let mut arch_s = EggArchive::open(Cursor::new(solid)).unwrap();
        let res_s = arch_s.extract_all(&tmpdir, &ExtractOptions::default());
        assert!(
            matches!(res_s, Err(EggError::CorruptedFile)),
            "expected CorruptedFile for solid non-dir {bad_name:?}, got {res_s:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_parent_id_chain_cannot_cause_quadratic_memory_amplification() {
    const FN_RELATIVE: u8 = 0x10;
    const ATTR_DIRECTORY: u8 = 0x80;

    let depth = 2000usize;
    let seg = "a".repeat(150);
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345689);
    end_marker(&mut buf);

    for i in 0..depth {
        let id = (i + 1) as u32;
        file_header(&mut buf, id, 0);

        write_u32(&mut buf, SIG_FILENAME);
        if i == 0 {
            write_u8(&mut buf, 0x00);
            write_u16(&mut buf, seg.len() as u16);
        } else {
            write_u8(&mut buf, FN_RELATIVE);
            write_u16(&mut buf, (seg.len() + 4) as u16);
            write_u32(&mut buf, i as u32);
        }
        buf.extend_from_slice(seg.as_bytes());

        windows_file_info(&mut buf, 0, ATTR_DIRECTORY);
        end_marker(&mut buf);
    }

    end_marker(&mut buf);

    // 2000 entries * 150-byte segments (~366 KiB input) must be bounded so
    // deep parent_id chains cannot amplify quadratically to ~300 MiB.
    if let Ok(archive) = unegg::archive::EggArchive::open(Cursor::new(&buf)) {
        let total_name_bytes: usize = archive.entries.iter().map(|e| e.file_name.len()).sum();
        assert!(
            total_name_bytes <= 16 * 1024 * 1024,
            "quadratic parent_id amplification: {} KiB input produced {} MiB of entry names",
            buf.len() / 1024,
            total_name_bytes / (1024 * 1024),
        );
    }
}

#[test]
fn test_solid_streaming_api_and_guards() {
    let content1 = b"Solid entry one";
    let content2 = b"Solid entry two";
    let egg = make_solid_store_egg("one.txt", content1, "two.txt", content2);
    let mut archive = EggArchive::from_bytes(egg).unwrap();

    // extract_entry_to_dir refuses solid archives with SolidArchive.
    let tmpdir = std::env::temp_dir().join("unegg_test_solid_api_guards");
    let _ = std::fs::remove_dir_all(&tmpdir);
    let err =
        unegg::extract::extract_entry_to_dir(&mut archive, 0, &tmpdir, &ExtractOptions::default())
            .unwrap_err();
    assert!(matches!(err, EggError::SolidArchive));

    // read_entry works on both entries of a solid archive.
    assert_eq!(archive.read_entry(0, None).unwrap(), content1);
    assert_eq!(archive.read_entry(1, None).unwrap(), content2);

    // test_all succeeds without touching disk.
    archive.test_all(None).unwrap();

    // extract_files with a missing file fails BEFORE writing any matched files.
    let res = archive.extract_files(
        &tmpdir,
        &["one.txt".to_string(), "missing.txt".to_string()],
        &ExtractOptions::default(),
    );
    assert!(matches!(res, Err(EggError::FileNotFound(ref n)) if n == "missing.txt"));
    assert!(!tmpdir.join("one.txt").exists());

    // OverwritePolicy::Skip and Error work on solid extraction too.
    archive
        .extract_all(&tmpdir, &ExtractOptions::default())
        .unwrap();
    std::fs::write(tmpdir.join("one.txt"), b"kept").unwrap();
    archive
        .extract_all(
            &tmpdir,
            &ExtractOptions::new().overwrite(OverwritePolicy::Skip),
        )
        .unwrap();
    assert_eq!(std::fs::read(tmpdir.join("one.txt")).unwrap(), b"kept");

    let err = archive
        .extract_all(
            &tmpdir,
            &ExtractOptions::new().overwrite(OverwritePolicy::Error),
        )
        .unwrap_err();
    assert!(matches!(err, EggError::AlreadyExists(_)));

    let _ = std::fs::remove_dir_all(&tmpdir);
}

#[test]
fn test_solid_mixed_methods_and_crc_mismatch_typed_error() {
    // 1. Mixed compression methods in one solid group must be rejected.
    let mut mixed = Vec::new();
    egg_header(&mut mixed, 0x12345690);
    solid_info(&mut mixed);
    end_marker(&mut mixed);
    file_header(&mut mixed, 0, 4);
    filename_subheader(&mut mixed, b"a.txt");
    end_marker(&mut mixed);
    block_header(&mut mixed, 0, 4, b"abcd", compute_crc32(b"abcd"));
    file_header(&mut mixed, 1, 4);
    filename_subheader(&mut mixed, b"b.txt");
    end_marker(&mut mixed);
    block_header(&mut mixed, 1, 4, b"efgh", compute_crc32(b"efgh"));
    end_marker(&mut mixed);

    let mut arch_m = EggArchive::from_bytes(mixed).unwrap();
    assert!(matches!(
        arch_m.test_all(None),
        Err(EggError::CorruptedFile)
    ));

    // 2. Solid block CRC mismatch surfaces InvalidFileCrc, not Io.
    let mut bad_crc = Vec::new();
    egg_header(&mut bad_crc, 0x12345691);
    solid_info(&mut bad_crc);
    end_marker(&mut bad_crc);
    file_header(&mut bad_crc, 0, 4);
    filename_subheader(&mut bad_crc, b"a.txt");
    end_marker(&mut bad_crc);
    block_header(&mut bad_crc, 0, 4, b"abcd", 0xDEAD_BEEF);
    end_marker(&mut bad_crc);

    let mut arch_c = EggArchive::from_bytes(bad_crc).unwrap();
    assert!(matches!(
        arch_c.test_all(None),
        Err(EggError::InvalidFileCrc {
            expected: 0xDEAD_BEEF,
            ..
        })
    ));
}

#[test]
fn test_nonsolid_block_size_sum_mismatch_rejected() {
    // Entry declares uncompressed_size = 10 but its single block only produces 4 bytes.
    let mut buf = Vec::new();
    egg_header(&mut buf, 0x12345692);
    end_marker(&mut buf);
    file_header(&mut buf, 0, 10);
    filename_subheader(&mut buf, b"mismatch.txt");
    end_marker(&mut buf);
    block_header(&mut buf, 0, 4, b"abcd", compute_crc32(b"abcd"));
    end_marker(&mut buf);

    let mut arch = EggArchive::from_bytes(buf).unwrap();
    assert!(matches!(
        arch.read_entry(0, None),
        Err(EggError::CorruptedFile)
    ));
}

#[test]
fn test_error_source_exposes_io_error() {
    use std::error::Error;
    let err = EggArchive::open_path("/nonexistent/path/to/archive.egg")
        .err()
        .unwrap();
    assert!(matches!(err, EggError::CantOpenFile(_)));
    assert!(err.source().is_some());
}
