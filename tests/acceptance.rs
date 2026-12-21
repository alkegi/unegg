//! Black-box acceptance tests for `unegg` CLI and public extraction safety.

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use unegg::{EggArchive, EggError, ExtractOptions, extract};

const BIN: &str = env!("CARGO_BIN_EXE_unegg");

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
    assert!(p.is_file(), "missing fixture: {}", p.display());
    p
}

struct EggEntrySpec<'a> {
    name: &'a str,
    attr: u8,
    uncomp_size: u64,
    blocks: &'a [(&'a [u8], u32)],
}

fn make_egg(entries: &[EggEntrySpec<'_>], solid: bool, header_id: u32) -> Vec<u8> {
    const SIG_EGG_HEADER: u32 = 0x41474745;
    const SIG_SOLID_INFO: u32 = 0x24E5A060;
    const SIG_FILE_HEADER: u32 = 0x0A8590E3;
    const SIG_FILENAME: u32 = 0x0A8591AC;
    const SIG_WINDOWS_FILE_INFO: u32 = 0x2C86950B;
    const SIG_BLOCK_HEADER: u32 = 0x02B50C13;
    const SIG_END_MARKER: u32 = 0x08E28222;

    let mut buf = Vec::new();
    buf.extend_from_slice(&SIG_EGG_HEADER.to_le_bytes());
    buf.extend_from_slice(&0x0100u16.to_le_bytes());
    buf.extend_from_slice(&header_id.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    if solid {
        buf.extend_from_slice(&SIG_SOLID_INFO.to_le_bytes());
        buf.push(0);
        buf.extend_from_slice(&0u16.to_le_bytes());
    }
    buf.extend_from_slice(&SIG_END_MARKER.to_le_bytes());

    for (idx, spec) in entries.iter().enumerate() {
        buf.extend_from_slice(&SIG_FILE_HEADER.to_le_bytes());
        buf.extend_from_slice(&(idx as u32).to_le_bytes());
        buf.extend_from_slice(&spec.uncomp_size.to_le_bytes());

        buf.extend_from_slice(&SIG_FILENAME.to_le_bytes());
        buf.push(0);
        buf.extend_from_slice(&(spec.name.len() as u16).to_le_bytes());
        buf.extend_from_slice(spec.name.as_bytes());

        if spec.attr != 0 {
            buf.extend_from_slice(&SIG_WINDOWS_FILE_INFO.to_le_bytes());
            buf.push(0);
            buf.extend_from_slice(&9u16.to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.push(spec.attr);
        }

        buf.extend_from_slice(&SIG_END_MARKER.to_le_bytes());

        for (payload, u_len) in spec.blocks {
            buf.extend_from_slice(&SIG_BLOCK_HEADER.to_le_bytes());
            buf.push(0); // Store
            buf.push(0);
            buf.extend_from_slice(&u_len.to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
            buf.extend_from_slice(&SIG_END_MARKER.to_le_bytes());
            buf.extend_from_slice(payload);
        }
    }

    buf.extend_from_slice(&SIG_END_MARKER.to_le_bytes());
    buf
}

#[test]
fn cli_list_fixtures_succeeds() {
    let cases: &[(&str, &str)] = &[
        ("store.egg", "hello.txt"),
        ("solid.egg", "lorem.txt"),
        ("posix.egg", "mydir/inner.txt"),
        ("azo.egg", "azo_fix.sys"),
        ("azo_pe.egg", "hello.sys"),
        ("aes256.egg", "한글파일.txt"),
        ("split.vol1.egg", "large_10M.txt"),
        ("split_store.vol1.egg", "part3.bin"),
    ];

    for &(arc, expected_entry) in cases {
        let out = Command::new(BIN)
            .args(["-l", "-q"])
            .arg(fixture(arc))
            .stdin(Stdio::null())
            .output()
            .expect("run unegg -l");
        assert_eq!(out.status.code(), Some(0), "{arc}: -l failed");
        assert!(
            out.stderr.is_empty(),
            "{arc}: -lq should suppress stderr banners, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_entry),
            "{arc}: stdout missing {expected_entry}: {stdout}"
        );
    }
}

#[test]
fn cli_pipe_mode_outputs_exact_bytes() {
    let cases: &[(&str, Option<&str>, &str, usize, u32)] = &[
        ("store.egg", None, "hello.txt", 131, 0x1b239eb9),
        ("solid.egg", None, "hello.txt", 45, 0xeb50cc6a),
        ("aes256.egg", Some("test1234"), "hello.txt", 131, 0x1b239eb9),
        (
            "enc_lea_bzip2.egg",
            Some("test1234"),
            "text.txt",
            3600,
            0x2c19aec0,
        ),
    ];

    for &(arc, pw, file, expected_len, expected_crc) in cases {
        let mut cmd = Command::new(BIN);
        cmd.arg("-p");
        if let Some(p) = pw {
            cmd.args(["-P", p]);
        }
        cmd.arg(fixture(arc)).arg(file).stdin(Stdio::null());
        let out = cmd.output().expect("run unegg -p");
        assert_eq!(out.status.code(), Some(0), "{arc}: -p failed");
        assert_eq!(out.stdout.len(), expected_len, "{arc}: wrong pipe length");
        assert_eq!(
            crc32fast::hash(&out.stdout),
            expected_crc,
            "{arc}: wrong pipe CRC"
        );
    }

    // Pipe from stdin (`-`).
    let store_bytes = fs::read(fixture("store.egg")).expect("read store.egg");
    let mut child = Command::new(BIN)
        .args(["-p", "-", "hello.txt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unegg -p -");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&store_bytes)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout.len(), 131);
    assert_eq!(crc32fast::hash(&out.stdout), 0x1b239eb9);

    // Closing stdout early during LZMA and AZO piping must exit 0 (BrokenPipe).
    #[cfg(unix)]
    {
        use std::io::Read;
        for (arc, file) in [("max.egg", "large.txt"), ("azo_pe.egg", "hello.sys")] {
            let mut child = Command::new(BIN)
                .arg("-p")
                .arg(fixture(arc))
                .arg(file)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn unegg -p");
            let mut stdout = child.stdout.take().unwrap();
            let mut byte = [0u8; 1];
            stdout.read_exact(&mut byte).unwrap();
            drop(stdout);
            let status = child.wait().unwrap();
            assert_eq!(
                status.code(),
                Some(0),
                "{arc}: early pipe close should exit 0"
            );
        }
    }
}

#[test]
fn cli_extract_encrypted_split_and_azo_fixtures() {
    #[allow(clippy::type_complexity)]
    let cases: &[(&str, Option<&str>, &[(&str, usize, u32)])] = &[
        (
            "aes128.egg",
            Some("test1234"),
            &[
                ("hello.txt", 131, 0x1b239eb9),
                ("한글파일.txt", 56, 0xf223d6ec),
            ],
        ),
        (
            "aes256.egg",
            Some("test1234"),
            &[
                ("binary.bin", 1024, 0xb70b4c26),
                ("empty.txt", 0, 0x00000000),
            ],
        ),
        (
            "lea128.egg",
            Some("test1234"),
            &[("subdir/nested/deep.txt", 20, 0xaab59c3d)],
        ),
        (
            "lea256.egg",
            Some("test1234"),
            &[("뷁테스트.txt", 72, 0x64205eb3)],
        ),
        (
            "zip20.egg",
            Some("test1234"),
            &[("large.txt", 131364, 0xfe5598ec)],
        ),
        (
            "enc_aes256_bzip2.egg",
            Some("test1234"),
            &[("text.txt", 9000, 0x1859c604)],
        ),
        ("azo.egg", None, &[("azo_fix.sys", 1602, 0x4a2ab0d2)]),
        ("azo_pe.egg", None, &[("hello.sys", 148781, 0xb9a7aa7c)]),
        ("posix.egg", None, &[("mydir/inner.txt", 19, 0xb3010a13)]),
        ("solid.egg", None, &[("random.bin", 4096, 0xb4c1d904)]),
        (
            "split_store.vol1.egg",
            None,
            &[
                ("part0.bin", 40000, 0xcee0afee),
                ("part3.bin", 40000, 0xd0333732),
            ],
        ),
        (
            "split.vol1.egg",
            None,
            &[("large_10M.txt", 10_485_774, 0xdee4d582)],
        ),
    ];

    for &(arc, pw, expected) in cases {
        let scratch = ScratchDir::new("unegg_cli_extract");
        let mut cmd = Command::new(BIN);
        cmd.arg("-q");
        if let Some(p) = pw {
            cmd.args(["-P", p]);
        }
        cmd.arg("-d")
            .arg(scratch.path())
            .arg(fixture(arc))
            .stdin(Stdio::null());
        let out = cmd.output().expect("run unegg extract");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{arc}: extract failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for &(name, len, crc) in expected {
            let bytes = fs::read(scratch.path().join(name))
                .unwrap_or_else(|e| panic!("{arc}: missing {name}: {e}"));
            assert_eq!(bytes.len(), len, "{arc}: {name} wrong length");
            assert_eq!(crc32fast::hash(&bytes), crc, "{arc}: {name} wrong CRC");
        }
    }
}

#[test]
fn cli_exit_codes_for_errors_and_usage() {
    let scratch = ScratchDir::new("unegg_cli_errors");

    // Usage errors -> exit 2.
    for args in [&[][..], &["--unknown-option", "a.egg"][..], &["-P"][..]] {
        let out = Command::new(BIN)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run unegg bad args");
        assert_eq!(out.status.code(), Some(2), "args {args:?} should exit 2");
    }

    // Missing archive -> exit 1.
    let missing = scratch.path().join("nope.egg");
    let out = Command::new(BIN)
        .arg(&missing)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // Corrupt non-EGG file -> exit 1.
    let bad = scratch.path().join("bad.egg");
    fs::write(&bad, b"not an egg archive").unwrap();
    let out = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(scratch.path())
        .arg(&bad)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // Wrong password (explicit -P prevents TTY prompt) -> exit 1.
    let enc_out = scratch.path().join("enc_out");
    let out = Command::new(BIN)
        .args(["-q", "-P", "wrong_pw", "-d"])
        .arg(&enc_out)
        .arg(fixture("aes256.egg"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // Encrypted archive on stdin without --password -> fail fast with exit 1 (never hangs on /dev/tty).
    let enc_bytes = fs::read(fixture("aes256.egg")).unwrap();
    let mut child = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(scratch.path().join("enc_stdin"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&enc_bytes).unwrap();
    let enc_res = child.wait_with_output().unwrap();
    assert_eq!(enc_res.status.code(), Some(1));

    // --test verifies archives without writing files; -n skips existing files.
    let out = Command::new(BIN)
        .args(["-q", "-t", "-P", "test1234"])
        .arg(fixture("aes256.egg"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let nc_dir = scratch.path().join("no_clobber");
    fs::create_dir_all(&nc_dir).unwrap();
    fs::write(nc_dir.join("hello.txt"), b"keep_me").unwrap();
    let out = Command::new(BIN)
        .args(["-q", "-n", "-d"])
        .arg(&nc_dir)
        .arg(fixture("store.egg"))
        .arg("hello.txt")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(nc_dir.join("hello.txt")).unwrap(), b"keep_me");

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let non_utf8_arc = scratch
            .path()
            .join(OsString::from_vec(b"arch_\xff.egg".to_vec()));
        let non_utf8_out = scratch
            .path()
            .join(OsString::from_vec(b"out_\xfe".to_vec()));
        fs::copy(fixture("store.egg"), &non_utf8_arc).unwrap();
        let out = Command::new(BIN)
            .arg("-q")
            .arg("-d")
            .arg(&non_utf8_out)
            .arg(&non_utf8_arc)
            .arg("hello.txt")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(fs::read(non_utf8_out.join("hello.txt")).unwrap().len(), 131);
    }

    // Unmatched FILE operand -> exit 1.
    let unmatched_out = scratch.path().join("unmatched_out");
    let out = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(&unmatched_out)
        .arg(fixture("store.egg"))
        .arg("does_not_exist.txt")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn solid_pipe_mode_rejects_missing_block_nonzero_entries() {
    let scratch = ScratchDir::new("unegg_solid_pipe");
    let bytes = make_egg(
        &[EggEntrySpec {
            name: "missing.bin",
            attr: 0,
            uncomp_size: 64,
            blocks: &[],
        }],
        true,
        0x4444_0001,
    );

    let mut archive = EggArchive::open(Cursor::new(&bytes)).unwrap();
    let mut out_buf = Vec::new();
    let res = extract::pipe_entries(&mut archive, None, None, &mut out_buf);
    assert!(
        matches!(res, Err(EggError::CorruptedFile)),
        "expected CorruptedFile, got {res:?}"
    );

    let path = scratch.path().join("solid_missing_blocks.egg");
    fs::write(&path, &bytes).unwrap();
    let out = Command::new(BIN)
        .args(["-p"])
        .arg(&path)
        .stdin(Stdio::null())
        .output()
        .expect("run unegg -p on blockless solid");
    assert_ne!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

#[test]
fn path_traversal_and_symlink_safety_enforced() {
    let scratch = ScratchDir::new("unegg_safety");
    let outside = scratch.path().join("outside");
    let dest = scratch.path().join("dest");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&dest).unwrap();

    for &(bad_name, solid) in &[
        ("../escape.txt", false),
        ("a/../../escape.txt", false),
        ("../solid_escape.txt", true),
    ] {
        let payload = b"bad";
        let egg = make_egg(
            &[EggEntrySpec {
                name: bad_name,
                attr: 0,
                uncomp_size: payload.len() as u64,
                blocks: &[(payload, payload.len() as u32)],
            }],
            solid,
            0x4444_0002,
        );
        let mut archive = EggArchive::open(Cursor::new(&egg)).unwrap();
        let res = archive.extract_all(&dest, &ExtractOptions::default());
        assert!(
            matches!(res, Err(EggError::PathTraversal(_))),
            "{bad_name} (solid={solid}): expected PathTraversal, got {res:?}"
        );

        let arc_path = scratch.path().join("trav.egg");
        fs::write(&arc_path, &egg).unwrap();
        let out = Command::new(BIN)
            .args(["-q", "-d"])
            .arg(&dest)
            .arg(&arc_path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(0));
    }
    assert!(!scratch.path().join("escape.txt").exists());
    assert!(!scratch.path().join("solid_escape.txt").exists());

    // Absolute paths with leading '/' are rejected with PathTraversal.
    let leading_slash = make_egg(
        &[EggEntrySpec {
            name: "/abs/evil.txt",
            attr: 0,
            uncomp_size: 4,
            blocks: &[(b"evil", 4)],
        }],
        false,
        0x4444_0005,
    );
    let mut archive = EggArchive::open(Cursor::new(&leading_slash)).unwrap();
    assert_eq!(archive.entries[0].file_name, "/abs/evil.txt");
    let res = archive.extract_all(&dest, &ExtractOptions::default());
    assert!(matches!(res, Err(EggError::PathTraversal(_))));
    assert!(!dest.join("abs/evil.txt").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let victim = outside.join("victim.txt");
        fs::write(&victim, b"safe").unwrap();
        symlink(&outside, dest.join("sub")).unwrap();
        symlink(&victim, dest.join("target_link.txt")).unwrap();

        let dir_escape = make_egg(
            &[EggEntrySpec {
                name: "sub/nested/pwn.txt",
                attr: 0,
                uncomp_size: 3,
                blocks: &[(b"pwn", 3)],
            }],
            false,
            0x4444_0003,
        );
        let arc_dir = scratch.path().join("dir_escape.egg");
        fs::write(&arc_dir, &dir_escape).unwrap();
        let out = Command::new(BIN)
            .args(["-q", "-d"])
            .arg(&dest)
            .arg(&arc_dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert!(!outside.join("nested").exists());

        let file_escape = make_egg(
            &[EggEntrySpec {
                name: "target_link.txt",
                attr: 0,
                uncomp_size: 3,
                blocks: &[(b"pwn", 3)],
            }],
            true,
            0x4444_0004,
        );
        let arc_file = scratch.path().join("file_escape.egg");
        fs::write(&arc_file, &file_escape).unwrap();
        let out = Command::new(BIN)
            .args(["-q", "-d"])
            .arg(&dest)
            .arg(&arc_file)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert_eq!(fs::read(&victim).unwrap(), b"safe");
    }
}
