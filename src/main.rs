//! `unegg`: command-line EGG archive extractor.

use std::ffi::OsString;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process;

use unegg::archive::{EggArchive, archive_totals};
use unegg::extract::{self, ExtractOptions, OverwritePolicy};

const USAGE: &str = "\
Usage: unegg [OPTION]... ARCHIVE [FILE]...
  or:  unegg [OPTION]... - [FILE]...

Extract files from an EGG archive, list its contents, or test integrity.
With no FILE operand every file is processed; otherwise only the named
FILEs are. A single '-' in place of ARCHIVE reads from standard input.

  -l, --list            list the archive contents, do not extract
  -t, --test            test archive integrity, do not write files
  -d, --output-dir=DIR  extract into DIR instead of the current directory
  -p, --pipe            write extracted files to standard output
  -P, --password=PW     decrypt the archive with password PW
  -f, --force           overwrite existing files (default)
  -n, --no-clobber      do not overwrite existing files
  -q, --quiet           suppress informational messages
  -h, --help            display this help and exit
  -V, --version         display version information and exit

Report bugs at <https://github.com/alkegi/unegg/issues>.";

struct Cli {
    list: bool,
    test: bool,
    pipe: bool,
    quiet: bool,
    overwrite: OverwritePolicy,
    dest_dir: Option<PathBuf>,
    password: Option<String>,
    archive: OsString,
    files: Vec<String>,
}

fn version() -> ! {
    println!("unegg {}", env!("CARGO_PKG_VERSION"));
    process::exit(0);
}

fn os_to_string(v: OsString, what: &str) -> Result<String, String> {
    v.into_string()
        .map_err(|_| format!("{what} must be valid UTF-8"))
}

fn parse_args_from<I>(iter: I) -> Result<Cli, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut list = false;
    let mut test = false;
    let mut pipe = false;
    let mut quiet = false;
    let mut overwrite = OverwritePolicy::Overwrite;
    let mut dest_dir: Option<PathBuf> = None;
    let mut password: Option<String> = None;
    let mut positional: Vec<OsString> = Vec::new();
    let mut options_done = false;

    let mut args = iter.into_iter();
    while let Some(arg_os) = args.next() {
        if options_done {
            positional.push(arg_os);
            continue;
        }
        let Some(arg) = arg_os.to_str() else {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::{OsStrExt, OsStringExt};
                let bytes = arg_os.as_bytes();
                if let Some(rest) = bytes.strip_prefix(b"--output-dir=") {
                    dest_dir = Some(PathBuf::from(OsString::from_vec(rest.to_vec())));
                    continue;
                }
                if let Some(rest) = bytes.strip_prefix(b"-d")
                    && !rest.is_empty()
                {
                    dest_dir = Some(PathBuf::from(OsString::from_vec(rest.to_vec())));
                    continue;
                }
            }
            positional.push(arg_os);
            continue;
        };

        if arg == "-" || !arg.starts_with('-') {
            positional.push(arg_os);
        } else if arg == "--" {
            options_done = true;
        } else if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(OsString::from(v))),
                None => (long, None),
            };
            let mut next_os = |what: &str| {
                inline.clone().map_or_else(
                    || args.next().ok_or(format!("--{name} requires {what}")),
                    Ok,
                )
            };
            match name {
                "list" => list = true,
                "test" => test = true,
                "pipe" => pipe = true,
                "force" => overwrite = OverwritePolicy::Overwrite,
                "no-clobber" => overwrite = OverwritePolicy::Skip,
                "quiet" => quiet = true,
                "output-dir" => dest_dir = Some(PathBuf::from(next_os("a directory")?)),
                "password" => {
                    let val = next_os("a password")?;
                    password = Some(os_to_string(val, "password")?);
                }
                "help" => {
                    println!("{USAGE}");
                    process::exit(0);
                }
                "version" => version(),
                _ => return Err(format!("unknown option: --{name}")),
            }
        } else {
            // Short-option cluster: -lq, -dDIR, -d DIR, -P PW, ...
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut i = 0;
            while i < chars.len() {
                match chars[i] {
                    'l' => list = true,
                    't' => test = true,
                    'p' => pipe = true,
                    'f' => overwrite = OverwritePolicy::Overwrite,
                    'n' => overwrite = OverwritePolicy::Skip,
                    'q' => quiet = true,
                    'h' => {
                        println!("{USAGE}");
                        process::exit(0);
                    }
                    'V' => version(),
                    opt @ ('d' | 'P') => {
                        let rest: String = chars[i + 1..].iter().collect();
                        if opt == 'd' {
                            let val = if rest.is_empty() {
                                args.next().ok_or(format!("-{opt} requires an argument"))?
                            } else {
                                OsString::from(rest)
                            };
                            dest_dir = Some(PathBuf::from(val));
                        } else {
                            let val = if rest.is_empty() {
                                let raw =
                                    args.next().ok_or(format!("-{opt} requires an argument"))?;
                                os_to_string(raw, "password")?
                            } else {
                                rest
                            };
                            password = Some(val);
                        }
                        break;
                    }
                    c => return Err(format!("unknown option: -{c}")),
                }
                i += 1;
            }
        }
    }

    if positional.is_empty() {
        return Err("no archive specified".into());
    }
    let archive = positional.remove(0);
    let mut files = Vec::with_capacity(positional.len());
    for f in positional {
        files.push(os_to_string(f, "file operand")?);
    }
    Ok(Cli {
        list,
        test,
        pipe,
        quiet,
        overwrite,
        dest_dir,
        password,
        archive,
        files,
    })
}

fn main() {
    let cli = match parse_args_from(std::env::args_os().skip(1)) {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!("unegg: {e}\n{USAGE}");
            process::exit(2);
        }
    };

    if let Err(e) = run(&cli) {
        // A reader closing the pipe (`unegg -p a.egg f | head`) is a normal stop.
        if cli.pipe
            && let Some(egg) = e.downcast_ref::<unegg::EggError>()
            && egg.is_broken_pipe()
        {
            return;
        }
        eprintln!("unegg: {e}");
        process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    if cli.archive == "-" {
        let mut data = Vec::new();
        io::stdin().read_to_end(&mut data)?;
        let mut archive = EggArchive::from_bytes(data)?;
        return run_archive(&mut archive, cli, "stdin", true, 1);
    }

    let path = Path::new(&cli.archive);
    let display_name = path.display().to_string();
    let mut archive = EggArchive::open_path(path)?;
    let vol_count = archive.volume_count();
    run_archive(&mut archive, cli, &display_name, false, vol_count)
}

fn run_archive<R: Read + Seek>(
    archive: &mut EggArchive<R>,
    cli: &Cli,
    source_name: &str,
    is_stdin: bool,
    vol_count: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let quiet = cli.quiet || cli.pipe;

    if cli.list {
        if !quiet {
            if archive.is_solid() {
                eprintln!("[solid archive]");
            }
            if vol_count > 1 {
                eprintln!("[split archive: {vol_count} volumes]");
            } else if archive.split_info.is_some() {
                eprintln!("[split archive]");
            }
        }
        // A closed pipe (`unegg -l big.egg | head`) is the reader's normal way
        // of saying "enough", not a failure.
        if let Err(e) = list_archive(archive, source_name)
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
        return Ok(());
    }

    if !quiet && vol_count > 1 {
        eprintln!("split archive: {vol_count} volumes");
    }

    // Prompt for a password when the archive is encrypted and none was given on
    // the command line. Fail fast on stdin `-` without blocking on /dev/tty.
    let prompted: String;
    let password: Option<&str> = if let Some(p) = cli.password.as_deref() {
        Some(p)
    } else if archive.is_encrypted() {
        if is_stdin {
            return Err("encrypted archive from stdin requires --password".into());
        }
        prompted = prompt_password(&archive.entries)?;
        Some(prompted.as_str())
    } else {
        None
    };

    if cli.test {
        if !cli.files.is_empty() {
            let filter = cli.files.clone();
            let indices = extract::resolve_filter_indices(archive, &filter)?;
            archive.extract_with(password, |entry| {
                if filter
                    .iter()
                    .any(|f| extract::entry_matches_filter(entry, f))
                {
                    Ok(Some(Box::new(io::sink())))
                } else {
                    Ok(None)
                }
            })?;
            if !quiet {
                eprintln!("tested {} entries ok", indices.len());
            }
        } else {
            archive.test_all(password)?;
            if !quiet {
                eprintln!("tested {} entries ok", archive.len());
            }
        }
        return Ok(());
    }

    if cli.pipe {
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let filter = if cli.files.is_empty() {
            None
        } else {
            Some(cli.files.as_slice())
        };
        extract::pipe_entries(archive, filter, password, &mut out)?;
        return Ok(());
    }

    let dest_dir = cli.dest_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let options = ExtractOptions::new()
        .password(password)
        .overwrite(cli.overwrite);

    let extracted_count = if cli.files.is_empty() {
        archive.extract_all(&dest_dir, &options)?;
        archive.len()
    } else {
        archive.extract_files(&dest_dir, &cli.files, &options)?
    };

    if !quiet {
        eprintln!("extracted {extracted_count} entries");
    }
    Ok(())
}

/// Prompt on the terminal (input not echoed) for the archive password, retrying
/// up to three times and verifying each attempt before extraction begins.
fn prompt_password(entries: &[unegg::EggFileEntry]) -> Result<String, Box<dyn std::error::Error>> {
    for attempt in 1..=3 {
        let pw = rpassword::prompt_password("Enter password: ")
            .map_err(|_| "password required (use --password)")?;
        if extract::verify_password(entries, &pw)? {
            return Ok(pw);
        }
        eprintln!(
            "unegg: incorrect password{}",
            if attempt < 3 { ", try again" } else { "" }
        );
    }
    Err(unegg::EggError::InvalidPassword.into())
}

fn list_archive<R: io::Read + io::Seek>(archive: &EggArchive<R>, source: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    writeln!(out, "\nListing archive: {source}")?;
    writeln!(out)?;
    writeln!(
        out,
        "Attr  Uncomp Size    Comp Size Method  Date & Time & File Name"
    )?;
    writeln!(
        out,
        "----- ------------ ------------ ------- ------------------------------------------------"
    )?;

    for entry in archive.entries() {
        let method = if entry.blocks.is_empty() {
            "-"
        } else {
            entry.blocks[0].compression_method.name()
        };

        let enc = if entry.is_encrypted() { "*" } else { "" };
        let time_str = match entry.file_time {
            Some(ft) => format_filetime(ft),
            None => "                   ".to_string(),
        };
        let attr = if entry.is_directory() {
            "D____"
        } else {
            "_____"
        };

        writeln!(
            out,
            "{attr} {:>12} {:>12} {:<7} {time_str}  {}{enc}",
            entry.uncompressed_size,
            entry.compressed_size(),
            method,
            entry.file_name,
        )?;
    }

    let (total_uncompressed, total_compressed, file_count) = archive_totals(archive.entries());
    writeln!(
        out,
        "----- ------------ ------------ ------- ------------------------------------------------"
    )?;
    let plural = if file_count <= 1 { "" } else { "s" };
    writeln!(
        out,
        "      {total_uncompressed:>12} {total_compressed:>12}         Total {file_count} file{plural}"
    )
}

fn format_filetime(filetime_val: u64) -> String {
    const EPOCH_DIFF: u64 = 11644473600;
    const TICKS_PER_SEC: u64 = 10_000_000;

    if filetime_val < EPOCH_DIFF * TICKS_PER_SEC {
        return "                   ".to_string();
    }

    let unix_secs = (filetime_val / TICKS_PER_SEC).saturating_sub(EPOCH_DIFF);

    let days = unix_secs / 86400;
    let time_of_day = unix_secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let (year, month, day) = days_to_ymd(days);

    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02}:{seconds:02}")
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}
