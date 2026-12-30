//! Formats that are unpacked by programs of the system (`7z`, and `lz4`, `lzip`, `lzop` for their
//! own streams): ISO, CAB, ARJ, LZH, RPM, DEB, WIM, DMG, XZ, BZ2, TAR.XZ, TAR.BZ2 and more.
//!
//! The programs never write into the destination. Containers are unpacked into a private folder
//! next to it, and every file then goes through the same path checks as the built-in formats.

use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use super::tar_fmt::{extract_tar_stream, read_tar_entries, read_tar_entry_preview, test_tar_stream};
use super::{build_listing_from_volumes, make_entry, matches_selection};
use crate::model::{
    ArchiveEntry, ArchiveFormat, ArchiveListing, OperationSummary, PreviewContent, TestSummary,
};
use crate::preview::{build_preview, max_preview_bytes_for_entry};
use crate::progress::{CancelToken, ProgressTracker, TrackedWriter};
use crate::security::{normalize_archive_entry_path, sanitize_extract_path};
use crate::volume::{VolumeSet, resolve_volume_set};
use crate::zone_mark::ZoneMark;
use crate::RustyRarError;

/// Extensions of containers that 7z can read.
const CONTAINER_EXTS: &[&str] = &[
    "iso", "img", "cab", "arj", "lzh", "lha", "cpio", "rpm", "deb", "udeb", "ar", "wim", "swm",
    "esd", "dmg", "xar", "pkg", "msi", "msp", "chm", "squashfs", "sfs", "snap", "cramfs", "vhd",
    "vhdx", "vmdk", "vdi", "qcow2", "udf", "hfs", "fat", "ntfs", "exe",
];

/// Compressed single streams: extension, label, short forms that always hold a tar.
const STREAMS: &[(&str, &str, &[&str])] = &[
    ("xz", "XZ", &["txz"]),
    ("bz2", "BZ2", &["tbz2", "tbz", "tb2"]),
    ("lzma", "LZMA", &["tlz"]),
    ("z", "Z", &["taz"]),
    ("lz", "LZIP", &[]),
    ("lz4", "LZ4", &[]),
    ("lzo", "LZOP", &["tzo"]),
];

/// File name of the archive in lower case.
fn lower_name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().to_lowercase()
}

/// Whether an outside program can read this file, judged by its first bytes and its extension.
pub fn is_external(path: &Path, head: &[u8]) -> bool {
    stream_ext(path, head).is_some()
        || head.starts_with(b"MSCF")
        || head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB])
        || head.starts_with(b"!<arch>\n")
        || head.starts_with(b"MSWIM\0\0\0")
        || head.starts_with(b"xar!")
        || head.starts_with(b"hsqs")
        || head.starts_with(&[0x60, 0xEA])
        || head.get(2..5) == Some(b"-lh")
        || Path::new(&lower_name(path))
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| CONTAINER_EXTS.contains(&e))
}

/// The entry of `STREAMS` for a compressed single stream.
fn stream_ext(path: &Path, head: &[u8]) -> Option<&'static (&'static str, &'static str, &'static [&'static str])> {
    let by_magic = if head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0]) {
        Some("xz")
    } else if head.starts_with(b"BZh") {
        Some("bz2")
    } else if head.starts_with(&[0x1F, 0x9D]) {
        Some("z")
    } else if head.starts_with(b"LZIP") {
        Some("lz")
    } else if head.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        Some("lz4")
    } else if head.starts_with(&[0x89, b'L', b'Z', b'O']) {
        Some("lzo")
    } else {
        None
    };
    let name = lower_name(path);
    let ext = Path::new(&name).extension().and_then(|e| e.to_str()).unwrap_or_default();
    STREAMS.iter().find(|(e, _, short)| match by_magic {
        Some(m) => *e == m,
        // Only LZMA has no magic bytes.
        None => *e == "lzma" && (ext == *e || short.contains(&ext)),
    })
}

/// "name.tar.xz" and "name.txz" give "name", so "Extract to folder" makes a clean folder name.
pub fn folder_stem(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let cut = |suffix: &str| {
        (lower.ends_with(suffix) && lower.len() > suffix.len())
            .then(|| name[..name.len() - suffix.len()].to_owned())
    };
    STREAMS.iter().find_map(|(ext, _, short)| {
        cut(&format!(".tar.{ext}"))
            .or_else(|| short.iter().find_map(|s| cut(&format!(".{s}"))))
            .or_else(|| cut(&format!(".{ext}")))
    })
}

fn missing_program(name: &str, package: &str) -> RustyRarError {
    RustyRarError::Other(format!(
        "this format needs the program \"{name}\". Install it with: sudo apt install {package}"
    ))
}

/// Runs the first program of `names` that exists.
fn spawn_first(
    names: &[&str],
    package: &str,
    setup: impl Fn(&mut Command),
) -> Result<Child, RustyRarError> {
    for name in names {
        let mut cmd = Command::new(name);
        // The names in the output must be UTF-8, whatever the desktop language is.
        cmd.env("LC_ALL", "C.UTF-8").stdin(Stdio::null()).stderr(Stdio::piped()).stdout(Stdio::piped());
        setup(&mut cmd);
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(missing_program(names[0], package))
}

fn spawn_7z(args: &[&str], password: Option<&str>, archive: &Path, names: Option<&Path>) -> Result<Child, RustyRarError> {
    spawn_first(&["7z", "7zz", "7za"], "p7zip-full", |cmd| {
        cmd.args(args);
        // An empty -p stops 7z from asking for a password.
        cmd.arg(format!("-p{}", password.unwrap_or_default()));
        cmd.args(["-sccUTF-8", "-scsUTF-8", "-spd", "-y"]);
        if let Some(list) = names {
            let mut arg = std::ffi::OsString::from("-i@");
            arg.push(list);
            cmd.arg(arg);
        }
        cmd.arg("--").arg(archive);
    })
}

/// Turns the messages of 7z into our error type.
fn failure(messages: &str, password: Option<&str>) -> RustyRarError {
    let lower = messages.to_lowercase();
    if lower.contains("wrong password") || lower.contains("encrypted archive") {
        return match password {
            Some(_) => RustyRarError::InvalidPassword,
            None => RustyRarError::PasswordRequired,
        };
    }
    if lower.contains("open the file as") || lower.contains("open file as archive") {
        return RustyRarError::UnsupportedFormat("7z cannot open this file as an archive".to_owned());
    }
    let line = messages
        .lines()
        .map(str::trim)
        .find(|l| l.to_uppercase().starts_with("ERROR") && l.len() > 7 && !l.to_uppercase().starts_with("ERRORS"))
        .unwrap_or("7z could not read the archive");
    RustyRarError::Other(line.to_owned())
}

/// 7z refuses links that point outside the archive, and then reports a failure for the whole run.
/// Links are never handed over anyway, so a run where nothing else went wrong is a success.
fn only_links_refused(messages: &str) -> bool {
    let mut errors = messages.lines().map(str::trim).filter(|l| l.starts_with("ERROR")).peekable();
    errors.peek().is_some() && errors.all(|l| l.contains("Dangerous") && l.contains("link"))
}

/// Field "Key = value" records that `7z l -slt` prints.
fn parse_listing(text: &str) -> (String, Vec<Vec<(&str, &str)>>) {
    let (head, body) = text.split_once("\n----------\n").unwrap_or((text, ""));
    let kind = head
        .lines()
        .find_map(|l| l.strip_prefix("Type = "))
        .unwrap_or("Archive")
        .to_uppercase();
    let records = body
        .split("\n\n")
        .map(|r| r.lines().filter_map(|l| l.split_once(" = ").or_else(|| l.strip_suffix(" =").map(|k| (k, "")))).collect::<Vec<_>>())
        .filter(|r: &Vec<_>| !r.is_empty())
        .collect();
    (kind, records)
}

/// Lists a container, and refuses archives that try to write through their own links.
fn list_container(
    vol_set: &VolumeSet,
    password: Option<&str>,
) -> Result<(String, Vec<ArchiveEntry>), RustyRarError> {
    let out = spawn_7z(&["l", "-slt"], password, &vol_set.first_volume, None)?.wait_with_output()?;
    let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    if !out.status.success() {
        let all = format!("{text}\n{}", String::from_utf8_lossy(&out.stderr));
        return Err(failure(&all, password));
    }
    let (kind, records) = parse_listing(&text);
    let fallback = vol_set
        .logical_archive_path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut entries = Vec::new();
    let mut links = Vec::new();
    for record in &records {
        let get = |key: &str| record.iter().find(|(k, _)| *k == key).map(|(_, v)| *v).filter(|v| !v.is_empty());
        let path = get("Path").unwrap_or(&fallback);
        if normalize_archive_entry_path(path)?.is_empty() {
            continue;
        }
        let attributes = get("Attributes").unwrap_or_default();
        let is_dir = get("Folder") == Some("+") || attributes.starts_with('D');
        let entry = make_entry(
            path,
            is_dir,
            get("Size").and_then(|v| v.parse().ok()).unwrap_or(0),
            get("Packed Size").and_then(|v| v.parse().ok()),
            get("Modified").map(|m| m.chars().take(19).collect()),
            get("Encrypted") == Some("+"),
            get("Method").map(str::to_owned),
            get("CRC").and_then(|v| u32::from_str_radix(v, 16).ok()),
        )?;
        let is_link = get("Symbolic Link").is_some()
            || get("Hard Link").is_some()
            || get("Mode").is_some_and(|m| m.starts_with('l'))
            || attributes.split_whitespace().any(|a| a.starts_with('l'));
        if is_link {
            links.push(entry.path.clone());
        }
        entries.push(entry);
    }
    for link in &links {
        let inside = format!("{link}/");
        if let Some(e) = entries.iter().find(|e| e.path.starts_with(&inside)) {
            return Err(RustyRarError::UnsafePath {
                entry: e.path.clone(),
                reason: format!("it would be written through the link '{link}'"),
            });
        }
    }
    Ok((kind, entries))
}

/// Unpacked data of a compressed stream, read from the program that unpacks it.
struct Stream {
    child: Child,
    out: BufReader<ChildStdout>,
    done: bool,
}

impl Stream {
    fn open(ext: &str, archive: &Path) -> Result<Self, RustyRarError> {
        let tool = |name: &'static str| {
            spawn_first(&[name], name, |cmd| {
                cmd.arg("-dc").arg("--").arg(archive);
            })
        };
        let mut child = match ext {
            "lz4" => tool("lz4")?,
            "lz" => tool("lzip")?,
            "lzo" => tool("lzop")?,
            _ => spawn_7z(&["x", "-so", "-bd"], None, archive, None)?,
        };
        // Nobody reads the messages here, and a full pipe would stop the program.
        if let Some(mut err) = child.stderr.take() {
            std::thread::spawn(move || io::copy(&mut err, &mut io::sink()));
        }
        let out = child.stdout.take().ok_or_else(|| RustyRarError::Other("no output pipe".to_owned()))?;
        Ok(Self { child, out: BufReader::with_capacity(256 * 1024, out), done: false })
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.out.read(buf)?;
        if n == 0 && !buf.is_empty() && !self.done {
            self.done = true;
            if !self.child.wait()?.success() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "the compressed data is damaged"));
            }
        }
        Ok(n)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// What the archive is, after a look at its first bytes.
enum Kind {
    Container,
    /// A compressed tar.
    Tar { ext: &'static str, label: String },
    /// One compressed file.
    Single { ext: &'static str, label: String, name: String },
}

fn head_of(path: &Path) -> Vec<u8> {
    let mut head = Vec::new();
    if let Ok(f) = fs::File::open(path) {
        let _ = f.take(16).read_to_end(&mut head);
    }
    head
}

fn classify(vol_set: &VolumeSet) -> Result<Kind, RustyRarError> {
    let path = &vol_set.logical_archive_path;
    let Some((ext, label, short)) = stream_ext(path, &head_of(&vol_set.first_volume)) else {
        return Ok(Kind::Container);
    };
    let name = lower_name(path);
    let named_tar = name.ends_with(&format!(".tar.{ext}")) || short.iter().any(|s| name.ends_with(&format!(".{s}")));
    let is_tar = named_tar || {
        let mut first = Vec::new();
        Stream::open(ext, &vol_set.first_volume)?.take(512).read_to_end(&mut first)?;
        first.get(257..262) == Some(b"ustar")
    };
    if is_tar {
        return Ok(Kind::Tar { ext, label: format!("TAR.{label}") });
    }
    let file = path.file_name().unwrap_or_default().to_string_lossy();
    let name = folder_stem(&file).unwrap_or_else(|| format!("{file}.out"));
    Ok(Kind::Single { ext, label: (*label).to_owned(), name })
}

pub fn list_external(path: &Path, password: Option<&str>) -> Result<ArchiveListing, RustyRarError> {
    let vol_set = resolve_volume_set(path)?;
    let (label, entries) = match classify(&vol_set)? {
        Kind::Container => list_container(&vol_set, password)?,
        Kind::Tar { ext, label } => (label, read_tar_entries(Stream::open(ext, &vol_set.first_volume)?)?),
        Kind::Single { ext, label, name } => {
            // XZ stores the unpacked size. The other programs would have to unpack everything.
            let size = if ext == "xz" {
                list_container(&vol_set, None).ok().and_then(|(_, e)| e.first().map(|e| e.size))
            } else {
                None
            }
            .unwrap_or(vol_set.total_size);
            let method = Some(label.clone());
            (label, vec![make_entry(&name, false, size, Some(vol_set.total_size), None, false, method, None)?])
        }
    };
    let mut listing = build_listing_from_volumes(&vol_set, ArchiveFormat::External, entries)?;
    listing.format_label = listing.format_label.replacen(ArchiveFormat::External.label(), &label, 1);
    Ok(listing)
}

/// Runs 7z to its end while it reports the percentage, and stops it on a cancel.
fn run_7z(
    mut child: Child,
    password: Option<&str>,
    total: u64,
    tracker: &ProgressTracker,
    cancel: &CancelToken,
) -> Result<(), RustyRarError> {
    let mut err = child.stderr.take();
    let messages = std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(e) = err.as_mut() {
            let _ = e.read_to_end(&mut text);
        }
        String::from_utf8_lossy(&text).into_owned()
    });
    let (tx, rx) = channel::<u64>();
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let (mut buf, mut number) = ([0u8; 4096], None::<u64>);
            while let Ok(n @ 1..) = out.read(&mut buf) {
                for &b in &buf[..n] {
                    if b.is_ascii_digit() {
                        number = Some((number.unwrap_or(0) * 10 + u64::from(b - b'0')).min(1000));
                    } else if let Some(percent) = number.take().filter(|_| b == b'%') {
                        let _ = tx.send(percent.min(100));
                    }
                }
            }
        });
    }
    let mut counted = 0u64;
    let mut stop = None;
    loop {
        if let Err(e) = cancel.check() {
            let _ = child.kill();
            stop = Some(e);
            break;
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(percent) => {
                let now = (u128::from(total) * u128::from(percent) / 100) as u64;
                if now > counted {
                    tracker.inc_bytes(now - counted);
                    counted = now;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = child.wait()?;
    let messages = messages.join().unwrap_or_default();
    if let Some(e) = stop {
        return Err(e);
    }
    if !status.success() && !only_links_refused(&messages) {
        return Err(failure(&messages, password));
    }
    tracker.inc_bytes(total - counted);
    Ok(())
}

/// Lets the owner read, change and delete a file that a disk image marked read-only.
#[cfg(unix)]
fn make_writable(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let add = if meta.is_dir() { 0o700 } else { 0o600 };
    let mode = (meta.permissions().mode() & 0o777) | add;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn make_writable(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    let mut perms = meta.permissions();
    perms.set_readonly(false);
    fs::set_permissions(path, perms)
}

/// Moves the wanted files from the private folder to the destination.
fn move_out(
    dir: &Path,
    rel: &str,
    dest: &Path,
    selected: &[String],
    overwrite: bool,
    mark: &ZoneMark,
    tracker: &ProgressTracker,
    cancel: &CancelToken,
) -> Result<(), RustyRarError> {
    make_writable(dir, &fs::symlink_metadata(dir)?)?;
    let items = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    for item in items {
        cancel.check()?;
        let name = item.file_name().to_string_lossy().into_owned();
        let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        let meta = fs::symlink_metadata(item.path())?;
        if meta.is_dir() {
            if matches_selection(&path, selected) {
                fs::create_dir_all(sanitize_extract_path(dest, &path)?)?;
            }
            move_out(&item.path(), &path, dest, selected, overwrite, mark, tracker, cancel)?;
            continue;
        }
        // Links and device files are left out, as in tar archives.
        if !meta.is_file() || !matches_selection(&path, selected) {
            continue;
        }
        let target = sanitize_extract_path(dest, &path)?;
        if target.exists() && !overwrite {
            return Err(RustyRarError::AlreadyExists(target.display().to_string()));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        make_writable(&item.path(), &meta)?;
        fs::rename(item.path(), &target)?;
        mark.apply(&target);
        tracker.set_current_file(&path);
        tracker.inc_files(1);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn extract_external(
    archive_path: &Path,
    dest_dir: &Path,
    password: Option<&str>,
    selected: &[String],
    overwrite: bool,
    mark: &ZoneMark,
    tracker: &ProgressTracker,
    cancel: &CancelToken,
) -> Result<OperationSummary, RustyRarError> {
    cancel.check()?;
    let vol_set = resolve_volume_set(archive_path)?;
    fs::create_dir_all(dest_dir)?;
    match classify(&vol_set)? {
        Kind::Tar { ext, .. } => {
            return extract_tar_stream(
                Stream::open(ext, &vol_set.first_volume)?,
                dest_dir,
                ArchiveFormat::External,
                vol_set.volume_count(),
                selected,
                overwrite,
                mark,
                tracker,
                cancel,
            );
        }
        Kind::Single { ext, name, .. } => {
            let target = sanitize_extract_path(dest_dir, &name)?;
            if target.exists() && !overwrite {
                return Err(RustyRarError::AlreadyExists(target.display().to_string()));
            }
            tracker.set_totals(1, vol_set.total_size);
            tracker.set_current_file(&name);
            let mut stream = Stream::open(ext, &vol_set.first_volume)?;
            // Written under another name first, so damaged data never replaces a good file.
            let part = tempfile::Builder::new().prefix(".rustyrar-").tempdir_in(dest_dir)?;
            let part_file = part.path().join("data");
            let mut out = TrackedWriter::new(BufWriter::new(fs::File::create(&part_file)?), tracker, cancel);
            io::copy(&mut stream, &mut out)?;
            out.flush()?;
            fs::rename(&part_file, &target)?;
            mark.apply(&target);
            tracker.inc_files(1);
        }
        Kind::Container => {
            let (_, entries) = list_container(&vol_set, password)?;
            let wanted = entries.iter().filter(|e| !e.is_dir && matches_selection(&e.path, selected));
            let (files, bytes) = wanted.fold((0, 0u64), |(f, b), e| (f + 1, b.saturating_add(e.size)));
            tracker.set_totals(files, bytes);
            let staging = tempfile::Builder::new().prefix(".rustyrar-").tempdir_in(dest_dir)?;
            let out = staging.path().join("out");
            fs::create_dir(&out)?;
            let list = staging.path().join("names");
            let names = (!selected.is_empty()).then_some(list.as_path());
            if let Some(list) = names {
                fs::write(list, selected.join("\n"))?;
            }
            let mut into = String::from("-o");
            into.push_str(&out.to_string_lossy());
            let child = spawn_7z(&["x", "-bso0", "-bsp1", &into], password, &vol_set.first_volume, names)?;
            let result = run_7z(child, password, bytes, tracker, cancel);
            let result = result.and_then(|()| {
                move_out(&out, "", dest_dir, selected, overwrite, mark, tracker, cancel)
            });
            if result.is_err() {
                // Read-only folders of a disk image would stop the clean-up.
                let _ = open_up(&out);
            }
            result?;
        }
    }
    tracker.finish();
    let snap = tracker.snapshot();
    Ok(OperationSummary {
        output_path: dest_dir.to_path_buf(),
        format: ArchiveFormat::External,
        files_processed: snap.files_done,
        bytes_processed: snap.bytes_done,
        elapsed_ms: snap.elapsed_ms,
        average_speed_mb_s: snap.speed_mb_s,
        volume_count: vol_set.volume_count(),
        unmarked_files: 0,
    })
}

fn open_up(dir: &Path) -> io::Result<()> {
    make_writable(dir, &fs::symlink_metadata(dir)?)?;
    for item in fs::read_dir(dir)?.flatten() {
        if item.file_type()?.is_dir() {
            open_up(&item.path())?;
        }
    }
    Ok(())
}

pub fn test_external(
    archive_path: &Path,
    password: Option<&str>,
    tracker: &ProgressTracker,
    cancel: &CancelToken,
) -> Result<TestSummary, RustyRarError> {
    cancel.check()?;
    let vol_set = resolve_volume_set(archive_path)?;
    let (files, bytes) = match classify(&vol_set)? {
        Kind::Tar { ext, .. } => {
            let mut stream = Stream::open(ext, &vol_set.first_volume)?;
            let sum = test_tar_stream(&mut stream, &vol_set.first_volume, ArchiveFormat::External, tracker, cancel)?;
            // The checksum of the stream comes after the end of the tar.
            io::copy(&mut stream, &mut io::sink())?;
            return Ok(sum);
        }
        Kind::Single { ext, .. } => {
            let mut sink = TrackedWriter::new(io::sink(), tracker, cancel);
            (1, io::copy(&mut Stream::open(ext, &vol_set.first_volume)?, &mut sink)?)
        }
        Kind::Container => {
            let (_, entries) = list_container(&vol_set, password)?;
            let files = entries.iter().filter(|e| !e.is_dir).count() as u64;
            let bytes = entries.iter().map(|e| e.size).sum();
            tracker.set_totals(files, bytes);
            let child = spawn_7z(&["t", "-bso0", "-bsp1"], password, &vol_set.first_volume, None)?;
            run_7z(child, password, bytes, tracker, cancel)?;
            (files, bytes)
        }
    };
    tracker.inc_files(files);
    tracker.finish();
    Ok(TestSummary {
        archive_path: vol_set.first_volume,
        format: ArchiveFormat::External,
        files_tested: files,
        bytes_verified: bytes,
        elapsed_ms: tracker.elapsed().as_millis() as u64,
        ok: true,
    })
}

pub fn preview_external(
    archive_path: &Path,
    entry_path: &str,
    password: Option<&str>,
) -> Result<PreviewContent, RustyRarError> {
    let vol_set = resolve_volume_set(archive_path)?;
    let max = max_preview_bytes_for_entry(entry_path);
    let limit = (max + 1) as u64;
    let mut buf = Vec::new();
    match classify(&vol_set)? {
        Kind::Tar { ext, .. } => {
            return read_tar_entry_preview(Stream::open(ext, &vol_set.first_volume)?, entry_path, max);
        }
        Kind::Single { ext, .. } => {
            Stream::open(ext, &vol_set.first_volume)?.take(limit).read_to_end(&mut buf)?;
            let total = buf.len() as u64;
            Ok(build_preview(entry_path, &buf, total))
        }
        Kind::Container => {
            let (_, entries) = list_container(&vol_set, password)?;
            let entry = entries
                .iter()
                .find(|e| e.path == entry_path && !e.is_dir)
                .ok_or_else(|| RustyRarError::EntryNotFound(entry_path.to_owned()))?;
            if entry.encrypted && password.is_none() {
                return Err(RustyRarError::PasswordRequired);
            }
            let list = tempfile::NamedTempFile::new()?;
            fs::write(list.path(), entry_path)?;
            let mut child = spawn_7z(&["x", "-so", "-bd"], password, &vol_set.first_volume, Some(list.path()))?;
            drop(child.stderr.take());
            if let Some(out) = child.stdout.take() {
                out.take(limit).read_to_end(&mut buf)?;
            }
            let _ = child.kill();
            let _ = child.wait();
            Ok(build_preview(entry_path, &buf, entry.size))
        }
    }
}

/// Extensions that the "Open" dialog offers besides the built-in formats.
pub fn extensions() -> Vec<&'static str> {
    let streams = STREAMS.iter().flat_map(|(ext, _, short)| std::iter::once(*ext).chain(short.iter().copied()));
    let mut all: Vec<_> = CONTAINER_EXTS.iter().copied().chain(streams).collect();
    // `file.tar.Z` is written with a capital letter.
    all.push("Z");
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems_drop_compound_extensions() {
        for (name, stem) in [("a.tar.xz", "a"), ("a.b.TBZ2", "a.b"), ("log.bz2", "log"), ("x.tar.Z", "x")] {
            assert_eq!(folder_stem(name).as_deref(), Some(stem), "{name}");
        }
        assert_eq!(folder_stem("photo.iso"), None);
    }

    #[test]
    fn refused_links_are_no_failure() {
        let link = "ERROR: Dangerous link path was ignored : lnk : /tmp\n";
        assert!(only_links_refused(link));
        assert!(!only_links_refused(&format!("{link}ERROR: CRC Failed : a.txt\n")));
        assert!(!only_links_refused(""));
    }

    #[test]
    fn listing_records_are_parsed() {
        let text = "7-Zip\n\n--\nPath = a.iso\nType = Iso\n\n----------\nPath = Dữ liệu\nFolder = +\nSize =\n\nPath = Dữ liệu/x = y.txt\nFolder = -\nSize = 5\n\n";
        let (kind, records) = parse_listing(text);
        assert_eq!(kind, "ISO");
        assert_eq!(records.len(), 2);
        assert_eq!(records[1][0], ("Path", "Dữ liệu/x = y.txt"));
        assert_eq!(records[0][2], ("Size", ""));
    }
}
