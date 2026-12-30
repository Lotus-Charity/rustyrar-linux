//! Private scratch folders for files that are opened or dragged out of an archive.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn root() -> PathBuf {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")));
    match cache {
        Some(c) => c.join("rustyrar").join("tmp"),
        None => std::env::temp_dir().join("rustyrar-tmp"),
    }
}

/// Creates a new empty folder that only this user can read. `kind` is "open" or "drag".
pub fn create(kind: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = root().join(format!("{kind}-{}-{nanos}", std::process::id()));
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    Ok(dir)
}

/// Removes old scratch folders, but never one that a program still has a file open in.
/// A drop target may still be copying, and a viewer may still show the file, so both get time.
pub fn sweep() {
    let Ok(dirs) = std::fs::read_dir(root()) else {
        return;
    };
    let old: Vec<PathBuf> = dirs
        .flatten()
        .filter(|d| {
            let keep = if d.file_name().to_string_lossy().starts_with("drag-") {
                Duration::from_secs(10 * 60)
            } else {
                Duration::from_secs(24 * 60 * 60)
            };
            d.metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > keep)
        })
        .map(|d| d.path())
        .collect();
    if old.is_empty() {
        return;
    }
    let in_use = open_files();
    for dir in old {
        if !in_use.iter().any(|f| f.starts_with(&dir)) {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn open_files() -> Vec<PathBuf> {
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    procs
        .flatten()
        .filter_map(|p| std::fs::read_dir(p.path().join("fd")).ok())
        .flat_map(|fds| fds.flatten())
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn open_files() -> Vec<PathBuf> {
    Vec::new()
}

/// `file://` URI with every byte outside the unreserved set percent-encoded.
#[cfg(target_os = "linux")]
pub fn file_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Opens a file with the desktop's default program and waits for the launcher to report.
pub fn open_with_default_app(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let mut cmd = std::process::Command::new("xdg-open");
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(windows)]
    let mut cmd = std::process::Command::new("explorer.exe");
    let status = cmd.arg(path).status().map_err(|e| e.to_string())?;
    // explorer.exe returns 1 even when it worked.
    if status.success() || cfg!(windows) {
        Ok(())
    } else {
        Err(format!("exit code {}", status.code().unwrap_or(-1)))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn uri_is_percent_encoded() {
        assert_eq!(
            super::file_uri(std::path::Path::new("/tmp/Báo giá #1.txt")),
            "file:///tmp/B%C3%A1o%20gi%C3%A1%20%231.txt"
        );
    }
}
