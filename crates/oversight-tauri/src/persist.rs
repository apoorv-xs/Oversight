//! Atomic `%APPDATA%\oversight-rs\` persistence with Defender-safe retry loop
//! (`MoveFileExW` + `.bak` fallback) and `%LOCALAPPDATA%\oversight-rs\logs\panic.log`.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn appdata_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata).join("oversight-rs")
    } else {
        PathBuf::from("oversight-data")
    }
}

pub fn local_log_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("oversight-rs").join("logs")
    } else {
        PathBuf::from("oversight-logs")
    }
}

/// Install a panic hook writing details to `%LOCALAPPDATA%\oversight-rs\logs\panic.log`.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let dir = local_log_dir();
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("panic.log");
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = format!("[unix={ts}] PANIC: {info}\n");
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            let _ = f.write_all(line.as_bytes());
            let _ = f.sync_all();
        }
        default_hook(info);
    }));
}

/// Atomically persist bytes to `target` using:
/// temp file in same directory -> `sync_all()` -> `.bak` backup ->
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with
/// `20 x 10ms` retry loop to survive transient Defender/AV locks.
pub fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "Target path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;

    let tmp_path = parent.join(format!(
        "{}.tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state")
    ));
    let bak_path = parent.join(format!(
        "{}.bak",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state")
    ));

    {
        let mut f = File::create(&tmp_path).map_err(|e| format!("tmp create failed: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("tmp write failed: {e}"))?;
        f.sync_all().map_err(|e| format!("tmp sync failed: {e}"))?;
    }

    if target.exists() {
        let _ = fs::copy(target, &bak_path);
    }

    let mut last_err = String::new();
    for _ in 0..20 {
        match replace_file_atomic(&tmp_path, target) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    Err(format!("atomic_write exhausted retries: {last_err}"))
}

/// Load bytes from `target`, falling back to `target.bak` if primary is corrupt or missing.
pub fn read_with_bak_fallback(target: &Path) -> Option<String> {
    if let Ok(text) = fs::read_to_string(target) {
        if !text.trim().is_empty() {
            return Some(text);
        }
    }
    let bak_path = target.with_file_name(format!(
        "{}.bak",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state")
    ));
    fs::read_to_string(bak_path).ok().filter(|t| !t.trim().is_empty())
}

#[cfg(target_os = "windows")]
fn replace_file_atomic(src: &Path, dst: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();

    unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|e| format!("MoveFileExW failed: {e}"))
    }
}

#[cfg(not(target_os = "windows"))]
fn replace_file_atomic(src: &Path, dst: &Path) -> Result<(), String> {
    fs::rename(src, dst).map_err(|e| format!("rename failed: {e}"))
}
