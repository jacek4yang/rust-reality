//! Failure-only process-log retention for Native qualification diagnostics.
//!
//! `DirGuard` calls [`retain_process_logs_on_failure`], which copies process
//! logs (not configs or keys) into `RR_QUALIFICATION_DIAG` only while a test
//! is unwinding. Unset env (local/default runs) is a no-op.

use std::fs;
use std::path::Path;

const PROCESS_LOGS: &[&str] = &["xray-client.log", "landing.log", "entry.log"];

/// Copy allowlisted process logs into `RR_QUALIFICATION_DIAG` on panic/unwind.
pub(crate) fn retain_process_logs_on_failure(root: &Path) {
    retain_process_logs_if(
        root,
        std::env::var("RR_QUALIFICATION_DIAG")
            .ok()
            .filter(|value| !value.is_empty())
            .as_deref()
            .map(Path::new),
        std::thread::panicking(),
    );
}

/// Testable core: copy only when `unwinding` is set and a destination exists.
pub(crate) fn retain_process_logs_if(root: &Path, dest_root: Option<&Path>, unwinding: bool) {
    if !unwinding {
        return;
    }
    let Some(dest_root) = dest_root else {
        return;
    };
    let name = root
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("unnamed"));
    let dest = dest_root.join(name);
    if fs::create_dir_all(&dest).is_err() {
        return;
    }
    for file in PROCESS_LOGS {
        let src = root.join(file);
        if src.is_file() {
            let _ = fs::copy(&src, dest.join(file));
        }
    }
}
