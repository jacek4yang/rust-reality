//! Process-log retention for Native failure diagnostics: copies only on
//! unwind, only the allowlisted log names, and only when a destination is set.

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rr-qual-diag-{}-{}-{}",
        std::process::id(),
        prefix,
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_sample(root: &std::path::Path) {
    fs::write(root.join("xray-client.log"), b"xray process log").unwrap();
    fs::write(root.join("landing.log"), b"landing process log").unwrap();
    fs::write(root.join("entry.log"), b"entry process log").unwrap();
    fs::write(root.join("client.json"), b"{\"not\":\"a process log\"}").unwrap();
    fs::write(root.join("key.pem"), b"not-a-key-but-must-not-be-copied").unwrap();
}

#[test]
fn retain_is_noop_when_not_unwinding() {
    let root = unique_dir("pass");
    let dest = unique_dir("dest-pass");
    write_sample(&root);
    common::retain_process_logs_if(&root, Some(&dest), false);
    assert!(
        dest.read_dir().unwrap().next().is_none(),
        "passing tests must not publish process logs"
    );
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&dest);
}

#[test]
fn retain_is_noop_when_destination_is_unset() {
    let root = unique_dir("noenv");
    let dest = unique_dir("dest-noenv");
    write_sample(&root);
    common::retain_process_logs_if(&root, None, true);
    assert!(
        dest.read_dir().unwrap().next().is_none(),
        "unset env (local/default runs) must not copy logs"
    );
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&dest);
}

#[test]
fn retain_copies_process_logs_only_on_unwind() {
    let root = unique_dir("fail");
    let dest = unique_dir("dest-fail");
    write_sample(&root);
    common::retain_process_logs_if(&root, Some(&dest), true);
    let published = dest.join(root.file_name().unwrap());
    assert_eq!(
        fs::read_to_string(published.join("xray-client.log")).unwrap(),
        "xray process log"
    );
    assert_eq!(
        fs::read_to_string(published.join("landing.log")).unwrap(),
        "landing process log"
    );
    assert_eq!(
        fs::read_to_string(published.join("entry.log")).unwrap(),
        "entry process log"
    );
    assert!(
        !published.join("client.json").exists(),
        "configs must not be copied"
    );
    assert!(
        !published.join("key.pem").exists(),
        "keys must not be copied"
    );
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&dest);
}

#[test]
fn retain_on_failure_is_noop_when_the_env_is_unset() {
    let root = unique_dir("env");
    write_sample(&root);
    // Default/local runs do not set RR_QUALIFICATION_DIAG.
    common::retain_process_logs_on_failure(&root);
    let _ = fs::remove_dir_all(&root);
}
