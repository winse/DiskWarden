//! 仅在单元测试中启用。父进程只终止自己启动的同一测试，不按名称或 PID 操作进程。
#![cfg(test)]

use super::{copy_cursor_backup_to, recovery_paths, replace_db, verify_file};
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::same_vol_trash::{
    lock_trash_entry, purge_expired_trash, purge_same_volume_trash_entry, reconcile_trash,
    restore_from_same_volume_trash,
};
use rusqlite::{Connection, OpenFlags};
use std::env;
use std::fs;
use std::path::Path;
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

const PHASE: &str = "DISKWARDEN_CURSOR_TEST_CHILD_PHASE";
const ROOT: &str = "DISKWARDEN_CURSOR_TEST_CHILD_ROOT";

pub(super) fn checkpoint(phase: &str) {
    if env::var(PHASE).as_deref() != Ok(phase) {
        return;
    }
    let root = env::var_os(ROOT).expect("missing test directory");
    fs::File::create_new(Path::new(&root).join("paused")).unwrap();
    // 父进程自身若意外退出，子进程也不会无限等待。
    thread::sleep(Duration::from_secs(60));
    panic!("parent did not stop the fixture at {phase}");
}

fn child(root: &Path, external: bool) {
    let audit = AuditStore::new(root.join("operations.db"));
    let source = root.join("source.db");
    let rebuilt = root.join("rebuilt.tmp");
    let backups = root.join("external");
    for (path, version) in [(&source, "old"), (&rebuilt, "new")] {
        fs::File::create_new(path).unwrap();
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY,value TEXT);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY,value TEXT);",
        )
        .unwrap();
        db.execute("INSERT INTO ItemTable VALUES ('version',?1)", [version])
            .unwrap();
    }
    let rec = replace_db(
        &source,
        &rebuilt,
        external.then_some(backups.as_path()),
        Some(&audit),
        "cursor-process-test",
        48,
        &verify_file(&source).unwrap(),
        &verify_file(&rebuilt).unwrap(),
    )
    .unwrap();
    restore_from_same_volume_trash(&rec.id, &audit).unwrap();
    panic!("the selected checkpoint was not reached");
}

struct FixtureProcess(Child);

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        // 断言失败也必须回收，且只持有本次 spawn 返回的 Child。
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn version(path: &Path) -> Option<String> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    db.query_row("SELECT value FROM ItemTable WHERE key='version'", [], |r| {
        r.get(0)
    })
    .ok()
}

fn exercise(phase: &str, external: bool) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    if external {
        fs::create_dir(root.join("external")).unwrap();
    }
    let full = concat!(module_path!(), "::cursor_restore_process_stop");
    let test_name = full.split_once("::").unwrap().1;
    let mut worker = FixtureProcess(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .current_dir(root)
            .stdout(std::process::Stdio::null())
            .env(ROOT, root)
            .env(PHASE, phase)
            .env("DISKWARDEN_DATA_DIR", root)
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(30);
    while !root.join("paused").is_file() {
        assert!(
            worker.0.try_wait().unwrap().is_none(),
            "{phase}/{external}: child exited"
        );
        assert!(
            Instant::now() < deadline,
            "{phase}/{external}: checkpoint timed out"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let audit = AuditStore::new(root.join("operations.db"));
    let rows = audit.list_trash_entries(false, 2);
    assert_eq!(rows.len(), 1);
    let live = &rows[0];
    assert!(
        !Path::new(&live.original_path).exists(),
        "{phase}/{external}"
    );
    assert!(lock_trash_entry(&audit, &live.id).is_err());
    reconcile_trash(&audit).unwrap();
    assert_eq!(audit.get_trash_entry(&live.id).unwrap().status, live.status);

    worker.0.kill().unwrap();
    assert!(!worker.0.wait().unwrap().success());
    drop(worker);
    reconcile_trash(&audit).unwrap();
    let mut rec = audit.get_trash_entry(&live.id).unwrap();
    assert_eq!(rec.status, "needs_recovery", "{phase}/{external}");
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    if !external {
        rec.expires_at = "2001-01-01T00:00:00Z".into();
        audit.insert_trash_entry(&rec).unwrap();
    }
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
    assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
    assert_eq!(version(Path::new(&rec.trash_path)).as_deref(), Some("old"));
    let candidates = recovery_paths(&audit, &rec);
    assert!(
        candidates
            .iter()
            .any(|p| version(p).as_deref() == Some("new")),
        "{phase}/{external}: rebuilt database not listed: {candidates:?}"
    );
    if phase == "replace" {
        let out = root.join("saved.db");
        copy_cursor_backup_to(&rec.id, &audit, &out).unwrap();
        assert_eq!(version(&out).as_deref(), Some("old"));
    }
    assert!(!Path::new(&rec.original_path).exists());
    assert_eq!(
        audit.get_trash_entry(&rec.id).unwrap().status,
        "needs_recovery"
    );
}

#[test]
fn cursor_restore_process_stop() {
    if let Some(root) = env::var_os(ROOT) {
        let root = Path::new(&root);
        assert_eq!(
            fs::canonicalize(root).unwrap(),
            fs::canonicalize(".").unwrap()
        );
        child(root, root.join("external").is_dir());
        return;
    }
    for phase in ["replace", "restore"] {
        for external in [false, true] {
            exercise(phase, external);
        }
    }
}
