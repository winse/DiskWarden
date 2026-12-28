//! 独立的合成 SQLite 样本，不使用真实 Cursor 配置或聊天记录。
use diskwarden::foundation::audit_store::{AuditStore, TrashEntryRecord};
use diskwarden::foundation::executor::cursor_db_prune::{
    copy_cursor_backup_to, prune_and_rebuild_cursor_state_db,
};
use diskwarden::foundation::executor::same_vol_trash::{
    purge_expired_trash, purge_same_volume_trash_entry, reconcile_trash,
    restore_from_same_volume_trash, restore_from_same_volume_trash_audited,
};
use diskwarden::diff_store::DiffStore;
use diskwarden::models::{DiffItem, DiffReport};
use rusqlite::{Connection, OpenFlags};
use std::fs;
use std::path::{Path, PathBuf};

fn sample(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    let con = Connection::open(&path).unwrap();
    con.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
         CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
         CREATE TABLE composerHeaders(composerId TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE sqliteCache (key TEXT PRIMARY KEY, value TEXT);
         INSERT INTO ItemTable VALUES ('theme','blue');
         INSERT INTO cursorDiskKV VALUES ('composerDraft:d1','draft');
         INSERT INTO cursorDiskKV VALUES ('bubbleId:s1:b1','old message');
         INSERT INTO cursorDiskKV VALUES ('agentKv:b1',zeroblob(131072));
         INSERT INTO composerHeaders VALUES ('s1','header');
         INSERT INTO sqliteCache VALUES ('keep','user table');
         PRAGMA wal_checkpoint(TRUNCATE);"
    ).unwrap();
    path
}

fn check(path: &Path, expected_theme: &str, original: bool) {
    let con = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let text = |sql| con.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
    assert_eq!(text("PRAGMA integrity_check"), "ok");
    assert_eq!(text("SELECT value FROM ItemTable WHERE key='theme'"), expected_theme);
    assert_eq!(text("SELECT value FROM composerHeaders WHERE composerId='s1'"), "header");
    assert_eq!(text("SELECT value FROM sqliteCache WHERE key='keep'"), "user table");
    assert_eq!(text("SELECT value FROM cursorDiskKV WHERE key='composerDraft:d1'"), "draft");
    let message: i64 = con.query_row(
        "SELECT count(*) FROM cursorDiskKV WHERE key='bubbleId:s1:b1' AND value='old message'",
        [], |r| r.get(0),
    ).unwrap();
    assert_eq!(message, if original { 1 } else { 0 });
}

#[test]
fn cursor_migration_ledger_requires_every_target_to_be_complete() {
    use diskwarden::foundation::executor::cursor_db_prune::is_cursor_agent_host_migration_completed;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.vscdb");
    fs::write(&db, b"placeholder").unwrap();
    let ledger = dir.path().join("agent-host-import-ledger.json");

    fs::write(&ledger, r#"{"targets":{"molten-local":{"completed":true}}}"#).unwrap();
    assert!(is_cursor_agent_host_migration_completed(&db));
    fs::write(
        &ledger,
        r#"{"targets":{"molten-local":{"completed":true},"remote":{"completed":false}}}"#,
    )
    .unwrap();
    assert!(!is_cursor_agent_host_migration_completed(&db));
    fs::write(&ledger, r#"{"targets":{"remote":{}}}"#).unwrap();
    assert!(!is_cursor_agent_host_migration_completed(&db));
    fs::write(&ledger, b"not-json").unwrap();
    assert!(!is_cursor_agent_host_migration_completed(&db));
}

fn prune(audit: &AuditStore, path: &Path, backup: Option<&Path>) -> TrashEntryRecord {
    let result = prune_and_rebuild_cursor_state_db(path, backup, Some(audit), "op", 48, false)
        .unwrap();
    assert_eq!(result.saved_bytes, 0);
    let rec = audit.get_trash_entry(&result.trash_id.unwrap()).unwrap();
    assert_eq!(rec.status, "staged");
    assert_eq!(Path::new(&rec.original_path), path);
    assert_eq!(Some(rec.trash_path.clone()), result.backup_path);
    rec
}

// 在无活跃连接的情况下复现已提交、尚未写回主文件的数据库。
// 快照只复制本测试独占的、没有并发写入的两份文件。
fn leave_committed_wal(path: &Path) {
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let main = fs::read(path).unwrap();
    let con = Connection::open(path).unwrap();
    con.execute_batch(
        "PRAGMA wal_autocheckpoint=0;
         UPDATE ItemTable SET value='cyan' WHERE key='theme';"
    ).unwrap();
    let committed = fs::read(&wal).unwrap();
    assert!(!committed.is_empty());
    assert_eq!(fs::read(path).unwrap(), main);
    drop(con);
    fs::write(path, &main).unwrap();
    fs::write(&wal, committed).unwrap();
}

#[test]
fn cursor_restore_preserves_extra_nullable_kv_columns() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample(dir.path(), "copy.db");
    let audit = AuditStore::new(dir.path().join("operations.db"));
    Connection::open(&path).unwrap().execute_batch(
        "ALTER TABLE cursorDiskKV ADD COLUMN tag TEXT;
         ALTER TABLE cursorDiskKV ADD COLUMN [extra data] BLOB;
         UPDATE cursorDiskKV SET tag='keep', [extra data]=X'00FF' WHERE key='composerDraft:d1';
         INSERT INTO cursorDiskKV(key,value) VALUES ('composerDraft:d2','draft2');"
    ).unwrap();
    let check_extra = |p: &Path| {
        let db = Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count: i64 = db.query_row(
            "SELECT count(*) FROM cursorDiskKV WHERE
                (key='composerDraft:d1' AND tag='keep' AND [extra data]=X'00FF') OR
                (key='composerDraft:d2' AND tag IS NULL AND [extra data] IS NULL)",
            [], |r| r.get(0),
        ).unwrap();
        assert_eq!(count, 2, "{}", p.display());
    };
    let rec = prune(&audit, &path, None);
    check(&path, "blue", false);
    check_extra(&path);
    check_extra(Path::new(&rec.trash_path));
    restore_from_same_volume_trash(&rec.id, &audit).unwrap();
    check(&path, "blue", true);
    check_extra(&path);
}

#[test]
fn cursor_restore_same_volume_and_committed_wal() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample(dir.path(), "copy.db");
    let audit = AuditStore::new(dir.path().join("operations.db"));
    leave_committed_wal(&path);
    let rec = prune(&audit, &path, None);
    check(&path, "cyan", false);
    check(Path::new(&rec.trash_path), "cyan", true);
    let (result, report) = restore_from_same_volume_trash_audited(&rec.id, &audit, "test");
    assert_eq!(result.unwrap().status, "restored");
    assert!(report.audit_error.is_none());
    assert_eq!(report.total_saved_disk_bytes, 0);
    check(&path, "cyan", true);
    assert!(!Path::new(&rec.trash_path).exists());
    let held = path.with_file_name(format!("state.vscdb.before-restore.{}", rec.id));
    check(&held, "cyan", false);
    assert!(restore_from_same_volume_trash(&rec.id, &audit).is_err());
}

#[test]
fn cursor_restore_two_external_backups_unique_and_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("backup");
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let first = sample(dir.path(), "first.db");
    let second = sample(dir.path(), "second.db");
    let a = prune(&audit, &first, Some(&backup));
    let b = prune(&audit, &second, Some(&backup));
    assert_ne!(a.id, b.id);
    assert_ne!(a.trash_path, b.trash_path);
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
    for (rec, path) in [(a, first), (b, second)] {
        assert_eq!(rec.expires_at, "never");
        assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
        check(&path, "blue", false);
        restore_from_same_volume_trash(&rec.id, &audit).unwrap();
        check(&path, "blue", true);
        check(Path::new(&rec.trash_path), "blue", true);
    }
}

#[test]
fn cursor_restore_rejects_same_length_change_and_wal_only_change() {
    for wal in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditStore::new(dir.path().join("operations.db"));
        let path = sample(dir.path(), "state.vscdb");
        let rec = prune(&audit, &path, None);
        let before = fs::read(&path).unwrap();
        if wal {
            leave_committed_wal(&path);
            assert_eq!(fs::read(&path).unwrap(), before);
        } else {
            let con = Connection::open(&path).unwrap();
            con.execute_batch(
                "UPDATE ItemTable SET value='cyan' WHERE key='theme';
                 PRAGMA wal_checkpoint(TRUNCATE);"
            ).unwrap();
            drop(con);
            assert_ne!(fs::read(&path).unwrap(), before);
            assert_eq!(fs::metadata(&path).unwrap().len(), before.len() as u64);
        }
        let err = restore_from_same_volume_trash(&rec.id, &audit).unwrap_err();
        assert!(err.contains(if wal { "日志" } else { "变化" }), "{err}");
        let mut blocked = audit.get_trash_entry(&rec.id).unwrap();
        assert_eq!(blocked.status, "restore_conflict");
        blocked.expires_at = "2001-01-01T00:00:00Z".into();
        audit.insert_trash_entry(&blocked).unwrap();
        assert_eq!(purge_expired_trash(&audit, false).0, 0);
        check(&path, "cyan", false);
        check(Path::new(&rec.trash_path), "blue", true);
    }
}

#[test]
fn cursor_restore_missing_backup_and_occupied_swap_location_preserve_both() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let path = sample(dir.path(), "state.vscdb");
    let rec = prune(&audit, &path, None);
    let hidden = dir.path().join("offline.db");
    let backup = Path::new(&rec.trash_path);
    fs::rename(backup, &hidden).unwrap();
    assert!(restore_from_same_volume_trash(&rec.id, &audit).is_err());
    check(&path, "blue", false);
    fs::rename(&hidden, backup).unwrap();
    let held = path.with_file_name(format!("state.vscdb.before-restore.{}", rec.id));
    fs::write(&held, b"occupied").unwrap();
    assert!(restore_from_same_volume_trash(&rec.id, &audit).is_err());
    assert_eq!(fs::read(held).unwrap(), b"occupied");
    check(&path, "blue", false);
    check(backup, "blue", true);
}

#[test]
fn cursor_restore_external_final_status_failure_retains_both_versions() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let path = sample(dir.path(), "source.db");
    Connection::open(&audit.db_path).unwrap().execute_batch(
        "CREATE TRIGGER deny_final_status BEFORE UPDATE ON trash_entries
         WHEN NEW.status='staged' BEGIN SELECT RAISE(ABORT, 'interrupted'); END;"
    ).unwrap();
    let err = prune_and_rebuild_cursor_state_db(
        &path, Some(&dir.path().join("backups")), Some(&audit), "op", 48, false,
    ).unwrap_err();
    assert!(err.contains("needs_recovery"), "{err}");
    reconcile_trash(&audit).unwrap();
    let rec = audit.list_trash_entries(false, 1).pop().unwrap();
    assert_eq!(rec.status, "needs_recovery");
    check(&path, "blue", false);
    check(Path::new(&rec.trash_path), "blue", true);
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
}

#[test]
fn cursor_restore_copy_recovers_from_truncated_marker_using_plan() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let current = sample(dir.path(), "source.db");
    Connection::open(&audit.db_path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER deny_final_status BEFORE UPDATE ON trash_entries
             WHEN NEW.status='staged' BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
        )
        .unwrap();
    let err = prune_and_rebuild_cursor_state_db(
        &current,
        Some(&dir.path().join("backups")),
        Some(&audit),
        "op-marker",
        48,
        false,
    )
    .unwrap_err();
    assert!(err.contains("needs_recovery"), "{err}");
    reconcile_trash(&audit).unwrap();
    let rec = audit
        .list_trash_entries(false, 10)
        .into_iter()
        .find(|r| r.operation_id == "op-marker")
        .unwrap();
    assert_eq!(rec.status, "needs_recovery");
    fs::write(
        format!("{}.cursor-restore.json", rec.trash_path),
        b"{\"id\":",
    )
    .unwrap();
    let dst = dir.path().join("recovered").join("saved.db");
    copy_cursor_backup_to(&rec.id, &audit, &dst).unwrap();
    check(&dst, "blue", true);
    check(&current, "blue", false);
}

#[test]
fn lzx_undo_marks_source_operation_undone() {
    let dir = tempfile::tempdir().unwrap();
    let store = DiffStore::new(dir.path().join("operations.db"));
    let report = DiffReport {
        operation_id: "lzx-op".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        dry_run: false,
        items: vec![DiffItem {
            path: "C:\\fixture".into(),
            tool_id: "cursor".into(),
            strategy: "ntfs_lzx_compress".into(),
            reversible: true,
            status: "success".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    store.save_report(&report).unwrap();
    assert!(store.mark_undone("lzx-op"));
    assert!(store.get_report("lzx-op").unwrap().items[0].undone);
    assert!(!store.mark_undone("lzx-op"));
}

#[test]
fn cursor_restore_cli_dry_run_uses_custom_database_name() {
    let dir = tempfile::tempdir().unwrap();
    let copy = sample(dir.path(), "copy.db");
    let default = dir.path().join("state.vscdb");
    fs::write(&default, b"not the requested database").unwrap();
    let original = fs::read(&copy).unwrap();
    let data = dir.path().join("isolated");
    let trash = dir.path().join("trash");
    fs::create_dir_all(&trash).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_diskwarden"))
        .current_dir(dir.path())
        .env("PATH", dir.path())
        .env("DISKWARDEN_DATA_DIR", &data)
        .env("DISKWARDEN_TEST_TRASH_ROOT", &trash)
        .arg("--data-dir").arg(&data)
        .args(["cursor-prune-db", "--db"]).arg(&copy)
        .args(["--dry-run", "--json"])
        .output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["items"][0]["path"], copy.to_string_lossy().as_ref());
    assert_eq!(result["dry_run"], true);
    assert_eq!(fs::read(copy).unwrap(), original);
    assert_eq!(fs::read(default).unwrap(), b"not the requested database");
    assert_eq!(fs::read_dir(trash).unwrap().count(), 0);
}

#[test]
fn cursor_restore_cli_relative_database_honors_parent_keep_marker() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(dir.path().join(".diskwardenkeep"), b"keep").unwrap();
    let copy = sample(&sub, "copy.db");
    let data = dir.path().join("isolated");
    let trash = dir.path().join("trash");
    fs::create_dir_all(&trash).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_diskwarden"))
        .current_dir(&sub)
        .env("DISKWARDEN_DATA_DIR", &data)
        .env("DISKWARDEN_TEST_TRASH_ROOT", &trash)
        .args(["--data-dir", data.to_str().unwrap(), "cursor-prune-db", "--db", "copy.db", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["status"], "blocked");
    assert!(result["message"].as_str().unwrap().contains("保护标记"));
    assert!(copy.exists());
    assert_eq!(fs::read_dir(trash).unwrap().count(), 0);
}

#[test]
fn cursor_restore_copy_conflict_keeps_both_and_audits_new_allocation() {
    for external in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditStore::new(dir.path().join("operations.db"));
        let current = sample(dir.path(), "source.db");
        let folder = dir.path().join("backup");
        let rec = prune(&audit, &current, external.then_some(folder.as_path()));
        leave_committed_wal(&current);
        assert!(restore_from_same_volume_trash(&rec.id, &audit).is_err());
        let wal = PathBuf::from(format!("{}-wal", current.display()));
        let before = fs::read(&wal).unwrap();
        let dst = dir.path().join("recovered").join("saved.db");
        copy_cursor_backup_to(&rec.id, &audit, &dst).unwrap();
        assert_eq!(fs::read(wal).unwrap(), before);
        let unchanged = audit.get_trash_entry(&rec.id).unwrap();
        assert_eq!(unchanged.status, "restore_conflict");
        assert_eq!(unchanged.expires_at, rec.expires_at);
        check(&current, "cyan", false);
        check(Path::new(&rec.trash_path), "blue", true);
        check(&dst, "blue", true);
        let report = audit.list_diff_reports(10).into_iter()
            .find(|op| op.trigger_reason == "copy_cursor_backup").unwrap();
        let bytes = diskwarden::platform_fs::get_file_size_info(&dst).disk_bytes;
        assert!(bytes > 0);
        assert_eq!(report.total_saved_disk_bytes, -(bytes as i64));
        assert_eq!(report.related_operation_id.as_deref(), Some("op"));
        assert_eq!(report.items[0].affected_paths[0].outcome, "copied");
    }
}

#[test]
fn cursor_restore_copy_refuses_conflicts_log_files_missing_marker_and_locked_record() {
    use diskwarden::foundation::executor::same_vol_trash::lock_trash_entry;
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let current = sample(dir.path(), "source.db");
    let rec = prune(&audit, &current, None);
    let dst = dir.path().join("saved.db");
    for ext in ["", "-wal", "-shm", "-journal"] {
        let collision = dir.path().join(format!("saved.db{ext}"));
        fs::write(&collision, b"").unwrap();
        assert!(copy_cursor_backup_to(&rec.id, &audit, &dst).is_err());
        assert_eq!(fs::metadata(&collision).unwrap().len(), 0);
        fs::remove_file(collision).unwrap();
        assert!(!dst.exists());
    }
    let lock = lock_trash_entry(&audit, &rec.id).unwrap();
    assert!(copy_cursor_backup_to(&rec.id, &audit, &dst).is_err());
    drop(lock);
    let marker = PathBuf::from(format!("{}.cursor-restore.json", rec.trash_path));
    fs::rename(marker, dir.path().join("marker.bak")).unwrap();
    assert!(copy_cursor_backup_to(&rec.id, &audit, &dst).is_err());
    assert!(!dst.exists());
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "staged");
    check(&current, "blue", false);
    check(Path::new(&rec.trash_path), "blue", true);
}

#[test]
fn cursor_restore_same_volume_staging_commit_interruption_is_recoverable_only() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let path = sample(dir.path(), "staging-interrupt.db");
    Connection::open(&audit.db_path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER deny_staged_commit BEFORE UPDATE ON trash_entries
             WHEN NEW.status='staged' BEGIN SELECT RAISE(ABORT, 'staged commit interrupted'); END;",
        )
        .unwrap();
    let result = prune_and_rebuild_cursor_state_db(&path, None, Some(&audit), "op", 48, false);
    let err = result.unwrap_err();
    assert!(err.contains("needs_recovery"), "{err}");
    // 最终提交现在晚于换库，原路径须已有可用新库，且原库仍可取回。
    assert!(err.contains(path.to_string_lossy().as_ref()), "{err}");
    check(&path, "blue", false);
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
    reconcile_trash(&audit).unwrap();
    let record = audit.list_trash_entries(false, 10).into_iter().find(|r| r.operation_id == "op").unwrap();
    assert_eq!(record.status, "needs_recovery");
    assert!(err.contains(record.trash_path.as_str()), "{err}");
    assert!(restore_from_same_volume_trash(&record.id, &audit).is_err());
    check(Path::new(&record.trash_path), "blue", true);
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
}

fn cursor_expiry_fixture() -> (tempfile::TempDir, AuditStore, PathBuf, TrashEntryRecord) {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    // URI 转义也必须正确，防止只读检查打开了错误的文件。
    let path = sample(dir.path(), "Cursor 备份 #1%25.db");
    let mut rec = prune(&audit, &path, None);
    rec.expires_at = "2000-01-01T00:00:00Z".into();
    audit.insert_trash_entry(&rec).unwrap();
    (dir, audit, path, rec)
}

fn sqlite_snapshot(path: &Path) -> Vec<Option<Vec<u8>>> {
    ["", "-wal", "-shm", "-journal"].into_iter().map(|ext| {
        match fs::read(format!("{}{ext}", path.display())) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("unexpected fixture read failure: {e}"),
        }
    }).collect()
}

#[test]
fn cursor_restore_expiry_accepts_clean_changes_without_creating_sidecars() {
    let (_dir, audit, path, rec) = cursor_expiry_fixture();
    let backup = Path::new(&rec.trash_path);
    Connection::open(&path).unwrap().execute_batch(
        "UPDATE ItemTable SET value='cyan' WHERE key='theme'; PRAGMA wal_checkpoint(TRUNCATE);"
    ).unwrap();
    let current = sqlite_snapshot(&path);
    let saved = sqlite_snapshot(backup);
    assert_eq!(purge_expired_trash(&audit, true).0, 1);
    assert_eq!(sqlite_snapshot(&path), current);
    assert_eq!(sqlite_snapshot(backup), saved);
    assert_eq!(purge_expired_trash(&audit, false).0, 1);
    assert_eq!(sqlite_snapshot(&path), current);
    assert!(!backup.exists());
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "purged");
    check(&path, "cyan", false);
}

#[test]
fn cursor_restore_expiry_skips_unverifiable_backup_or_current_db() {
    for fault in [
        "missing-current", "missing-backup", "corrupt-current", "wrong-schema", "modified-backup",
        "wal-current", "wal-backup", "missing-marker", "unfinished-marker",
    ] {
        let (_dir, audit, path, rec) = cursor_expiry_fixture();
        let backup = Path::new(&rec.trash_path);
        let marker = PathBuf::from(format!("{}.cursor-restore.json", rec.trash_path));
        match fault {
            "missing-current" => fs::remove_file(&path).unwrap(),
            "missing-backup" => fs::remove_file(backup).unwrap(),
            "corrupt-current" => fs::write(&path, b"invalid").unwrap(),
            "wrong-schema" => Connection::open(&path).unwrap()
                .execute_batch("DROP TABLE ItemTable; PRAGMA wal_checkpoint(TRUNCATE);").unwrap(),
            "modified-backup" => Connection::open(backup).unwrap()
                .execute_batch("UPDATE ItemTable SET value='cyan'; PRAGMA wal_checkpoint(TRUNCATE);").unwrap(),
            "wal-current" => leave_committed_wal(&path),
            "wal-backup" => leave_committed_wal(backup),
            "missing-marker" => fs::remove_file(&marker).unwrap(),
            "unfinished-marker" => {
                let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
                doc["ready"] = serde_json::json!(false);
                fs::write(&marker, serde_json::to_vec(&doc).unwrap()).unwrap();
            }
            _ => unreachable!(),
        }
        let current = sqlite_snapshot(&path);
        let saved = sqlite_snapshot(backup);
        for dry in [true, false] {
            assert_eq!(purge_expired_trash(&audit, dry).0, 0, "{fault}");
            assert_eq!(sqlite_snapshot(&path), current, "{fault}");
            assert_eq!(sqlite_snapshot(backup), saved, "{fault}");
            assert_ne!(audit.get_trash_entry(&rec.id).unwrap().status, "purged", "{fault}");
        }
    }
}

#[cfg(windows)]
#[test]
fn cursor_restore_expiry_blocks_busy_databases() {
    use std::os::windows::fs::OpenOptionsExt;
    for busy_backup in [true, false] {
        let (_dir, audit, path, rec) = cursor_expiry_fixture();
        let backup = Path::new(&rec.trash_path);
        let busy = if busy_backup { backup } else { path.as_path() };
        let _held = fs::OpenOptions::new().read(true).share_mode(0).open(busy).unwrap();
        assert_eq!(purge_expired_trash(&audit, false).0, 0);
        assert!(backup.exists());
        assert_ne!(audit.get_trash_entry(&rec.id).unwrap().status, "purged");
    }
}
