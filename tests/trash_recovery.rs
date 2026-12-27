use chrono::{Duration, Utc};
use diskwarden::foundation::audit_store::{AuditStore, TrashEntryRecord};
use diskwarden::foundation::executor::{
    fast_purge::{fast_purge_path, plan_kept_paths},
    retain_trimmer::{execute_retain_latest_n, plan_retain_latest_n},
    same_vol_trash::{
        cursor_trash_root, move_to_same_volume_trash, purge_expired_trash,
        purge_same_volume_trash_entry, reconcile_trash, restore_from_same_volume_trash,
        restore_from_same_volume_trash_audited,
    },
};
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};

fn fixture() -> (tempfile::TempDir, AuditStore, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(dir.path().join("operations.db"));
    let target = dir.path().join("sandbox");
    let root = cursor_trash_root(&target, &audit).unwrap();
    // 临时根在用例所在卷的隔离目录，与正式卷根分离。
    assert!(root.starts_with(dir.path()) || std::env::var_os("DISKWARDEN_TEST_TRASH_ROOT").is_some());
    fs::create_dir_all(&target).unwrap();
    (dir, audit, target)
}

fn stage(audit: &AuditStore, target: &Path, rules: &[String]) -> TrashEntryRecord {
    move_to_same_volume_trash(target, "op", 0, "agent_sprawl", 48, rules, audit).unwrap()
}

fn expire(audit: &AuditStore, rec: &mut TrashEntryRecord) {
    rec.expires_at = (Utc::now() - Duration::hours(1)).to_rfc3339();
    audit.insert_trash_entry(rec).unwrap();
}

#[test]
fn keep_deliverables_preview_direct_stage_restore_and_expiry() {
    for mode in ["delete", "restore", "expire"] {
        let (_dir, audit, target) = fixture();
        let rules = vec!["report.md".into(), "dist/*.ZIP".into(), "nested/**/result.json".into()];
        let preserved = ["report.md", "dist/app.zip", "nested/out/result.json", ".diskwarden.toml"];
        for name in preserved.iter().chain(["dist/debug.log", "nested/out/tmp.bin"].iter()) {
            let p = target.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"sample").unwrap();
        }
        fs::create_dir_all(target.join("empty")).unwrap();
        let plan = plan_kept_paths(&target, &rules).unwrap();
        assert_eq!(plan.len(), 3);
        assert!(plan.contains(&target.join("dist/debug.log")));
        assert!(target.join("empty").exists());
        if mode == "delete" {
            let st = fast_purge_path(&target, false, &rules);
            assert!(st.errors.is_empty());
            assert_eq!(st.files_removed, 2);
        } else {
            let rec = stage(&audit, &target, &rules);
            assert_eq!(rec.disk_bytes, 12);
            assert!(!target.join("dist/debug.log").exists());
            let moved = Path::new(&rec.trash_path);
            assert!(moved.join("empty").exists());
            if mode == "restore" {
                fs::write(target.join("nested/out/tmp.bin"), b"new").unwrap();
                assert!(restore_from_same_volume_trash(&rec.id, &audit).is_err());
                assert!(moved.join("dist/debug.log").exists());
                let mut conflict = audit.get_trash_entry(&rec.id).unwrap();
                assert_eq!(conflict.status, "restore_conflict");
                expire(&audit, &mut conflict);
                assert_eq!(purge_expired_trash(&audit, false).0, 0);
                assert_eq!(fs::read(target.join("nested/out/tmp.bin")).unwrap(), b"new");
                fs::remove_file(target.join("nested/out/tmp.bin")).unwrap();
                let (restored, report) = restore_from_same_volume_trash_audited(&rec.id, &audit, "test");
                assert_eq!(restored.unwrap().status, "restored");
                assert_eq!(report.total_saved_disk_bytes, 0);
                assert!(target.join("dist/debug.log").exists());
                assert!(!moved.exists());
            } else {
                let mut expired = rec.clone();
                expire(&audit, &mut expired);
                assert_eq!(purge_expired_trash(&audit, true).0, 1);
                assert!(moved.join("dist/debug.log").exists());
                assert_eq!(purge_expired_trash(&audit, false), (1, 12, vec![]));
                assert_eq!(purge_expired_trash(&audit, false).0, 0);
                assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
            }
        }
        for name in preserved {
            assert_eq!(fs::read(target.join(name)).unwrap(), b"sample");
        }
        if mode != "restore" {
            assert!(plan_kept_paths(&target, &rules).unwrap().is_empty());
        }
    }
}

#[test]
fn keep_deliverables_invalid_and_retain() {
    let (_dir, audit, target) = fixture();
    fs::create_dir_all(target.join("build/dist")).unwrap();
    let zip = target.join("build/dist/app.zip");
    let log = target.join("build/dist/debug.log");
    fs::write(&zip, b"zip").unwrap();
    fs::write(&log, b"log").unwrap();
    let invalid = vec!["report.md".into(), "[".into()];
    assert!(plan_kept_paths(&target, &invalid).is_err());
    assert!(!fast_purge_path(&target, false, &invalid).errors.is_empty());
    assert!(move_to_same_volume_trash(&target, "invalid", 0, "test", 1, &invalid, &audit).is_err());
    assert!(plan_retain_latest_n(&target, 0, false, &invalid, 0, None).error.is_some());
    let plan = plan_retain_latest_n(&target, 0, false, &["build/dist/*.zip".into()], 0, None);
    assert_eq!(plan.evictable.len(), 1);
    assert_eq!(plan.evictable[0].path, log);
    assert_eq!(execute_retain_latest_n(&plan, false).0, 1);
    assert!(zip.exists() && !log.exists());
}

#[test]
fn trash_recovery_failed_registration_or_final_commit() {
    let (_dir, audit, target) = fixture();
    fs::write(target.join("important.txt"), b"data").unwrap();
    let con = Connection::open(&audit.db_path).unwrap();
    con.execute_batch("CREATE TRIGGER deny_stage BEFORE INSERT ON trash_entries
        BEGIN SELECT RAISE(ABORT, 'registration failure'); END;").unwrap();
    assert!(move_to_same_volume_trash(&target, "bad", 0, "test", 1, &[], &audit).is_err());
    assert_eq!(fs::read(target.join("important.txt")).unwrap(), b"data");
    con.execute_batch("DROP TRIGGER deny_stage;
        CREATE TRIGGER deny_commit BEFORE UPDATE ON trash_entries WHEN NEW.status='staged'
        BEGIN SELECT RAISE(ABORT, 'commit failure'); END;").unwrap();
    let err = move_to_same_volume_trash(&target, "bad", 0, "test", 1, &[], &audit).unwrap_err();
    assert!(err.contains("needs_recovery"), "{err}");
    let rec = audit.list_trash_entries(false, 5).pop().unwrap();
    assert!(Path::new(&rec.trash_path).join("important.txt").exists());
    assert_eq!(reconcile_trash(&audit).unwrap(), 1);
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "needs_recovery");
    assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
}

#[cfg(windows)]
#[test]
fn trash_recovery_locked_second_member_rolls_back_first() {
    use std::os::windows::fs::OpenOptionsExt;
    let (_dir, audit, target) = fixture();
    for name in ["a.tmp", "b.tmp", "report.md"] {
        fs::write(target.join(name), b"sample").unwrap();
    }
    let _exclusive = fs::OpenOptions::new().read(true).share_mode(0)
        .open(target.join("b.tmp")).unwrap();
    let err = move_to_same_volume_trash(&target, "busy", 0, "test", 1, &["report.md".into()], &audit)
        .unwrap_err();
    assert!(err.contains("回滚"), "{err}");
    let rec = audit.list_trash_entries(false, 1).pop().unwrap();
    assert_eq!(rec.status, "rolled_back");
    assert_eq!(fs::read(target.join("a.tmp")).unwrap(), b"sample");
    assert!(!Path::new(&rec.trash_path).join("a.tmp").exists());
}

#[test]
fn trash_recovery_legacy_sidecar_only_database_only_and_both() {
    let (_dir, audit, target) = fixture();
    let root = cursor_trash_root(&target, &audit).unwrap();
    for tag in ["disk", "db", "both"] {
        let slot = root.join(tag);
        let old = slot.join("00_old");
        fs::create_dir_all(old.join("dist")).unwrap();
        fs::write(old.join("dist/app.zip"), b"deliverable").unwrap();
        let record = TrashEntryRecord {
            id: format!("tr_{tag}"), operation_id: tag.into(), original_path: target.join(tag).display().to_string(),
            trash_path: old.display().to_string(), volume_root: root.display().to_string(),
            ring: "agent_sprawl".into(), name: "old".into(), disk_bytes: 11,
            created_at: (Utc::now() - Duration::hours(72)).to_rfc3339(),
            expires_at: (Utc::now() - Duration::hours(24)).to_rfc3339(), status: "staged".into(),
        };
        if tag != "db" { fs::write(slot.join("00_meta.json"), serde_json::to_vec(&record).unwrap()).unwrap(); }
        if tag != "disk" { audit.insert_trash_entry(&record).unwrap(); }
    }
    assert_eq!(reconcile_trash(&audit).unwrap(), 3);
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
    for tag in ["disk", "db", "both"] {
        let id = format!("tr_{tag}");
        assert_eq!(audit.get_trash_entry(&id).unwrap().status, "legacy_review");
        assert!(purge_same_volume_trash_entry(&id, &audit).is_err());
        restore_from_same_volume_trash(&id, &audit).unwrap();
        assert_eq!(fs::read(target.join(tag).join("dist/app.zip")).unwrap(), b"deliverable");
    }
}

#[test]
fn legacy_review_cli_copy_preserves_conflicting_paths_and_refuses_links() {
    use clap::Parser;
    use diskwarden::cli::{run_cli, Cli};
    use diskwarden::foundation::executor::same_vol_trash::lock_trash_entry;
    use diskwarden::foundation::platform_fs::{create_directory_junction, remove_directory_junction};

    let (tmp, audit, current) = fixture();
    let slot = cursor_trash_root(&current, &audit).unwrap().join("legacy-op");
    let old = slot.join("00_sandbox");
    fs::create_dir_all(old.join("dist/empty")).unwrap();
    fs::write(old.join("dist/app.zip"), [8u8; 8192]).unwrap();
    fs::create_dir_all(current.join("dist")).unwrap();
    fs::write(current.join("dist/app.zip"), b"new").unwrap();
    let mut rec = TrashEntryRecord {
        id: "tr_0123456789".into(), operation_id: "legacy-op".into(),
        original_path: current.display().to_string(), trash_path: old.display().to_string(),
        volume_root: tmp.path().display().to_string(), ring: "agent_sprawl".into(),
        name: "sandbox".into(), disk_bytes: 8192, created_at: "2024-01-01T00:00:00Z".into(),
        expires_at: "2024-01-02T00:00:00Z".into(), status: "staged".into(),
    };
    audit.insert_trash_entry(&rec).unwrap();
    reconcile_trash(&audit).unwrap();
    assert!(restore_from_same_volume_trash(&rec.id, &audit).is_err());
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "legacy_review");
    let copy = |id: &str, dst: &Path| {
        run_cli(Cli::try_parse_from([
            "diskwarden", "--data-dir", tmp.path().to_str().unwrap(),
            "trash", "restore", id, "--to", dst.to_str().unwrap(),
        ]).unwrap())
    };
    let dst = tmp.path().join("recovered");
    let held = lock_trash_entry(&audit, &rec.id).unwrap();
    assert_ne!(copy(&rec.id, &dst), 0);
    drop(held);
    assert!(!dst.exists());
    assert_ne!(copy(&rec.id, &current), 0);
    assert_ne!(copy(&rec.id, &old.join("nested")), 0);
    assert!(!old.join("nested").exists());
    let unrelated = tmp.path().join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("important"), b"untouched").unwrap();
    for alias in [old.join("linked"), tmp.path().join("alias")] {
        create_directory_junction(&alias, &unrelated).unwrap();
        let rejected = if alias.starts_with(&old) { dst.clone() } else { alias.join("copy") };
        assert_ne!(copy(&rec.id, &rejected), 0);
        assert!(!dst.exists() && !unrelated.join("copy").exists());
        remove_directory_junction(&alias).unwrap();
    }
    assert_eq!(copy(&rec.id, &dst), 0);
    assert!(dst.join("dist/empty").is_dir());
    assert_eq!(fs::read(dst.join("dist/app.zip")).unwrap(), [8u8; 8192]);
    let report = audit.list_diff_reports(20).into_iter()
        .find(|op| op.trigger_reason == "copy_legacy_backup" && op.items[0].status == "success")
        .unwrap();
    assert_eq!(report.total_saved_disk_bytes, -8192);
    fs::write(dst.join("dist/app.zip"), b"edited").unwrap();
    assert_ne!(copy(&rec.id, &dst), 0);
    assert_eq!(fs::read(dst.join("dist/app.zip")).unwrap(), b"edited");
    assert_eq!(fs::read(old.join("dist/app.zip")).unwrap(), [8u8; 8192]);
    assert_eq!(fs::read(current.join("dist/app.zip")).unwrap(), b"new");
    assert_eq!(fs::read(unrelated.join("important")).unwrap(), b"untouched");
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "legacy_review");

    let file = slot.join("01_copy.db");
    fs::write(&file, b"legacy").unwrap();
    rec.id = "tr_012345678a".into();
    rec.name = "copy.db".into();
    rec.original_path = current.join("copy.db").display().to_string();
    rec.trash_path = file.display().to_string();
    rec.status = "restore_conflict".into();
    audit.insert_trash_entry(&rec).unwrap();
    let new_file = tmp.path().join("copy.db");
    fs::write(tmp.path().join("copy.db-wal"), b"log").unwrap();
    assert_ne!(copy(&rec.id, &new_file), 0);
    fs::remove_file(tmp.path().join("copy.db-wal")).unwrap();
    assert_eq!(copy(&rec.id, &new_file), 0);
    assert_eq!(fs::read(&new_file).unwrap(), b"legacy");
    assert_eq!(fs::read(&file).unwrap(), b"legacy");
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "restore_conflict");
    audit.update_trash_status(&rec.id, "restored").unwrap();
    assert_ne!(copy(&rec.id, &tmp.path().join("forbidden.db")), 0);
    assert!(!tmp.path().join("forbidden.db").exists());
}

#[test]
fn trash_rediscover_finds_returning_volume_once_without_purging_it() {
    use diskwarden::foundation::executor::same_vol_trash::rediscover_trash;
    let (_dir, audit, target) = fixture();
    fs::write(target.join("only-copy"), b"preserve").unwrap();
    let rec = stage(&audit, &target, &[]);
    let path = Path::new(&rec.trash_path);
    let slot = path.parent().unwrap();
    let hidden = slot.with_file_name("unmounted");
    fs::rename(slot, &hidden).unwrap();
    let db = Connection::open(&audit.db_path).unwrap();
    db.execute("DELETE FROM trash_entries WHERE id=?1", [&rec.id]).unwrap();
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    fs::rename(&hidden, slot).unwrap();
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    assert_eq!(rediscover_trash(&audit).unwrap(), 1);
    assert_eq!(rediscover_trash(&audit).unwrap(), 0);
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "needs_recovery");
    assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
    assert_eq!(fs::read(path.join("only-copy")).unwrap(), b"preserve");
}

#[test]
fn pending_totals_include_review_and_conflict_without_making_them_purgeable() {
    let (_dir, audit, _) = fixture();
    for (i, status) in [
        "staged",
        "needs_recovery",
        "legacy_review",
        "restore_conflict",
        "restored",
        "purged",
        "rolled_back",
        "staging",
        "restoring",
        "purging",
    ]
    .iter()
    .enumerate()
    {
        audit
            .insert_trash_entry(&TrashEntryRecord {
                id: format!("pending_{i}"),
                operation_id: "op".into(),
                original_path: "original".into(),
                trash_path: "backup".into(),
                volume_root: "root".into(),
                ring: "test".into(),
                name: "sample".into(),
                disk_bytes: 1 << i,
                created_at: "2000-01-01T00:00:00Z".into(),
                expires_at: "2000-01-02T00:00:00Z".into(),
                status: (*status).into(),
            })
            .unwrap();
    }
    assert_eq!(audit.list_trash_entries(false, 20).len(), 10);
    assert_eq!(
        audit.list_trash_entries(true, 1)[0].status,
        "needs_recovery"
    );
    let pending = audit.list_trash_entries(true, 20);
    assert_eq!(audit.count_pending_trash(), (4, 15));
    assert_eq!(
        (
            pending.len(),
            pending.iter().map(|r| r.disk_bytes).sum::<u64>()
        ),
        (4, 15)
    );
    assert_eq!(audit.count_staged_trash(), (1, 1));
    let expired = audit.list_expired_staged_trash(Utc::now());
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].id, "pending_0");
    audit.update_trash_status("pending_0", "restored").unwrap();
    assert_eq!(audit.count_pending_trash(), (3, 14));
    assert_eq!(audit.count_staged_trash(), (0, 0));
    assert!(audit.list_expired_staged_trash(Utc::now()).is_empty());
}

#[test]
fn trash_recovery_expiry_filters_before_paging_and_skips_other_links() {
    let (dir, audit, target) = fixture();
    fs::write(target.join("weights.bin"), b"linked").unwrap();
    fs::hard_link(target.join("weights.bin"), dir.path().join("live.bin")).unwrap();
    let mut old = stage(&audit, &target, &[]);
    expire(&audit, &mut old);
    let con = Connection::open(&audit.db_path).unwrap();
    con.execute_batch("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<500)
         INSERT INTO trash_entries SELECT 'new_' || n,'op','new','new','root','test','new',0,
         '2099-01-01T00:00:00Z','2100-01-01T00:00:00Z','staged' FROM seq;").unwrap();
    assert_eq!(audit.count_staged_trash().0, 501);
    assert_eq!(purge_expired_trash(&audit, false), (1, 0, vec![]));
    assert_eq!(fs::read(dir.path().join("live.bin")).unwrap(), b"linked");
    assert_eq!(audit.count_staged_trash().0, 500);
    con.execute_batch("UPDATE trash_entries SET expires_at='2001-01-01T00:00:00Z' WHERE status='staged';").unwrap();
    let pages = audit.list_expired_staged_trash(Utc::now());
    assert_eq!(pages.len(), 500);
    assert!(pages.windows(2).all(|pair| pair[0].id < pair[1].id));
}

#[test]
fn trash_recovery_restore_and_purge_have_one_winner() {
    let (_dir, audit, target) = fixture();
    fs::write(target.join("file"), b"data").unwrap();
    let rec = stage(&audit, &target, &[]);
    let barrier = std::sync::Barrier::new(2);
    let second = AuditStore::new(audit.db_path.clone());
    std::thread::scope(|s| {
        let r = s.spawn(|| {
            barrier.wait();
            restore_from_same_volume_trash(&rec.id, &audit).is_ok()
        });
        let p = s.spawn(|| {
            barrier.wait();
            purge_same_volume_trash_entry(&rec.id, &second).is_ok()
        });
        assert_ne!(r.join().unwrap(), p.join().unwrap());
    });
    let state = audit.get_trash_entry(&rec.id).unwrap().status;
    assert_eq!(state == "restored", target.join("file").exists());
    assert!(!Path::new(&rec.trash_path).exists());
}

#[test]
fn trash_recovery_interrupted_after_restore_or_purge_never_replays() {
    for restoring in [true, false] {
        let (_dir, audit, target) = fixture();
        fs::write(target.join("file"), b"sample").unwrap();
        let mut rec = stage(&audit, &target, &[]);
        expire(&audit, &mut rec);
        let db = Connection::open(&audit.db_path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER lost_final_state BEFORE UPDATE ON trash_entries
             WHEN NEW.status IN ('purged','restored')
             BEGIN SELECT RAISE(ABORT, 'interrupted after filesystem action'); END;"
        ).unwrap();
        let err = if restoring {
            restore_from_same_volume_trash(&rec.id, &audit).unwrap_err()
        } else {
            purge_same_volume_trash_entry(&rec.id, &audit).unwrap_err()
        };
        assert!(err.contains("needs_recovery"));
        assert_eq!(target.join("file").exists(), restoring);
        assert!(!Path::new(&rec.trash_path).exists());
        assert_eq!(purge_expired_trash(&audit, false).0, 0);
        let other = AuditStore::new(audit.db_path.clone());
        std::thread::scope(|s| {
            let first = s.spawn(|| reconcile_trash(&audit).unwrap());
            let second = s.spawn(|| reconcile_trash(&other).unwrap());
            assert_eq!(first.join().unwrap() + second.join().unwrap(), 1);
        });
        assert_eq!(reconcile_trash(&audit).unwrap(), 0);
        assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "needs_recovery");
        assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
    }
}

#[test]
fn trash_recovery_offline_restore_survives_reconnect_and_expiry() {
    let (_dir, audit, target) = fixture();
    fs::write(target.join("file"), b"original").unwrap();
    let mut rec = stage(&audit, &target, &[]);
    expire(&audit, &mut rec);
    assert_eq!(audit.list_expired_staged_trash(Utc::now()).len(), 1);
    let backup = Path::new(&rec.trash_path);
    let slot = backup.parent().unwrap();
    let offline = slot.with_file_name("offline");
    fs::rename(slot, &offline).unwrap();

    // 用户请求取回时卷离线。保留请求，不能在重新联机后立即到期销毁。
    let err = restore_from_same_volume_trash(&rec.id, &audit).unwrap_err();
    assert!(err.contains("已暂停到期销毁"), "{err}");
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "restore_conflict");
    assert!(!target.exists());
    fs::rename(&offline, slot).unwrap();
    let restarted = AuditStore::new(audit.db_path.clone());
    assert_eq!(reconcile_trash(&restarted).unwrap(), 0);
    assert_eq!(restarted.count_pending_trash(), (1, rec.disk_bytes));
    assert!(restarted.list_expired_staged_trash(Utc::now()).is_empty());
    assert_eq!(purge_expired_trash(&restarted, false), (0, 0, vec![]));
    assert!(purge_same_volume_trash_entry(&rec.id, &restarted).is_err());
    assert_eq!(fs::read(backup.join("file")).unwrap(), b"original");

    restore_from_same_volume_trash(&rec.id, &restarted).unwrap();
    assert_eq!(fs::read(target.join("file")).unwrap(), b"original");
    assert_eq!(restarted.get_trash_entry(&rec.id).unwrap().status, "restored");
    assert_eq!(restarted.count_pending_trash(), (0, 0));
}

#[test]
fn trash_recovery_active_owner_offline_and_missing_manifest_are_protected() {
    use diskwarden::foundation::executor::same_vol_trash::lock_trash_entry;
    let (_dir, audit, target) = fixture();
    fs::write(target.join("file"), b"sample").unwrap();
    let mut rec = stage(&audit, &target, &[]);
    expire(&audit, &mut rec);
    let slot = Path::new(&rec.trash_path).parent().unwrap();
    let lock = lock_trash_entry(&audit, &rec.id).unwrap();
    audit.update_trash_status(&rec.id, "restoring").unwrap();
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "restoring");
    audit.update_trash_status(&rec.id, "staged").unwrap();
    drop(lock);
    // Rename within the isolated fixture to simulate unavailable storage, then return it.
    let hidden = slot.with_file_name("offline");
    fs::rename(slot, &hidden).unwrap();
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "staged");
    fs::rename(&hidden, slot).unwrap();
    fs::rename(slot.join("manifest.json"), slot.join("moved.json")).unwrap();
    assert_eq!(purge_expired_trash(&audit, false).0, 0);
    assert_eq!(fs::read(Path::new(&rec.trash_path).join("file")).unwrap(), b"sample");
}

#[test]
fn keep_deliverables_member_inherits_parent_lease_paths() {
    let (_dir, audit, target) = fixture();
    fs::write(target.join(".diskwarden.toml"), "example").unwrap();
    let build = target.join("target");
    let release = build.join("release");
    fs::create_dir_all(&release).unwrap();
    let zip = release.join("app.zip");
    let log = release.join("test.log");
    fs::write(&zip, b"zip").unwrap();
    fs::write(&log, b"log").unwrap();
    let keeps = vec![r"target\release\*.zip".into()];
    assert_eq!(plan_kept_paths(&build, &keeps).unwrap(), vec![log]);
    assert!(plan_kept_paths(&zip, &["target/release".into()]).unwrap().is_empty());
    let rec = stage(&audit, &build, &keeps);
    assert_eq!(rec.disk_bytes, 3);
    assert!(plan_kept_paths(&build, &keeps).unwrap().is_empty());
    assert_eq!(fs::read(zip).unwrap(), b"zip");
}

#[cfg(windows)]
#[test]
fn trash_recovery_partial_purge_counts_only_removed_payload() {
    use diskwarden::foundation::executor::same_vol_trash::purge_expired_trash_audited;
    use std::os::windows::fs::OpenOptionsExt;
    let (_dir, audit, target) = fixture();
    for name in ["a.tmp", "b.tmp", "report.md"] {
        fs::write(target.join(name), b"sample").unwrap();
    }
    let mut rec = stage(&audit, &target, &["report.md".into()]);
    expire(&audit, &mut rec);
    let locked = Path::new(&rec.trash_path).join("b.tmp");
    let _exclusive = fs::OpenOptions::new().read(true).share_mode(0).open(&locked).unwrap();
    let (res, report) = purge_expired_trash_audited(&audit, false, "test");
    assert_eq!(res.freed_bytes, 6);
    assert_eq!(report.total_saved_disk_bytes, 6);
    assert_eq!(report.items[0].status, "partial");
    assert!(locked.exists());
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "needs_recovery");
    assert_eq!(purge_expired_trash(&audit, false).1, 0);
}

#[test]
fn v6_mcp_reports_moved_data_when_stage_commit_fails() {
    use diskwarden::agent_bridge::mcp_stdio::handle_jsonrpc_line;
    use diskwarden::config::DiskWardenConfig;
    use serde_json::{json, Value};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = DiskWardenConfig::with_data_dir(tmp.path().join("data"));
    let dir = tmp.path().join("sandbox");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("data.txt"), [7u8; 8192]).unwrap();
    let audit = AuditStore::new(cfg.history_db_path());
    Connection::open(&audit.db_path).unwrap().execute_batch(
        "CREATE TRIGGER deny_commit BEFORE UPDATE ON trash_entries WHEN NEW.status='staged'
         BEGIN SELECT RAISE(ABORT, 'commit failure'); END;"
    ).unwrap();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"reclaim_completed_scratch",
        "arguments":{"path":dir,"mode":"same_volume_trash","dry_run":false}}});
    let res = handle_jsonrpc_line(&req.to_string(), &cfg).unwrap()["result"].clone();
    let body: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
    let rec = audit.list_trash_entries(false, 5).pop().unwrap();
    assert!(!dir.exists());
    assert_eq!(fs::read(Path::new(&rec.trash_path).join("data.txt")).unwrap(), [7u8; 8192]);
    assert_eq!(res["isError"], true);
    assert_eq!(body["reclaimed"], true);
    assert_eq!(body["status"], "partial");
    assert_eq!(body["needs_recovery"], true);
    let report = audit.get_diff_report(body["operation_id"].as_str().unwrap()).unwrap();
    assert_eq!(report.total_staged_bytes, 8192);
    assert_eq!(report.total_saved_disk_bytes, 0);
    assert_eq!(report.items[0].status, "partial");
    assert_eq!(report.items[0].affected_paths[0].outcome, "staged_pending");
    assert_eq!(report.items[0].affected_paths[0].target_path.as_ref(), Some(&rec.trash_path));
    reconcile_trash(&audit).unwrap();
    assert_eq!(reconcile_trash(&audit).unwrap(), 0);
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "needs_recovery");
    assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
}

#[test]
fn v6_restore_commit_failure_is_a_completed_move_pending_review() {
    let (_tmp, audit, target) = fixture();
    fs::write(target.join("file"), [4u8; 4096]).unwrap();
    let rec = stage(&audit, &target, &[]);
    Connection::open(&audit.db_path).unwrap().execute_batch(
        "CREATE TRIGGER deny_restore BEFORE UPDATE ON trash_entries WHEN NEW.status='restored'
         BEGIN SELECT RAISE(ABORT, 'commit failure'); END;"
    ).unwrap();
    let (result, report) = restore_from_same_volume_trash_audited(&rec.id, &audit, "test");
    assert!(result.unwrap_err().contains("needs_recovery"));
    assert_eq!(fs::read(target.join("file")).unwrap(), [4u8; 4096]);
    assert_eq!(report.items[0].status, "partial");
    assert_eq!(report.items[0].affected_paths[0].outcome, "restored_pending");
    assert_eq!(report.total_saved_disk_bytes, 0);
    assert!(report.summary.contains("勿重试"));
    reconcile_trash(&audit).unwrap();
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "needs_recovery");
}
