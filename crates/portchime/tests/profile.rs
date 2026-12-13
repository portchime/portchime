#![cfg(all(feature = "host", any(target_os = "linux", target_os = "macos")))]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    // No test in the normal suite may access a developer's key store.
    Command::new(env!("CARGO_BIN_EXE_portchime"))
        .current_dir(dir)
        .env("PORTCHIME_KEYCHAIN", dir.join("absent.keychain-db"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .args(["--profile", "p"])
        .args(args)
        .output()
        .unwrap()
}

fn denied(dir: &Path, args: &[&str], message: &str) {
    let result = run(dir, args);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains(message), "{error}");
    for marker in ["private-marker", "127.0.0.1", "3773", dir.to_str().unwrap()] {
        assert!(!error.contains(marker));
    }
}

#[test]
fn setup_requires_a_working_provider_and_never_runs_implicitly() {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dir = tmp.path();
    assert!(run(dir, &["init"]).status.success());
    denied(dir, &["host", "run"], "host profile missing");
    denied(dir, &["status"], "host profile missing");
    assert!(!dir.join("p").exists());
    denied(dir, &["host", "setup"], "protected key store");
    assert_eq!(fs::read_dir(dir.join("p")).unwrap().count(), 0);
    assert!(run(dir, &["config", "check"]).status.success());
    assert!(run(dir, &["config", "show"]).status.success());
}

#[test]
fn invalid_or_unadvertisable_catalog_cannot_create_a_profile() {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dir = tmp.path();
    let file = dir.join("portchime.yaml");
    fs::write(
        &file,
        "services:\n  web: 127.0.0.1:3773\n  x: private-marker",
    )
    .unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    denied(dir, &["host", "setup"], "configuration");
    fs::write(
        file,
        format!("services:\n  {}: 127.0.0.1:3773", "a".repeat(256)),
    )
    .unwrap();
    assert!(run(dir, &["config", "check"]).status.success());
    denied(dir, &["host", "setup"], "255 bytes");
    assert!(!dir.join("p").exists());
}

#[test]
fn private_paths_reject_unsafe_modes_links_and_non_sockets() {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dir = tmp.path();
    let profile = dir.join("p");
    let private = dir.join("private-marker");
    fs::write(&private, "unchanged").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(dir, &profile).unwrap();
    denied(dir, &["host", "run"], "unsafe profile");
    assert!(
        portchime::host::status(&dir.join("p/"))
            .is_err_and(|error| error.contains("unsafe profile"))
    );
    fs::remove_file(&profile).unwrap();
    fs::create_dir(&profile).unwrap();
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o750)).unwrap();
    denied(dir, &["host", "run"], "unsafe profile");
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
    let db = profile.join("host.sqlite");
    symlink(&private, &db).unwrap();
    denied(dir, &["host", "run"], "unsafe profile");
    fs::remove_file(&db).unwrap();
    fs::hard_link(&private, &db).unwrap();
    denied(dir, &["host", "run"], "unsafe profile");
    fs::remove_file(&db).unwrap();
    fs::write(&db, []).unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).unwrap();
    denied(dir, &["host", "run"], "unsafe profile");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    for name in [
        "host.sqlite-journal",
        "host.sqlite-wal",
        "host.sqlite-shm",
        "admin.sock",
    ] {
        let link = profile.join(name);
        symlink(&private, &link).unwrap();
        denied(dir, &["host", "run"], "unsafe profile");
        fs::remove_file(link).unwrap();
    }
    let socket = profile.join("admin.sock");
    fs::write(&socket, "unchanged").unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    denied(dir, &["status"], "unsafe profile");
    assert_eq!(fs::read_to_string(&socket).unwrap(), "unchanged");
    assert_eq!(fs::read_to_string(&private).unwrap(), "unchanged");
}

#[test]
fn group_writable_config_is_offline_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(run(dir, &["init"]).status.success());
    fs::set_permissions(
        dir.join("portchime.yaml"),
        fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    assert!(run(dir, &["config", "check"]).status.success());
    denied(dir, &["host", "setup"], "writable only by that user");
    assert!(!dir.join("p").exists());
}

#[test]
fn interrupted_setup_preserves_existing_files_and_identifies_a_safe_retry() {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dir = tmp.path();
    assert!(run(dir, &["init"]).status.success());
    let profile = dir.join("p");
    fs::create_dir(&profile).unwrap();
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
    let db = profile.join("host.sqlite");
    fs::write(&db, []).unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    denied(dir, &["host", "run"], "new --profile directory");
    denied(dir, &["host", "setup"], "new --profile directory");
    assert_eq!(fs::metadata(&db).unwrap().len(), 0);
    let journal = profile.join("host.sqlite-journal");
    fs::rename(db, &journal).unwrap();
    denied(dir, &["host", "setup"], "new --profile directory");
    assert!(journal.is_file());
}
