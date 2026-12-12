use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_portchime"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn version_does_not_require_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["--version"]);
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        concat!("portchime ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
}

#[test]
fn init_creates_a_valid_file_and_preserves_user_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("portchime.toml");
    assert!(run(dir.path(), &["init"]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    let out = run(dir.path(), &["config", "check"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"Valid configuration (1 service)\n");

    fs::write(&path, "# local edits").unwrap();
    let out = run(dir.path(), &["init"]);
    assert!(!out.status.success());
    assert_eq!(fs::read_to_string(path).unwrap(), "# local edits");
}

#[test]
fn show_lists_only_sorted_names_from_the_selected_config() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("custom.toml"),
        "[services]\nweb = \"[::1]:8080\" # private\ncode = \"127.0.0.1:3773\"",
    )
    .unwrap();
    let out = run(dir.path(), &["config", "show", "--config", "custom.toml"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"code -> [redacted]\nweb -> [redacted]\n");
    assert!(out.stderr.is_empty());
}

#[test]
fn invalid_files_never_print_raw_values_or_partial_output() {
    let dir = tempfile::tempdir().unwrap();
    for invalid in ["\"sensitive-value\"", "\"sensitive-value"] {
        fs::write(
            dir.path().join("portchime.toml"),
            format!("[services]\ncode = \"127.0.0.1:3773\"\nweb = {invalid}"),
        )
        .unwrap();
        for action in ["check", "show"] {
            let out = run(dir.path(), &["config", action]);
            assert!(!out.status.success());
            assert!(out.stdout.is_empty());
            let error = String::from_utf8(out.stderr).unwrap();
            assert!(error.contains("portchime.toml"));
            assert!(!error.contains("sensitive-value"));
        }
    }
}
