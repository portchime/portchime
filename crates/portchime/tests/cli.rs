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
fn licenses_are_available_offline_without_a_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["--licenses"]);
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(include_str!("../LICENSE")));
    assert!(text.contains(include_str!("../MUSL-COPYRIGHT")));
    assert!(text.contains("Copyright © WHATWG"));
    assert!(text.contains("granit-parser modification notice"));
    assert!(text.contains("[macOS] iroh v"));
    assert!(text.contains("[Linux, macOS] clap v"));
    assert!(
        !text
            .lines()
            .any(|line| line.starts_with("[Linux") && line.contains("] iroh"))
    );
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn init_creates_a_valid_file_and_preserves_user_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("portchime.yaml");
    let out = run(dir.path(), &["init"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"Created portchime.yaml\n");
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
        dir.path().join("custom.yml"),
        "services:\n  web: \"[::1]:8080\" # private\n  code: 127.0.0.1:3773\n",
    )
    .unwrap();
    let out = run(dir.path(), &["config", "show", "--config", "custom.yml"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"code -> [redacted]\nweb -> [redacted]\n");
    assert!(out.stderr.is_empty());
}

#[test]
fn invalid_files_never_print_raw_values_or_partial_output() {
    let dir = tempfile::tempdir().unwrap();
    for invalid in [
        "web: sensitive-value",
        "web: \"sensitive-value",
        "web: \"[2001:db8::7]:8899\"",
        "web: 192.0.2.1:8899",
        "code: sensitive-value",
        "bad name: sensitive-value",
        "!!binary Y29kZQ==: 127.0.0.1:8899",
    ] {
        fs::write(
            dir.path().join("portchime.yaml"),
            format!("services:\n  code: \"127.0.0.1:3773\"\n  {invalid}\n"),
        )
        .unwrap();
        for action in ["check", "show"] {
            let out = run(dir.path(), &["config", action]);
            assert!(!out.status.success());
            assert!(out.stdout.is_empty());
            let error = String::from_utf8(out.stderr).unwrap();
            assert!(error.contains("portchime.yaml"));
            for private in [
                "sensitive-value",
                "Y29kZQ==",
                "2001:db8",
                "192.0.2.1",
                "8899",
                "127.0.0.1",
                "3773",
            ] {
                assert!(!error.contains(private));
            }
        }
    }
}

#[test]
fn explicit_yaml_paths_work_for_every_command() {
    let dir = tempfile::tempdir().unwrap();
    for path in ["custom.yaml", "custom.yml"] {
        let init = run(dir.path(), &["--config", path, "init"]);
        assert!(init.status.success());
        assert!(dir.path().join(path).is_file());
        let check = run(dir.path(), &["config", "check", "--config", path]);
        assert!(check.status.success());
        assert_eq!(check.stdout, b"Valid configuration (1 service)\n");
        let show = run(dir.path(), &["config", "show", "--config", path]);
        assert!(show.status.success());
        assert_eq!(show.stdout, b"web -> [redacted]\n");
    }
    assert!(!dir.path().join("portchime.yaml").exists());
}

#[test]
fn oversized_files_are_rejected_even_if_the_prefix_is_valid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("portchime.yaml");
    let mut source = "services:\n  web: 127.0.0.1:8080\n#".to_owned();
    source.push_str(&"x".repeat(portchime::MAX_CONFIG_BYTES - source.len()));
    fs::write(&path, &source).unwrap();
    assert!(run(dir.path(), &["config", "check"]).status.success());

    // The extra byte read by the CLI splits this two-byte UTF-8 character.
    source.push('é');
    fs::write(&path, &source).unwrap();
    assert!(portchime::parse_services(&source).is_err());
    for action in ["check", "show"] {
        let out = run(dir.path(), &["config", action]);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(error.contains("1 MiB"));
        assert!(!error.contains("127.0.0.1"));
    }
}

#[test]
fn config_read_failure_keeps_the_offline_diagnostic() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["config", "check", "--config", "."]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.starts_with(b"error: could not read .: "));
}
