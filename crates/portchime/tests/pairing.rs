use std::os::unix::process::CommandExt;
use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_portchime"));
    command
        .env("PORTCHIME_KEYCHAIN", "/dev/null")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .args(["--profile", "p", "pair"]);
    command
}

#[test]
fn pairing_arguments_never_echo_a_misplaced_invitation() {
    for args in [
        &["join", "private-invitation"][..],
        &["join", "--invitation=private-invitation"],
        &["join", "--host", "private-invitation"],
        &["approve", "private-invitation"],
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains("private prompt"));
        assert!(!message.contains("private-invitation"));
    }
}

#[test]
fn no_controlling_terminal_means_no_invitation_or_profile_creation() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&["invite"][..], &["join", "--create-profile"], &["approve"]] {
        let mut command = cli();
        command.current_dir(dir.path()).args(args);
        // SAFETY: setsid is async-signal-safe and detaches just the child from the test runner's terminal.
        unsafe {
            command.pre_exec(|| nix::unistd::setsid().map(|_| ()).map_err(Into::into));
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("private foreground terminal")
        );
    }
    assert!(!dir.path().join("p").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn prompting_authorizes_only_an_existing_client() {
    let help = cli().args(["join", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("--allow-keychain-prompt")
    );
    let denied = cli()
        .args(["join", "--create-profile", "--allow-keychain-prompt"])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
}
