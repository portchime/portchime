use std::os::unix::process::CommandExt;
use std::process::Command;

const CODE: &str = "0745380261";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_portchime"));
    command
        .env("PORTCHIME_KEYCHAIN", "/dev/null")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .args(["--profile", "p"]);
    // SAFETY: setsid is async-signal-safe and detaches just the child from the test runner's terminal.
    unsafe {
        command.pre_exec(|| nix::unistd::setsid().map(|_| ()).map_err(Into::into));
    }
    command
}

#[test]
fn arguments_never_echo_a_misplaced_code() {
    for args in [
        &["pair", "join", "studio", CODE][..],
        &["pair", "join", "studio", "074", "538", "0261"],
        &["pair", "join", "studio", "--code=0745380261"],
        &["pair", "join", "studio", "--address", CODE],
        &["pair", "invite", "laptop", "--bind", CODE],
        &["pair", "approve", CODE],
        &["pair", CODE],
        &["grant", "laptop", "web", CODE],
        &["status", CODE],
        &["host", "stop", "538", "0261"],
        &[CODE],
        &["--0745380261"],
        &[" 074 538 0261"],
        &["code=0745380261"],
        &["status", " 0745380261"],
        &["host", "run", "--allow-keychain-prompt=0745380261"],
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.starts_with("error: invalid"));
        assert!(!message.contains("538") && !message.contains("0261"));
        assert_eq!(
            args[0] == "pair",
            message.contains("Enter a code only when")
        );
    }
}

#[test]
fn no_controlling_terminal_means_no_code_and_no_new_profile() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["pair", "invite", "laptop"][..],
        &["pair", "invite", CODE],
        &["pair", "join", "studio", "--create-profile"],
    ] {
        let output = cli().current_dir(dir.path()).args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains("private foreground terminal"));
        assert!(!message.contains(CODE));
    }
    assert!(!dir.path().join("p").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn prompting_authorizes_only_an_existing_client() {
    let help = cli().args(["pair", "join", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("--allow-keychain-prompt")
    );
    let join = [
        "pair",
        "join",
        "studio",
        "--create-profile",
        "--allow-keychain-prompt",
    ];
    let denied = cli().args(join).output().unwrap();
    assert_eq!(denied.status.code(), Some(2));
}
