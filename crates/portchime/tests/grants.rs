//! The default checks must never read a developer's key store.

use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use portchime::{
    client,
    host::{self, desktop},
    pairing::{self, Join, Terminal},
};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Approves every comparison. The host shares its code and address, and the
/// client enters them.
struct Operator(watch::Sender<Vec<String>>);

impl Terminal for Operator {
    fn say(&mut self, text: &str) {
        if text.starts_with("Code ") {
            let values = text.lines().filter_map(|line| line.get(9..));
            self.0.send_replace(values.map(str::to_owned).collect());
        }
    }

    async fn ask(&mut self, question: &str) -> Option<Zeroizing<String>> {
        let line = match question {
            _ if question.starts_with("Enter the code") => 0,
            _ if question.contains("Enter the address") => 1,
            _ => return Some("match".to_owned().into()),
        };
        let mut shown = self.0.subscribe();
        let shown = shown.wait_for(|lines| !lines.is_empty()).await.ok()?;
        let value = shown[line].split("  ").next()?;
        Some(value.to_owned().into())
    }

    async fn interrupted(&mut self) {
        std::future::pending().await
    }
}

fn rejected(dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_portchime"));
    command
        .current_dir(dir)
        .args(["--profile", "absent"])
        .args(args)
        .env("PORTCHIME_KEYCHAIN", dir.join("missing.keychain-db"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null");
    // SAFETY: setsid is async-signal-safe. Only the child loses its controlling terminal.
    unsafe {
        command.pre_exec(|| nix::unistd::setsid().map(drop).map_err(Into::into));
    }
    let result = command.output().unwrap();
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(!dir.join("absent").exists());
    let error = String::from_utf8(result.stderr).unwrap();
    for marker in ["private-marker", "127.0.0.1", dir.to_str().unwrap()] {
        assert!(!error.contains(marker));
    }
    error
}

#[test]
fn a_redirected_confirmation_cannot_authorize_a_grant_or_disclose_an_identity() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&["grant", "phone", "code"][..], &["identity"]] {
        assert!(rejected(dir.path(), args).contains("private foreground terminal"));
    }
}

#[test]
fn opens_require_an_explicit_route_and_never_accept_a_destination() {
    let dir = tempfile::tempdir().unwrap();
    let open = [
        "open",
        "laptop",
        "code",
        "--route",
        "127.0.0.1:1",
        "--listen",
    ];
    for args in [
        &["list", "laptop"][..],
        &["host", "run", "--session=private-marker"],
        &["open", "laptop", "code", "--listen", "127.0.0.1:2"],
        &[&open[..], &["[::1%0]:2"]].concat(),
        &[&open[..], &["127.0.0.1:2", "--target", "private-marker"]].concat(),
    ] {
        assert!(rejected(dir.path(), args).contains("invalid"));
    }
}

#[tokio::test]
#[ignore = "requires an explicitly selected disposable key store"]
async fn protected_profiles_recheck_consent_on_apply_revoke_restart_and_unpair() {
    assert!(std::env::var("PORTCHIME_DISPOSABLE_STORE").as_deref() == Ok("yes"));
    #[cfg(target_os = "macos")]
    assert!(std::env::var_os("PORTCHIME_KEYCHAIN").is_some());
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let server = root.path().join("s");
    let device = root.path().join("c");
    let file = root.path().join("services.yml");
    let ip = Ipv4Addr::LOCALHOST;
    let route = UdpSocket::bind((ip, 0)).unwrap().local_addr().unwrap();
    let target = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let original = format!(
        "services:\n  code: {}\n  web: 127.0.0.1:80\n",
        target.local_addr().unwrap()
    );
    fs::write(&file, &original).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    host::setup(&server, &file).unwrap();
    let run = || {
        let mut owner = host::Host::start(&server, &file).unwrap();
        owner.enable_sessions(route).unwrap();
        std::thread::spawn(move || owner.serve())
    };
    let worker = run();
    let (mut owner, mut guest) = {
        let shown = watch::Sender::new(Vec::new());
        (Operator(shown.clone()), Operator(shown))
    };
    let join = Join {
        create_profile: true,
        bind: Some(ip.into()),
        ..Join::default()
    };
    let (host, client) = tokio::try_join!(
        pairing::invite(&server, "phone", None, false, &mut owner),
        pairing::join(&device, "laptop", join, &mut guest)
    )
    .unwrap();
    assert_eq!(host, "Paired with phone. Nothing is shared yet.");
    assert_eq!(
        client,
        "Paired with laptop. Pairing shares nothing by itself."
    );
    let list = || client::list(&device, "laptop", ip.into(), route);
    assert!(list().await.unwrap().is_empty());
    let preview = || desktop::preview(&server, "phone", "code").unwrap().0;
    let grant = |token| desktop::allow(&server, "phone", "code", token);
    // Previewing again replaces the pending approval.
    let replaced = preview();
    preview();
    assert!(grant(replaced).is_err());
    grant(preview()).unwrap();
    let first = list().await.unwrap()[0].0;
    let pending = preview();
    fs::write(&file, "services:\n  web: 127.0.0.1:80\n").unwrap();
    desktop::apply(&server).unwrap();
    fs::write(&file, &original).unwrap();
    desktop::apply(&server).unwrap();
    assert!(grant(pending).is_err());
    assert!(list().await.unwrap().is_empty());
    grant(preview()).unwrap();
    let second = list().await.unwrap()[0].0;
    assert!(first.service != second.service && first.grant != second.grant);
    assert_eq!(desktop::revoke(&server, "phone", "code"), Ok(true));
    host::stop(&server).unwrap();
    worker.join().unwrap().unwrap();
    let worker = run();
    assert!(list().await.unwrap().is_empty());
    assert_eq!(desktop::unpair(&server, "phone"), Ok(true));
    assert!(list().await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    host::stop(&server).unwrap();
    worker.join().unwrap().unwrap();
}
