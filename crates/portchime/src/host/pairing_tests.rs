use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::thread;

use iroh::{SecretKey, TransportAddr};
use rusqlite::Connection;
use tokio::time::timeout;

use super::*;
use crate::pairing::{Confirmation, approve, cancel, invite, start};
use crate::protocol::pairing::{Invitation, display};
use crate::transport::{Endpoint, Route, pairing::Client};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOCAL: SocketAddr = SocketAddr::new(IP, 0);
const LIMIT: Duration = Duration::from_secs(10);

type StoredPeer = ([u8; 32], String);

// Real profiles, locks, local administration, and transport with an in-memory
// seed provider. Tests must never access the developer's system key store.
#[derive(Clone)]
struct Device {
    dir: PathBuf,
    key: SecretKey,
}

impl Device {
    fn new(root: &Path, name: &str, config: &Path) -> Self {
        let dir = paths::directory(&root.join(name), true).unwrap();
        let database = paths::database(&dir, true).unwrap();
        paths::create_database(&database).unwrap();
        let key = SecretKey::generate();
        let profile = Profile {
            id: "a".repeat(32),
            public_key: *key.public().as_bytes(),
        };
        State::open(&database)
            .unwrap()
            .initialize(&dir, config, &profile)
            .unwrap();
        Self { dir, key }
    }

    fn identity(&self, _: &str) -> Result<identity::Identity> {
        identity::Identity::from_bytes(&self.key.to_bytes())
    }

    fn client(&self) -> ClientProfile {
        ClientProfile::load(&self.dir, |id| self.identity(id)).unwrap()
    }

    fn db(&self) -> Connection {
        Connection::open(self.dir.join("host.sqlite")).unwrap()
    }

    fn peers(&self) -> Vec<StoredPeer> {
        self.pairing_state().0
    }

    fn pairing_state(&self) -> (Vec<StoredPeer>, Option<i64>) {
        let db = self.db();
        let grants = db.table_exists(None, "grants").unwrap().then(|| {
            db.query_row("SELECT count(*) FROM grants", [], |row| row.get(0))
                .unwrap()
        });
        assert_eq!(grants, cfg!(feature = "desktop").then_some(0));
        let peers = db
            .prepare("SELECT public_key, label FROM peers WHERE approved_at > 0")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        (peers, grants)
    }
}

struct Lab {
    host: Device,
    client: Device,
    service: TcpListener,
    worker: Option<thread::JoinHandle<Result<()>>>,
    root: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config = root.path().canonicalize().unwrap().join("web.yml");
        let service = TcpListener::bind(LOCAL).unwrap();
        service.set_nonblocking(true).unwrap();
        fs::write(
            &config,
            format!("services:\n  web: {}", service.local_addr().unwrap()),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let host = Device::new(root.path(), "h", &config);
        let client = Device::new(root.path(), "c", Path::new(""));
        let mut lab = Self {
            root,
            host,
            client,
            service,
            worker: None,
        };
        lab.run();
        lab
    }

    fn run(&mut self) {
        self.run_for(crate::protocol::pairing::LIFETIME);
    }

    fn run_for(&mut self, lifetime: Duration) {
        self.run_with(|server| server.lifetime = lifetime);
    }

    fn run_with(&mut self, configure: impl FnOnce(&mut crate::pairing::Server)) {
        let mut host = Host::open(
            &self.host.dir,
            &self.root.path().join("web.yml"),
            |id| self.host.identity(id),
            catalog,
        )
        .unwrap();
        configure(&mut host.pairing);
        self.worker = Some(thread::spawn(move || host.serve()));
    }

    fn stop(&mut self) {
        stop(&self.host.dir).unwrap();
        self.worker.take().unwrap().join().unwrap().unwrap();
        assert_eq!(
            self.service.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    fn issue(&self) -> Invitation {
        let text = invite(&self.host.dir, IP).unwrap();
        let invitation = Invitation::parse(&text, IP).unwrap();
        assert_eq!(invitation.host, self.host.key.public());
        invitation
    }

    async fn codes(&self) -> (Confirmation, Confirmation) {
        let profile = self.client.client();
        let token = self.issue();
        let (host, client) = tokio::try_join!(
            approve(&self.host.dir, "phone"),
            start(profile, LOCAL, "laptop", token)
        )
        .unwrap();
        assert!(host.code() == client.code());
        (host, client)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = stop(&self.host.dir);
        }
    }
}

#[test]
fn client_creation_and_loading_preserve_host_binding_and_lock() {
    let mut lab = Lab::new();
    for running in [true, false] {
        if !running {
            lab.stop();
        }
        let dir = &lab.host.dir;
        assert!(ClientProfile::load(dir, |_| panic!("unexpected key lookup")).is_err());
        assert!(
            initialize(
                dir,
                Path::new(""),
                |_, _| panic!("unexpected key write"),
                |_| panic!("unexpected key lookup")
            )
            .is_err()
        );
    }
    lab.run();
    assert_eq!(status(&lab.host.dir).unwrap().services, 1);
    let client = lab.client.client();
    assert!(ClientProfile::load(&lab.client.dir, |_| panic!("second writer")).is_err());
    drop(client);
    assert!(ClientProfile::load(&lab.client.dir, |id| lab.host.identity(id)).is_err());
}

#[tokio::test]
async fn only_the_atomic_winner_can_pair_and_a_replacement_key_cannot_take_its_label() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let other = Device::new(lab.root.path(), "other", Path::new(""));
        let invitation = lab.issue();
        assert!(invite(&lab.host.dir, IP).is_err());
        let duplicate = Invitation::parse(&invitation.encode(), IP).unwrap();
        let (a, b) = tokio::join!(
            start(lab.client.client(), LOCAL, "laptop", invitation),
            start(other.client(), LOCAL, "laptop", duplicate),
        );
        let (winner, loser, pending) = match (a, b) {
            (Ok(p), Err(_)) => (&lab.client, &other, p),
            (Err(_), Ok(p)) => (&other, &lab.client, p),
            _ => panic!("expected exactly one claimant"),
        };
        let owner = approve(&lab.host.dir, "phone").await.unwrap();
        assert!(pending.code() == owner.code());
        tokio::try_join!(owner.confirm(true), pending.confirm(true)).unwrap();
        let expected = *winner.key.public().as_bytes();
        assert!(winner.peers() == [(*lab.host.key.public().as_bytes(), "laptop".into())]);
        assert!(loser.peers().is_empty());
        let loser = loser.clone();
        let loser_profile = loser.client();
        lab.stop();
        assert!(lab.host.peers() == [(expected, "phone".into())]);
        lab.run();
        let request = start(loser_profile, LOCAL, "laptop", lab.issue())
            .await
            .unwrap();
        let host = approve(&lab.host.dir, "phone").await.unwrap();
        let (a, b) = tokio::join!(host.confirm(true), request.confirm(true));
        assert!(a.is_err_and(|reason| reason.contains("different key")));
        assert!(b.is_err_and(|reason| reason.contains("declined")));
        lab.stop();
        assert!(lab.host.peers() == [(expected, "phone".into())]);
        assert!(loser.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn decline_cancel_and_restart_consume_claims_without_losing_the_client_identity() {
    let mut lab = Lab::new();
    for action in 0..4 {
        timeout(LIMIT, async {
            let (mut owner, mut client) = lab.codes().await;
            match action {
                0 | 1 => {
                    let (a, b) =
                        tokio::join!(owner.confirm(action == 0), client.confirm(action == 1));
                    assert!(a.is_err() && b.is_err());
                }
                _ => {
                    if action == 2 {
                        cancel(&lab.host.dir).unwrap();
                    } else {
                        lab.stop();
                    }
                    tokio::join!(owner.interrupted(), client.interrupted());
                    drop(client);
                }
            }
            if lab.worker.is_some() {
                lab.stop();
            }
            assert!(lab.host.peers().is_empty());
            assert!(lab.client.peers().is_empty());
            lab.run();
            assert!(approve(&lab.host.dir, "phone").await.is_err());
        })
        .await
        .unwrap();
    }
    timeout(LIMIT, async {
        let (a, b) = lab.codes().await;
        tokio::try_join!(a.confirm(true), b.confirm(true)).unwrap();
        lab.stop();
        assert!(lab.host.peers()[0].0 == *lab.client.key.public().as_bytes());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn session_wrong_pin_bad_secret_and_replayed_claim_cannot_enter_pairing() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let old = lab.issue();
        cancel(&lab.host.dir).unwrap();
        let pending = lab.issue();
        let address = pending.address;
        let session = Endpoint::bind(lab.client.key.clone(), pending.host, Route::Direct(LOCAL))
            .await
            .unwrap();
        assert!(session.connect(TransportAddr::Ip(address)).await.is_err());
        session.close().await;
        assert!(
            Client::connect(
                lab.client.key.clone(),
                LOCAL,
                SecretKey::generate().public(),
                address
            )
            .await
            .is_err()
        );
        let mut bad = pending.claim.clone();
        bad[47] ^= 1;
        for claim in [old.claim, bad] {
            let (endpoint, connection) =
                Client::connect(SecretKey::generate(), LOCAL, pending.host, address)
                    .await
                    .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&claim[..]).await.unwrap();
            assert!(recv.read_exact(&mut [0]).await.is_err());
            endpoint.close().await;
        }
        let (endpoint, connection) =
            Client::connect(lab.client.key.clone(), LOCAL, pending.host, address)
                .await
                .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&pending.claim[..]).await.unwrap();
        let mut ready = [0];
        recv.read_exact(&mut ready).await.unwrap();
        assert_eq!(ready, [1]);
        let owner = approve(&lab.host.dir, "phone").await.unwrap();
        let context = [
            &[1u8][..],
            &pending.claim[..16],
            pending.host.as_bytes(),
            lab.client.key.public().as_bytes(),
        ]
        .concat();
        let mut code = [0; 4];
        connection
            .export_keying_material(&mut code, b"EXPORTER-portchime-compare-v1", &context)
            .unwrap();
        assert!(owner.code() == display(code));
        assert!(
            timeout(Duration::from_millis(80), connection.open_bi())
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(80), connection.open_uni())
                .await
                .is_err()
        );
        send.write_all(&[2, 0]).await.unwrap();
        send.finish().unwrap();
        assert!(owner.confirm(true).await.is_err());
        endpoint.close().await;
        lab.stop();
        assert!(lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn interrupted_completion_retries_only_the_original_identity_and_label() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        drop(lab.client.client());
        // Stop the client commit after it receives the authenticated completion.
        lab.client.db().execute_batch(
            "CREATE TRIGGER fault BEFORE INSERT ON peers BEGIN SELECT RAISE(ABORT, 'private-marker'); END;"
        ).unwrap();
        let (owner, client) = lab.codes().await;
        let (host_result, guest_result) = tokio::join!(owner.confirm(true), client.confirm(true));
        assert!(host_result.is_err_and(|reason| reason.contains("host saved") && reason.contains("storage")));
        assert!(guest_result.is_err_and(|e| e.contains("incomplete") && !e.contains("private-marker")));
        lab.stop();
        let saved = lab.host.peers();
        assert_eq!(saved.len(), 1);
        assert!(lab.client.peers().is_empty());
        lab.client.db().execute_batch("DROP TRIGGER fault").unwrap();
        lab.run();
        let (owner, client) = lab.codes().await;
        tokio::try_join!(owner.confirm(true), client.confirm(true)).unwrap();
        lab.stop();
        assert!(saved == lab.host.peers());
        assert!(lab.client.peers()[0].0 == *lab.host.key.public().as_bytes());
        let profile = lab.client.client();
        assert!(profile.state.check_peer(lab.host.key.public().as_bytes(), "other").is_err());
        assert!(profile.state.check_peer(SecretKey::generate().public().as_bytes(), "laptop").is_err());
    }).await.unwrap();
}

#[tokio::test]
async fn a_failed_host_write_never_completes_the_client() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        lab.host.db().execute_batch(
            "CREATE TRIGGER fault BEFORE INSERT ON peers BEGIN SELECT RAISE(ABORT, 'private-marker'); END;"
        ).unwrap();
        lab.run();
        let (owner, client) = lab.codes().await;
        let (a, b) = tokio::join!(owner.confirm(true), client.confirm(true));
        let original = a.unwrap_err();
        assert!(original.contains("storage") && !original.contains("private-marker"));
        assert!(b.is_err_and(|reason| reason.contains("declined")));
        for _ in 0..2 {
            assert_eq!(cancel(&lab.host.dir).unwrap_err(), original);
            assert!(approve(&lab.host.dir, "phone").await.is_err_and(|error| error == original));
        }
        lab.stop();
        assert!(lab.host.peers().is_empty());
        assert!(lab.client.peers().is_empty());
    }).await.unwrap();
}

#[tokio::test]
#[ignore = "run in release mode on an idle machine"]
async fn compare_code_display() {
    use std::time::Instant;

    async fn measure(pairing: bool) -> Duration {
        let mut lab = Lab::new();
        let profile = lab.client.client();
        let host_key = lab.host.key.clone();
        let guest_key = lab.client.key.clone();
        let start_time = Instant::now();
        if pairing {
            let token = lab.issue();
            let (owner, client) = tokio::try_join!(
                approve(&lab.host.dir, "phone"),
                start(profile, LOCAL, "laptop", token)
            )
            .unwrap();
            // Both prompts have the formatted code. Exclude human response time.
            assert!(owner.code() == client.code());
            let elapsed = start_time.elapsed();
            cancel(&lab.host.dir).unwrap();
            lab.stop();
            elapsed
        } else {
            let host = Endpoint::bind(host_key, guest_key.public(), Route::Direct(LOCAL))
                .await
                .unwrap();
            let client = Endpoint::bind(guest_key, lab.host.key.public(), Route::Direct(LOCAL))
                .await
                .unwrap();
            let (a, _b) = tokio::try_join!(client.connect(host.address()), host.accept()).unwrap();
            let elapsed = start_time.elapsed();
            a.close(0u32.into(), b"");
            tokio::join!(client.close(), host.close());
            lab.stop();
            elapsed
        }
    }
    let mut samples = [Vec::new(), Vec::new()];
    for i in 0..=30 {
        for (index, times) in samples.iter_mut().enumerate() {
            let elapsed = timeout(LIMIT, measure(index == 1)).await.unwrap();
            if i > 0 {
                times.push(elapsed);
            }
        }
    }
    let [baseline, candidate] = samples.map(|mut times| {
        times.sort();
        let median = (times[14] + times[15]) / 2;
        println!("median {median:?}, slowest {:?}", times[29]);
        median
    });
    assert!(candidate <= baseline + Duration::from_millis(500));
}

#[tokio::test]
async fn lost_reply_after_host_commit_never_installs_client_trust() {
    use crate::transport::pairing::Listener;
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        let mut listener = Listener::bind(lab.host.key.clone(), LOCAL).await.unwrap();
        let token = Invitation::issue(lab.host.key.public(), listener.address()).unwrap();
        let claim = token.claim.clone();
        let guest = async {
            let pending = start(lab.client.client(), LOCAL, "laptop", token)
                .await
                .unwrap();
            assert!(
                pending
                    .confirm(true)
                    .await
                    .is_err_and(|reason| reason.contains("incomplete"))
            );
        };
        let host = async {
            let connection = listener.accept().await.unwrap();
            connection.set_max_concurrent_bi_streams(1u32.into());
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let mut bytes = [0u8; 48];
            recv.read_exact(&mut bytes).await.unwrap();
            assert!(bytes == *claim);
            send.write_all(&[1]).await.unwrap();
            assert_eq!(recv.read_to_end(1).await.unwrap(), [2]);
            let mut state = State::open(&paths::database(&lab.host.dir, false).unwrap()).unwrap();
            state
                .save_peer(connection.remote_id().as_bytes(), "phone")
                .unwrap();
            connection.close(1u32.into(), b"");
            listener.close().await;
        };
        tokio::join!(guest, host);
        assert_eq!(lab.host.peers().len(), 1);
        assert!(lab.client.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_the_owner_prompt_while_waiting_withdraws_confirmation() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (owner, mut client) = lab.codes().await;
        assert!(
            timeout(Duration::from_millis(80), owner.confirm(true))
                .await
                .is_err()
        );
        client.interrupted().await;
        drop(client);
        lab.stop();
        assert!(lab.host.peers().is_empty());
        assert!(lab.client.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_transport_ack_cannot_confirm_a_client_save() {
    for action in ["cancel", "stop", "disconnect", "no report"] {
        timeout(LIMIT, async {
            let mut lab = Lab::new();
            if action == "no report" {
                // The host deadline expires after commit but before the bounded report wait.
                lab.stop();
                lab.run_for(Duration::from_secs(2));
            }
            drop(lab.client.client());
            let invitation = lab.issue();
            let (endpoint, connection) = Client::connect(
                lab.client.key.clone(),
                LOCAL,
                invitation.host,
                invitation.address,
            )
            .await
            .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&invitation.claim[..]).await.unwrap();
            let mut ready = [0];
            recv.read_exact(&mut ready).await.unwrap();
            assert_eq!(ready, [1]);
            let owner = approve(&lab.host.dir, "phone").await.unwrap();
            send.write_all(&[2]).await.unwrap();
            send.finish().unwrap();
            let (result, ()) = tokio::join!(owner.confirm(true), async {
                // Receiving Complete proves the host committed. Withhold the
                // client's application report even when QUIC acknowledges it.
                assert_eq!(recv.read_to_end(1).await.unwrap(), [3]);
                match action {
                    "cancel" => {
                        assert!(cancel(&lab.host.dir).unwrap_err().contains("already saved"))
                    }
                    "stop" => lab.stop(),
                    "disconnect" => connection.close(0u32.into(), b""),
                    _ => (),
                }
            });
            let message = result.unwrap_err();
            assert!(
                message.contains("host saved") && message.contains("unconfirmed"),
                "{message}"
            );
            if action == "no report" {
                assert!(message.contains("delivered"));
            }
            endpoint.close().await;
            if lab.worker.is_some() {
                lab.stop();
            }
            lab.run();
            lab.stop();
            assert!(lab.host.peers() == [(*lab.client.key.public().as_bytes(), "phone".into())]);
            assert!(lab.client.peers().is_empty());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn expired_claim_closes_both_prompts_and_keeps_storage_empty() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        lab.run_for(Duration::from_secs(1));
        let (mut owner, mut guest) = lab.codes().await;
        let (a, b) = tokio::join!(owner.interrupted(), guest.interrupted());
        assert!(a.contains("expired") && b.contains("expired"), "{a}, {b}");
        assert!(cancel(&lab.host.dir).unwrap_err().contains("expired"));
        assert!(owner.confirm(true).await.is_err());
        assert!(guest.confirm(true).await.is_err());
        lab.stop();
        lab.run();
        lab.stop();
        assert!(lab.host.peers().is_empty());
        assert!(lab.client.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_an_unclaimed_invitation_allows_a_replacement_prompt() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let token = lab.issue();
        assert!(
            timeout(Duration::from_millis(80), approve(&lab.host.dir, "lost"))
                .await
                .is_err()
        );
        let (host, guest) = tokio::try_join!(
            approve(&lab.host.dir, "phone"),
            start(lab.client.client(), LOCAL, "laptop", token)
        )
        .unwrap();
        assert!(host.code() == guest.code());
        assert!(approve(&lab.host.dir, "other").await.is_err());
        tokio::try_join!(host.confirm(true), guest.confirm(true)).unwrap();
        for _ in 0..2 {
            assert!(
                cancel(&lab.host.dir)
                    .unwrap_err()
                    .contains("already completed")
            );
        }
        lab.stop();
        assert!(lab.host.peers() == [(*lab.client.key.public().as_bytes(), "phone".into())]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipv6_comparison_and_reciprocal_storage() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let ip = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let token = Invitation::parse(&invite(&lab.host.dir, ip).unwrap(), ip).unwrap();
        let (host, guest) = tokio::try_join!(
            approve(&lab.host.dir, "phone"),
            start(lab.client.client(), SocketAddr::new(ip, 0), "laptop", token)
        )
        .unwrap();
        assert!(host.code() == guest.code());
        tokio::try_join!(host.confirm(true), guest.confirm(true)).unwrap();
        lab.stop();
        assert!(lab.host.peers()[0].0 == *lab.client.key.public().as_bytes());
        assert!(lab.client.peers()[0].0 == *lab.host.key.public().as_bytes());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hitting_both_claim_limits_preserves_the_pending_winner() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let invitation = lab.issue();
        let connect = |key| Client::connect(key, LOCAL, invitation.host, invitation.address);
        let (client, connection) = connect(lab.client.key.clone()).await.unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&invitation.claim[..16]).await.unwrap();
        let repeated = SecretKey::generate();
        let mut stalls = Vec::new();
        for i in 0..7 {
            let key = if i < 3 {
                repeated.clone()
            } else {
                SecretKey::generate()
            };
            let (ep, c) = connect(key).await.unwrap();
            let streams = c.open_bi().await.unwrap();
            stalls.push((ep, c, streams));
            if i == 2 {
                let (_ep, extra) = connect(repeated.clone()).await.unwrap();
                assert!(extra.open_bi().await.is_err());
            }
        }
        let (_ep, extra) = connect(SecretKey::generate()).await.unwrap();
        assert!(extra.open_bi().await.is_err());
        send.write_all(&invitation.claim[16..]).await.unwrap();
        let mut ready = [0];
        recv.read_exact(&mut ready).await.unwrap();
        assert_eq!(ready, [1]);
        let owner = approve(&lab.host.dir, "phone").await.unwrap();
        assert!(
            owner.code()
                == display(
                    invitation
                        .comparison(&connection, lab.client.key.public())
                        .unwrap()
                )
        );
        assert!(owner.confirm(false).await.is_err());
        client.close().await;
        lab.stop();
        assert!(lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_burst_of_bad_handshakes_does_not_consume_the_invitation() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let invitation = lab.issue();
        for _ in 0..33 {
            let wrong = SecretKey::generate().public();
            assert!(
                Client::connect(SecretKey::generate(), LOCAL, wrong, invitation.address)
                    .await
                    .is_err()
            );
        }
        let (host, guest) = tokio::try_join!(
            approve(&lab.host.dir, "phone"),
            start(lab.client.client(), LOCAL, "laptop", invitation)
        )
        .unwrap();
        assert!(host.code() == guest.code());
        tokio::try_join!(host.confirm(true), guest.confirm(true)).unwrap();
        lab.stop();
        assert_eq!(lab.host.peers().len(), 1);
    })
    .await
    .unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn client_retry_keeps_the_existing_identity_and_checks_the_original_binding() {
    let lab = Lab::new();
    let denied = ClientProfile::load(&lab.client.dir, |_| Err(identity::KEYCHAIN_DENIED));
    assert!(denied.is_err_and(|e| e.contains("pair join with --allow-keychain-prompt")));
    let original = lab.client.client();
    assert!(original.key.public() == lab.client.key.public());
    drop(original);
    assert!(ClientProfile::load(&lab.client.dir, |id| lab.host.identity(id)).is_err());
    assert!(lab.client.peers().is_empty());
    assert!(ClientProfile::retry_with_prompt(&lab.root.path().join("missing")).is_err());
}

#[tokio::test]
async fn unvalidated_addresses_cannot_fill_the_pairing_handshake_slots() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let invitation = lab.issue();
        let _held =
            crate::transport::pairing::stall_handshakes(invitation.host, invitation.address, false)
                .await;
        let (owner, guest) = tokio::try_join!(
            approve(&lab.host.dir, "phone"),
            start(lab.client.client(), LOCAL, "laptop", invitation)
        )
        .unwrap();
        assert!(owner.code() == guest.code());
        tokio::try_join!(owner.confirm(true), guest.confirm(true)).unwrap();
        lab.stop();
        assert!(lab.host.peers() == [(*lab.client.key.public().as_bytes(), "phone".into())]);
        assert!(lab.client.peers() == [(*lab.host.key.public().as_bytes(), "laptop".into())]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unclaimed_expiry_and_explicit_cancellation_have_distinct_results() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        lab.run_for(Duration::from_secs(1));
        lab.issue();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(cancel(&lab.host.dir).unwrap_err().contains("expired"));
        lab.issue();
        assert!(
            approve(&lab.host.dir, "phone")
                .await
                .is_err_and(|e| e.contains("expired"))
        );
        for _ in 0..2 {
            assert!(cancel(&lab.host.dir).unwrap_err().contains("expired"));
        }
        lab.issue();
        let (approval, ()) = tokio::join!(approve(&lab.host.dir, "phone"), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel(&lab.host.dir).unwrap();
        });
        assert!(approval.is_err_and(|e| e.contains("cancelled")));
        assert!(cancel(&lab.host.dir).is_err());
        lab.stop();
        assert!(lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_screens_distinguish_cancellation_and_rejection() {
    let mut lab = Lab::new();
    for by_owner in [true, false] {
        for cancel_request in [true, false] {
            timeout(LIMIT, async {
                let (owner, guest) = lab.codes().await;
                let (voter, mut other) = if by_owner {
                    (owner, guest)
                } else {
                    (guest, owner)
                };
                let decision = async {
                    if cancel_request {
                        voter.cancel().await
                    } else {
                        voter.confirm(false).await
                    }
                };
                let (result, peer) = tokio::join!(decision, other.interrupted());
                let reason = result.unwrap_err();
                assert!(reason.contains(if cancel_request {
                    "cancelled"
                } else {
                    "declined"
                }));
                assert_eq!(peer, reason);
                drop(other);
                lab.stop();
                assert!(lab.host.peers().is_empty() && lab.client.peers().is_empty());
                lab.run();
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn dropping_either_comparison_consumes_only_that_invitation() {
    let mut lab = Lab::new();
    for drop_client in [true, false] {
        timeout(LIMIT, async {
            let (mut owner, mut guest) = lab.codes().await;
            if drop_client {
                drop(guest);
                assert!(
                    timeout(Duration::from_secs(2), owner.interrupted())
                        .await
                        .unwrap()
                        .contains("cancelled")
                );
            } else {
                drop(owner);
                assert!(
                    timeout(Duration::from_secs(2), guest.interrupted())
                        .await
                        .unwrap()
                        .contains("connection lost")
                );
                drop(guest);
            }
            assert!(approve(&lab.host.dir, "phone").await.is_err());
            assert!(cancel(&lab.host.dir).is_err());
            // The caller no longer holds the client writer lock.
            drop(lab.client.client());
            lab.stop();
            assert!(lab.host.peers().is_empty() && lab.client.peers().is_empty());
            lab.run();
        })
        .await
        .unwrap();
    }
    timeout(LIMIT, async {
        let (owner, guest) = lab.codes().await;
        tokio::try_join!(owner.confirm(true), guest.confirm(true)).unwrap();
        lab.stop();
        assert_eq!(lab.host.peers().len(), 1);
        assert_eq!(lab.client.peers().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn guest_dropped_before_approval_cannot_leave_an_approvable_code() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let invitation = lab.issue();
        let guest = start(lab.client.client(), LOCAL, "laptop", invitation)
            .await
            .unwrap();
        drop(guest);
        // Permit the loopback close to reach the host before attaching the owner.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(approve(&lab.host.dir, "phone").await.is_err());
        lab.stop();
        assert!(lab.host.peers().is_empty() && lab.client.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_deadline_after_confirm_reports_expiry_without_guessing_the_host_write() {
    use crate::pairing::deadline::{Event, Event::*, PROBE, Probe};
    use crate::protocol::pairing::Reason;
    use tokio::sync::{mpsc, oneshot};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Case {
        NoApproval,
        WithholdComplete,
        BarrierOnly,
        DeliverComplete,
    }
    use Case::*;

    // Keep the receiver outside the watchdog so a panic or timeout still
    // reports the last observed event, including a missing acknowledgment.
    struct Trace {
        case: Case,
        pending: mpsc::UnboundedReceiver<Event>,
        events: Vec<Event>,
    }

    impl Trace {
        async fn expect(&mut self, expected: Event) {
            self.events.push(self.pending.recv().await.unwrap());
            assert_eq!(self.events.last(), Some(&expected));
        }

        fn drain(&mut self) {
            while let Ok(event) = self.pending.try_recv() {
                self.events.push(event);
            }
        }
    }

    impl Drop for Trace {
        fn drop(&mut self) {
            self.drain();
            let line = format!("{:?} - {:?}", self.case, self.events);
            eprintln!("{line}");
        }
    }

    for case in [NoApproval, WithholdComplete, BarrierOnly, DeliverComplete] {
        let (events, pending) = mpsc::unbounded_channel();
        let mut trace = Trace {
            case,
            pending,
            events: Vec::new(),
        };
        let result = timeout(LIMIT, async {
            let deliver = case == DeliverComplete;
            let forward = matches!(case, BarrierOnly | DeliverComplete);
            let probe = Probe {
                events,
                release: (!deliver).then(Default::default),
            };
            let mut lab = Lab::new();
            lab.stop();
            lab.run_with(|server| server.deadline_probe = Some(probe.clone()));
            let mut token = lab.issue();
            trace.expect(if deliver { Open } else { Armed }).await;

            let address = token.address;
            let proxy = tokio::net::UdpSocket::bind(LOCAL).await.unwrap();
            token.address = proxy.local_addr().unwrap();
            let (cut, mut cut_rx) = oneshot::channel();
            let ack = probe.events.clone();
            // BarrierOnly keeps both directions open to check that withholding
            // Complete does not depend on which path the transport chooses.
            let relay = tokio::spawn(async move {
                let mut client = None;
                let mut ack = Some(ack);
                let mut forward = true;
                let mut packet = [0; 65536];
                loop {
                    tokio::select! {
                        biased;
                        result = &mut cut_rx, if ack.is_some() => {
                            forward = result.unwrap();
                            ack.take().unwrap().send(ProxyForwarding(forward)).unwrap();
                        }
                        received = proxy.recv_from(&mut packet) => {
                            let (n, source) = received.unwrap();
                            if source != address {
                                client = Some(source);
                                proxy.send_to(&packet[..n], address).await.unwrap();
                            } else if forward {
                                proxy.send_to(&packet[..n], client.unwrap()).await.unwrap();
                            }
                        }
                    }
                }
            });
            let profile = lab.client.client();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            token.deadline = deadline;
            let (mut owner, guest) = tokio::try_join!(
                approve(&lab.host.dir, "phone"),
                start(profile, LOCAL, "laptop", token)
            )
            .unwrap();
            assert!(owner.code() == guest.code());
            cut.send(forward).unwrap();
            trace.expect(ProxyForwarding(forward)).await;

            // Report each result as it arrives, even if the other future stalls.
            // The results contain only fixed diagnostics, never comparison codes.
            let client = async {
                let result = PROBE.scope(probe, guest.confirm(true)).await;
                eprintln!("{case:?} - client report {result:?}");
                result
            };
            let host = async {
                // Even without host approval the claim must reach Confirm.
                trace.expect(Confirm).await;
                let result = if case == NoApproval {
                    Err(owner.interrupted().await)
                } else {
                    owner.confirm(true).await
                };
                eprintln!("{case:?} - host report {result:?}");
                result
            };
            let (client, host) = tokio::join!(client, host);
            if deliver {
                client.unwrap();
                host.unwrap();
            } else {
                let message = client.unwrap_err();
                assert!(
                    message.contains("expired while waiting for completion"),
                    "{message}"
                );
                assert!(message.contains("host save is unconfirmed"), "{message}");
                let message = host.unwrap_err();
                if case == NoApproval {
                    assert_eq!(message, Reason::Expired.message());
                } else {
                    assert!(message.contains("host saved the peer"), "{message}");
                    assert!(
                        message.contains("Delivery and client save are unconfirmed"),
                        "{message}"
                    );
                }
            }
            let expected = match case {
                NoApproval => Reason::Expired.message(),
                WithholdComplete | BarrierOnly => "Delivery and client save are unconfirmed",
                DeliverComplete => "client reported saving the host",
            };
            for _ in 0..2 {
                let cancelled = cancel(&lab.host.dir);
                let approval = approve(&lab.host.dir, "phone").await.map(|_| ());
                assert!(
                    cancelled.is_err_and(|e| e.contains(expected))
                        && approval.is_err_and(|e| e.contains(expected)),
                    "{case:?} - expected {expected}, cancel={cancelled:?}, approve={approval:?}"
                );
            }
            relay.abort();
            assert!(relay.await.unwrap_err().is_cancelled());
            lab.stop();

            trace.drain();
            let remaining = &trace.events[3..];
            match case {
                NoApproval => assert_eq!(remaining, [ClientExpired]),
                WithholdComplete | BarrierOnly => assert_eq!(
                    remaining,
                    [
                        Approved,
                        Committed,
                        OwnerNotified,
                        Paused,
                        ClientExpired,
                        Released,
                        Writing
                    ]
                ),
                DeliverComplete => {
                    let [
                        Approved,
                        Committed,
                        OwnerNotified,
                        Writing,
                        Received(at),
                        ClientSaved,
                    ] = remaining
                    else {
                        panic!("incomplete delivery trace");
                    };
                    assert!(*at < deadline);
                    eprintln!(
                        "Complete received {:?} before the client deadline",
                        deadline - *at
                    );
                }
            }

            lab.run();
            lab.stop();
            drop(lab.client.client());
            let (host, host_grants) = lab.host.pairing_state();
            let (client, client_grants) = lab.client.pairing_state();
            assert_eq!(host.len(), usize::from(case != NoApproval));
            assert_eq!(client.len(), usize::from(deliver));
            if case != NoApproval {
                assert!(host == [(*lab.client.key.public().as_bytes(), "phone".into())]);
            }
            if deliver {
                assert!(client == [(*lab.host.key.public().as_bytes(), "laptop".into())]);
            }
            (host.len(), client.len(), host_grants, client_grants)
        })
        .await;
        drop(trace);
        let (host, client, host_grants, client_grants) = result.unwrap();
        let grants = match (host_grants, client_grants) {
            (Some(h), Some(c)) => format!("grants={h}/{c}"),
            (None, None) => "grant tables absent".to_owned(),
            _ => panic!("inconsistent grant schemas"),
        };
        eprintln!("{case:?} - reopened peers={host}/{client}, {grants}");
    }
}

#[tokio::test]
async fn a_failed_invite_has_no_pending_claim_or_ambiguous_write() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        for _ in 0..2 {
            // A wildcard fails before issuance on both supported platforms.
            assert!(invite(&lab.host.dir, Ipv4Addr::UNSPECIFIED.into()).is_err());
            for _ in 0..2 {
                assert!(
                    approve(&lab.host.dir, "phone")
                        .await
                        .is_err_and(|e| e.contains("no pending invitation"))
                );
                assert!(
                    cancel(&lab.host.dir)
                        .unwrap_err()
                        .contains("no pending invitation")
                );
            }
            let (owner, guest) = lab.codes().await;
            tokio::try_join!(owner.confirm(true), guest.confirm(true)).unwrap();
            assert!(
                cancel(&lab.host.dir)
                    .unwrap_err()
                    .contains("already completed")
            );
        }
        lab.stop();
        assert!(lab.host.peers() == [(*lab.client.key.public().as_bytes(), "phone".into())]);
        assert!(lab.client.peers() == [(*lab.host.key.public().as_bytes(), "laptop".into())]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_the_client_or_its_confirm_future_releases_the_other_side() {
    for owner_first in [true, false] {
        timeout(LIMIT, async {
            let mut lab = Lab::new();
            let (mut owner, guest) = lab.codes().await;
            let reason = if owner_first {
                let pending = owner.confirm(true);
                tokio::pin!(pending);
                assert!(
                    timeout(Duration::from_millis(100), &mut pending)
                        .await
                        .is_err()
                );
                drop(guest);
                timeout(Duration::from_secs(2), pending)
                    .await
                    .unwrap()
                    .unwrap_err()
            } else {
                assert!(
                    timeout(Duration::from_millis(100), guest.confirm(true))
                        .await
                        .is_err()
                );
                timeout(Duration::from_secs(2), owner.interrupted())
                    .await
                    .unwrap()
            };
            assert!(reason.contains("cancelled"), "{reason}");
            drop(lab.client.client());
            lab.stop();
            assert!(lab.host.peers().is_empty() && lab.client.peers().is_empty());
            lab.run();
            let (owner, guest) = lab.codes().await;
            tokio::try_join!(owner.confirm(true), guest.confirm(true)).unwrap();
            lab.stop();
            assert_eq!(lab.host.peers().len(), 1);
            assert_eq!(lab.client.peers().len(), 1);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn abandoning_confirmation_after_both_votes_preserves_the_host_commit() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (owner, guest) = lab.codes().await;
        // Send Confirm, then leave the client future unpolled until the
        // host reports its write. The transport can still acknowledge bytes.
        let mut client_vote = Box::pin(guest.confirm(true));
        assert!(
            timeout(Duration::from_millis(100), &mut client_vote)
                .await
                .is_err()
        );
        let result = owner.confirm(true).await.unwrap_err();
        assert!(result.contains("host saved") && result.contains("unconfirmed"));
        drop(client_vote);
        assert!(cancel(&lab.host.dir).unwrap_err().contains("already saved"));
        lab.stop();
        lab.run();
        lab.stop();
        assert!(lab.host.peers() == [(*lab.client.key.public().as_bytes(), "phone".into())]);
        assert!(lab.client.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_and_late_claims_are_refused_without_displacing_the_winner() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let other = Device::new(lab.root.path(), "other", Path::new(""));
        let text = invite(&lab.host.dir, IP).unwrap();
        let token = || Invitation::parse(&text, IP).unwrap();
        let mut wrong = token();
        wrong.claim[47] ^= 1;
        assert!(
            start(other.client(), LOCAL, "other", wrong)
                .await
                .is_err_and(|e| e.contains("not accepted"))
        );

        let partial = token();
        let (_client, connection) =
            Client::connect(SecretKey::generate(), LOCAL, partial.host, partial.address)
                .await
                .unwrap();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&partial.claim[..16]).await.unwrap();

        let winner = start(lab.client.client(), LOCAL, "laptop", token())
            .await
            .unwrap();
        let closed = timeout(Duration::from_secs(2), connection.closed())
            .await
            .unwrap();
        assert!(
            matches!(closed, iroh::endpoint::ConnectionError::ApplicationClosed(close)
            if close.error_code == crate::protocol::pairing::CLAIM_DENIED.into())
        );
        for _ in 0..3 {
            let late = timeout(
                Duration::from_secs(2),
                start(other.client(), LOCAL, "other", token()),
            )
            .await
            .unwrap();
            assert!(late.is_err_and(|e| e.contains("not accepted")));
        }
        let owner = approve(&lab.host.dir, "phone").await.unwrap();
        assert!(owner.code() == winner.code());
        tokio::try_join!(owner.confirm(true), winner.confirm(true)).unwrap();
        lab.stop();
        assert!(lab.host.peers() == [(*lab.client.key.public().as_bytes(), "phone".into())]);
        assert!(other.peers().is_empty());
    })
    .await
    .unwrap();
}

#[test]
fn silent_guest_after_runtime_shutdown_expires_without_trust() {
    let mut lab = Lab::new();
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let first = runtime();
    let token = lab.issue();
    let guest = first
        .block_on(start(lab.client.client(), LOCAL, "laptop", token))
        .unwrap();
    drop(guest);
    drop(first);
    drop(lab.client.client());
    // The original runtime cannot drain a queued close. A new owner process
    // must not wait for the entire invitation lifetime to recover.
    runtime().block_on(async {
        timeout(Duration::from_secs(17), async {
            if let Ok(mut owner) = approve(&lab.host.dir, "phone").await {
                let reason = owner.interrupted().await;
                assert!(reason.contains("connection lost") || reason.contains("cancelled"));
            }
        })
        .await
        .unwrap();
        assert!(cancel(&lab.host.dir).is_err());
    });
    lab.stop();
    assert!(lab.host.peers().is_empty() && lab.client.peers().is_empty());
}

#[cfg(feature = "desktop")]
#[path = "grant_tests.rs"]
mod grants;
