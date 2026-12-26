//! A foreground host with one local owner and one writer per profile.

#[cfg(feature = "desktop")]
pub mod desktop;
mod identity;
#[cfg(all(test, feature = "desktop"))]
mod load_tests;
mod paths;

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::fcntl::OFlag;
use nix::unistd::geteuid;

use crate::state::{Catalog, Profile, Result, State};

const CONFIG: &str = "configuration unreadable or invalid. Check the file with config check";
const SOCKET_ERROR: &str =
    "could not open the local administration socket. Check the profile path and permissions";
const OFFLINE: &str = "host unavailable. Start the profile with host run";
const DENIED: &str = "local administration denied";
const TIMEOUT: Duration = Duration::from_secs(2);
const STATUS: u8 = 1;
const STOP: u8 = 2;

fn catalog(path: &Path) -> Result<Catalog> {
    // Status must still be usable if the configuration is replaced by a pipe.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)
        .map_err(|_| CONFIG)?;
    let meta = file.metadata().map_err(|_| CONFIG)?;
    if !meta.is_file() {
        return Err(CONFIG);
    }
    if meta.uid() != geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(
            "host configuration must be owned by the current user and writable only by that user",
        );
    }
    let services = crate::config::read_file(path, Ok(file)).map_err(|_| CONFIG)?;
    if services.keys().any(|name| name.len() > 255) {
        return Err("host service names must fit in 255 bytes");
    }
    Ok(services)
}

/// Creates a protected identity without starting a listener.
pub fn setup(directory: &Path, config: &Path) -> Result<()> {
    setup_with(directory, config, identity::Identity::store, identity::load)
}

fn setup_with(
    directory: &Path,
    config: &Path,
    store: impl FnOnce(identity::Identity, &str) -> Result<()>,
    load: impl FnOnce(&str) -> Result<identity::Identity>,
) -> Result<()> {
    let config = config.canonicalize().map_err(|_| CONFIG)?;
    catalog(&config)?;
    initialize(directory, &config, store, load)
}

fn initialize(
    directory: &Path,
    config: &Path,
    store: impl FnOnce(identity::Identity, &str) -> Result<()>,
    load: impl FnOnce(&str) -> Result<identity::Identity>,
) -> Result<()> {
    let directory = paths::directory(directory, true)?;
    let _lock = paths::lock(&directory)?;
    let database = paths::database(&directory, true)?;
    if paths::has_socket(&directory)? {
        return Err("profile has an existing administration socket");
    }
    nix::sys::socket::UnixAddr::new(&directory.join(paths::SOCKET))
        .map_err(|_| "profile path too long for the local socket. Choose a shorter directory")?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| "could not generate profile ID")?;
    // The random profile ID and fixed purpose identify one key store entry.
    let id = format!("{:032x}", u128::from_be_bytes(random));
    let identity = identity::Identity::generate()?;
    let profile = Profile {
        id,
        public_key: identity.public_key,
    };
    // Commit the key reference before writing the secret. A crash between
    // stores leaves a missing key, which startup must never replace.
    paths::create_database(&database)?;
    let result = State::open(&database)
        .and_then(|mut state| state.initialize(&directory, config, &profile))
        .and_then(|()| store(identity, &profile.id));
    if result.is_err() {
        fs::remove_file(&database).map_err(|_| "setup incomplete. Check the profile directory")?;
    }
    result?;
    // Once the provider accepted the write, a failed read must leave the
    // reference intact so the owner can retry with the same identity.
    verify(&profile, load).map(drop)
}

fn verify(
    profile: &Profile,
    load: impl FnOnce(&str) -> Result<identity::Identity>,
) -> Result<identity::Identity> {
    let identity = load(&profile.id)?;
    if identity.public_key != profile.public_key {
        return Err("identity mismatch. Check the profile and key store");
    }
    Ok(identity)
}

#[cfg(feature = "desktop")]
pub(crate) struct ClientProfile {
    pub key: iroh::SecretKey,
    pub state: State,
    _lock: File,
}

#[cfg(feature = "desktop")]
impl ClientProfile {
    fn client_error(error: &'static str) -> &'static str {
        match error {
            paths::MISSING => {
                "client profile missing. Check --profile or use pair join --create-profile for first use"
            }
            crate::state::WRONG_BINDING => {
                "expected a client profile. Use a separate --profile directory for pairing"
            }
            #[cfg(target_os = "macos")]
            identity::KEYCHAIN_DENIED => {
                "Keychain access denied for this build. If you trust it, retry pair join with --allow-keychain-prompt"
            }
            other => other,
        }
    }

    /// `create` makes a profile only if there is none yet. As such, the first
    /// command still works after a failed attempt, and a lost or locked key is
    /// never replaced.
    pub fn open(directory: &Path, create: bool) -> Result<Self> {
        if create {
            let created = initialize(
                directory,
                Path::new(""),
                identity::Identity::store,
                identity::load,
            );
            if created != Err(paths::EXISTS) {
                created.map_err(Self::client_error)?;
            }
        }
        Self::load(directory, identity::load)
    }

    #[cfg(target_os = "macos")]
    pub fn retry_with_prompt(directory: &Path) -> Result<Self> {
        Self::load(directory, identity::load_with_prompt)
    }

    fn load(
        directory: &Path,
        load: impl FnOnce(&str) -> Result<identity::Identity>,
    ) -> Result<Self> {
        let directory = paths::directory(directory, false).map_err(Self::client_error)?;
        let lock = paths::lock(&directory)?;
        let path = paths::database(&directory, false).map_err(Self::client_error)?;
        let mut state = State::open(&path)?;
        // No canonical host configuration can match the empty client binding.
        let profile = state
            .profile(&directory, Path::new(""))
            .map_err(Self::client_error)?;
        let key = verify(&profile, load)
            .map_err(Self::client_error)?
            .transport_key()?;
        state.activate(&Catalog::new())?;
        Ok(Self {
            key,
            state,
            _lock: lock,
        })
    }
}

pub struct Host {
    listener: UnixListener,
    socket: PathBuf,
    config: Option<PathBuf>,
    services: Catalog,
    // Close SQLite before releasing the directory lock.
    #[cfg(feature = "desktop")]
    pairing: crate::pairing::Server,
    #[cfg(feature = "desktop")]
    sessions: Option<desktop::Listener>,
    #[cfg(feature = "desktop")]
    removed_on_start: usize,
    #[cfg(not(feature = "desktop"))]
    _state: State,
    _lock: File,
}

impl Host {
    /// Verifies the protected key and commits the catalog before reporting readiness.
    pub fn start(directory: &Path, config: &Path) -> Result<Self> {
        Self::open(directory, config, identity::load, catalog)
    }

    /// Allows macOS to request approval for this build after checking that
    /// the selected Keychain is already unlocked.
    #[cfg(target_os = "macos")]
    pub fn start_with_keychain_prompt(directory: &Path, config: &Path) -> Result<Self> {
        Self::open(directory, config, identity::load_with_prompt, catalog)
    }

    fn open(
        directory: &Path,
        config: &Path,
        load: impl FnOnce(&str) -> Result<identity::Identity>,
        read: impl FnOnce(&Path) -> Result<Catalog>,
    ) -> Result<Self> {
        Self::open_profile(directory, Some(config), load, read)
    }

    fn open_profile(
        directory: &Path,
        config: Option<&Path>,
        load: impl FnOnce(&str) -> Result<identity::Identity>,
        read: impl FnOnce(&Path) -> Result<Catalog>,
    ) -> Result<Self> {
        let directory = paths::directory(directory, false)?;
        let lock = paths::lock(&directory)?;
        let database = paths::database(&directory, false)?;
        let socket = directory.join(paths::SOCKET);
        let stale = paths::has_socket(&directory)?;
        let config = config
            .map(Path::canonicalize)
            .transpose()
            .map_err(|_| CONFIG)?;
        let (binding, services) = match config.as_deref() {
            Some(path) => (path, read(path)?),
            #[cfg(feature = "desktop")]
            None => (Path::new(crate::state::UNCONFIGURED), Catalog::new()),
            #[cfg(not(feature = "desktop"))]
            None => return Err(CONFIG),
        };
        let mut state = State::open(&database)?;
        let profile = state.profile(&directory, binding)?;
        let _identity = verify(&profile, load)?;
        #[cfg(feature = "desktop")]
        let key = _identity.transport_key()?;
        let _removed = if config.is_some() {
            state.activate(&services)?
        } else {
            #[cfg(feature = "desktop")]
            state.prepare_unconfigured()?;
            0
        };
        if stale {
            fs::remove_file(&socket).map_err(|_| SOCKET_ERROR)?;
        }
        let listener = UnixListener::bind(&socket).map_err(|_| SOCKET_ERROR)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .map_err(|_| SOCKET_ERROR)?;
        Ok(Self {
            listener,
            socket,
            config,
            services,
            #[cfg(feature = "desktop")]
            pairing: crate::pairing::Server::new(key, state),
            #[cfg(feature = "desktop")]
            sessions: None,
            #[cfg(feature = "desktop")]
            removed_on_start: _removed,
            #[cfg(not(feature = "desktop"))]
            _state: state,
            _lock: lock,
        })
    }

    #[cfg(feature = "desktop")]
    pub fn removed_on_start(&self) -> usize {
        self.removed_on_start
    }

    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    fn unapplied(&self) -> bool {
        self.config
            .as_ref()
            .is_some_and(|path| catalog(path).as_ref() != Ok(&self.services))
    }

    /// Serves a single bounded request per authenticated connection.
    pub fn serve(self) -> Result<()> {
        #[cfg(feature = "desktop")]
        let mut host = self;
        #[cfg(not(feature = "desktop"))]
        let host = self;
        loop {
            let (mut stream, _) = match host.listener.accept() {
                Ok(connection) => connection,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::Interrupted | ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(SOCKET_ERROR),
            };
            let mut request = [0];
            if authenticate(&stream, geteuid().as_raw()).is_err()
                || stream.read_exact(&mut request).is_err()
            {
                continue;
            }
            match request[0] {
                STATUS => {
                    let unapplied = host.unapplied();
                    let mut reply = [0; 5];
                    reply[0] = u8::from(unapplied);
                    reply[1..].copy_from_slice(&(host.services.len() as u32).to_be_bytes());
                    let _ = stream.write_all(&reply);
                }
                STOP => {
                    // Acknowledgment means a subsequent run can take the lock.
                    drop(host);
                    let _ = stream.write_all(&[STOP]);
                    return Ok(());
                }
                #[cfg(feature = "desktop")]
                op @ desktop::PREVIEW..=desktop::ALLOW => host.manage(op, stream)?,
                #[cfg(feature = "desktop")]
                desktop::INVITE => {
                    let session = host.sessions.as_ref().map(|s| s.address.ip());
                    host.pairing.invite(stream, session);
                }
                _ => (),
            }
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}

fn authenticate(stream: &UnixStream, owner: u32) -> Result<()> {
    #[cfg(target_os = "macos")]
    let uid = nix::unistd::getpeereid(stream)
        .map_err(|_| DENIED)?
        .0
        .as_raw();
    #[cfg(target_os = "linux")]
    let uid = nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
        .map_err(|_| DENIED)?
        .uid();
    if uid != owner {
        return Err(DENIED);
    }
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|_| OFFLINE)?;
    stream.set_write_timeout(Some(TIMEOUT)).map_err(|_| OFFLINE)
}

pub(crate) fn admin(directory: &Path) -> Result<UnixStream> {
    let directory = paths::directory(directory, false)?;
    if !paths::has_socket(&directory)? {
        return Err(OFFLINE);
    }
    let stream = UnixStream::connect(directory.join(paths::SOCKET)).map_err(|_| OFFLINE)?;
    authenticate(&stream, geteuid().as_raw())?;
    Ok(stream)
}

fn request<const N: usize>(directory: &Path, op: u8) -> Result<[u8; N]> {
    let mut stream = admin(directory)?;
    let mut reply = [0; N];
    stream
        .write_all(&[op])
        .and_then(|_| stream.read_exact(&mut reply))
        .map_err(|_| OFFLINE)?;
    Ok(reply)
}

pub struct Status {
    pub services: u32,
    pub unapplied: bool,
}

pub fn status(directory: &Path) -> Result<Status> {
    let [flag, a, b, c, d] = request(directory, STATUS)?;
    Ok(Status {
        services: u32::from_be_bytes([a, b, c, d]),
        unapplied: flag != 0,
    })
}

pub fn stop(directory: &Path) -> Result<()> {
    match request(directory, STOP)? {
        [STOP] => Ok(()),
        _ => Err(OFFLINE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_read_after_storage_preserves_the_key_reference() {
        let tmp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config = tmp.path().join("services.yaml");
        fs::write(&config, "services:\n  web: '[::1]:1'").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let dir = tmp.path().join("p");
        let mut stored = None;
        let result = setup_with(
            &dir,
            &config,
            |identity, id| {
                stored = Some((id.to_owned(), identity));
                Ok(())
            },
            |_| Err("locked"),
        );
        assert_eq!(result, Err("locked"));
        assert!(!paths::has_socket(&dir).unwrap());

        let (id, key) = stored.unwrap();
        let host = Host::open(
            &dir,
            &config,
            |reference| {
                assert_eq!(reference, id);
                Ok(key)
            },
            catalog,
        )
        .unwrap();
        assert_eq!(host.service_count(), 1);
    }

    #[test]
    fn authentication_precedes_migration_and_readiness() {
        let tmp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let dir = paths::directory(&tmp.path().join("p"), true).unwrap();
        let config = dir.join("test.yml");
        fs::write(&config, "services:\n  web: '[::1]:1'").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let path = paths::database(&dir, true).unwrap();
        paths::create_database(&path).unwrap();
        let profile = Profile {
            id: "b".repeat(32),
            public_key: identity::Identity::from_bytes(&[3; 32]).unwrap().public_key,
        };
        State::open(&path)
            .unwrap()
            .initialize(&dir, &config, &profile)
            .unwrap();

        let other = dir.join("other.yml");
        fs::copy(&config, &other).unwrap();
        assert!(Host::open(&dir, &other, |_| panic!("unexpected key lookup"), catalog).is_err());

        for key in [
            Err("missing"),
            Err("locked"),
            identity::Identity::from_bytes(&[4; 32]),
        ] {
            let rejected = Host::open(&dir, &config, |_| key, catalog);
            assert!(rejected.is_err());
            assert!(!paths::has_socket(&dir).unwrap());
            let db = rusqlite::Connection::open(&path).unwrap();
            assert!(!db.table_exists(None, "services").unwrap());
        }
        let start = || {
            Host::open(
                &dir,
                &config,
                |id| {
                    assert_eq!(id, profile.id);
                    identity::Identity::from_bytes(&[3; 32])
                },
                catalog,
            )
        };
        let host = start().unwrap();
        assert!(start().is_err());
        let db = rusqlite::Connection::open(&path).unwrap();
        db.busy_timeout(Duration::ZERO).unwrap();
        let err = db.execute_batch("BEGIN IMMEDIATE").unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        drop(db);

        let thread = std::thread::spawn(move || host.serve());
        assert!(!status(&dir).unwrap().unapplied);
        fs::write(&config, "services:\n  web: '[::1]:2'").unwrap();
        assert!(status(&dir).unwrap().unapplied);
        fs::write(&config, "invalid").unwrap();
        assert!(status(&dir).unwrap().unapplied);
        stop(&dir).unwrap();
        thread.join().unwrap().unwrap();
        assert!(!paths::has_socket(&dir).unwrap());
        assert!(start().is_err());

        fs::write(&config, "services:\n  web: '[::1]:1'").unwrap();
        let socket = dir.join(paths::SOCKET);
        drop(UnixListener::bind(&socket).unwrap());
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let restarted = start().unwrap();
        let thread = std::thread::spawn(move || restarted.serve());
        assert_eq!(status(&dir).unwrap().services, 1);
        stop(&dir).unwrap();
        thread.join().unwrap().unwrap();
    }

    #[test]
    fn peer_credentials_must_match_the_expected_owner() {
        let (client, server) = UnixStream::pair().unwrap();
        let uid = geteuid().as_raw();
        for stream in [&client, &server] {
            assert_eq!(authenticate(stream, uid), Ok(()));
            assert_eq!(authenticate(stream, uid.wrapping_add(1)), Err(DENIED));
        }
    }

    #[test]
    #[ignore = "requires an unlocked disposable key store and a release build"]
    fn warm_startup() {
        use std::time::Instant;

        assert_eq!(
            std::env::var("PORTCHIME_DISPOSABLE_STORE").as_deref(),
            Ok("yes")
        );
        #[cfg(target_os = "macos")]
        assert!(std::env::var_os("PORTCHIME_KEYCHAIN").is_some());

        let tmp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config = tmp.path().join("services.yaml");
        let mut yaml = String::from("services:\n");
        for i in 0..1000 {
            yaml.push_str(&format!("  svc{i}: 127.0.0.1:{}\n", 10000 + i));
        }
        fs::write(&config, yaml).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let empty = tmp.path().join("a");
        let full = tmp.path().join("b");
        setup(&empty, &config).unwrap();
        setup(&full, &config).unwrap();

        // The public parser intentionally rejects empty files. Supply an empty
        // map only to the control and include parsing in the candidate time.
        let measure = |control: bool| {
            let start = Instant::now();
            let host = if control {
                Host::open(&empty, &config, identity::load, |_| Ok(Catalog::new()))
            } else {
                Host::start(&full, &config)
            }
            .unwrap();
            let elapsed = start.elapsed();
            assert_eq!(host.service_count(), if control { 0 } else { 1000 });
            assert!(elapsed < Duration::from_secs(10));
            elapsed
        };
        measure(true);
        measure(false);
        let mut samples = [Vec::new(), Vec::new()];
        for _ in 0..30 {
            samples[0].push(measure(true));
            samples[1].push(measure(false));
        }
        let [baseline, candidate] = samples.map(|mut times| {
            times.sort();
            let median = (times[14] + times[15]) / 2;
            println!("median {median:?}, slowest {:?}", times[29]);
            median
        });
        assert!(candidate <= baseline + Duration::from_millis(500));
    }
}

#[cfg(all(test, feature = "desktop"))]
mod pairing_tests;

#[cfg(feature = "desktop")]
pub(crate) fn client_keys(
    directory: &Path,
    label: &str,
) -> Result<(iroh::SecretKey, iroh::EndpointId)> {
    // A foreground forward holds an immutable pin. Release the exclusive
    // profile lock before network I/O so another service can run concurrently.
    let client = ClientProfile::open(directory, false)?;
    let peer = client
        .state
        .confirmed_peer(label)?
        .ok_or("host not paired under this name. Pair it, or pair it again with the same names")?;
    let host = iroh::EndpointId::from_bytes(&peer).map_err(|_| "invalid paired host key")?;
    Ok((client.key, host))
}
