use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};

#[cfg(feature = "desktop")]
mod attempts;
#[cfg(feature = "desktop")]
mod grants;
#[cfg(feature = "desktop")]
pub(crate) use attempts::Attempt;
#[cfg(feature = "desktop")]
pub(crate) use grants::{Preview, STALE, UNCONFIRMED};

pub(crate) use crate::Result;
pub(crate) type Catalog = BTreeMap<String, SocketAddr>;
const SCHEMA_VERSION: u32 = if cfg!(feature = "desktop") { 5 } else { 3 };
#[cfg(feature = "desktop")]
pub(crate) const PEER_CONFLICT: &str = "a different key or name is already paired";
pub(crate) const STORAGE: &str = "could not read or commit profile state. Check storage and retry";
const SCHEMA: &str = "unsupported or incomplete profile schema. Keep the directory intact. For a new identity, choose a new --profile directory";
pub(crate) const WRONG_BINDING: &str = "profile or configuration path does not match setup";
// A host path is canonical (absolute) and a client binding is empty.
// This relative marker is compared as bytes and never opened as a file.
#[cfg(feature = "desktop")]
pub(crate) const UNCONFIGURED: &str = "unconfigured";
const MIGRATION: &str = "profile migration failed. Check storage and retry";

pub(crate) struct Profile {
    pub id: String,
    pub public_key: [u8; 32],
}

pub(crate) struct State(Connection);

impl State {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| STORAGE)?;
        db.busy_timeout(Duration::ZERO).map_err(|_| STORAGE)?;
        // Keep SQLite's writer lock between transactions as well as the
        // profile lock used to coordinate the local administration socket.
        db.execute_batch(
            "PRAGMA trusted_schema = OFF;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             PRAGMA fullfsync = ON;
             PRAGMA locking_mode = EXCLUSIVE;",
        )
        .map_err(|_| STORAGE)?;
        Ok(Self(db))
    }

    pub fn initialize(&mut self, directory: &Path, config: &Path, profile: &Profile) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| STORAGE)?;
        tx.execute_batch(
            "CREATE TABLE profile (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            id TEXT NOT NULL CHECK(length(id) = 32),
            public_key BLOB NOT NULL CHECK(length(public_key) = 32),
            directory BLOB NOT NULL,
            config BLOB NOT NULL
        ) STRICT;
        PRAGMA user_version = 1;",
        )
        .map_err(|_| STORAGE)?;
        tx.execute(
            "INSERT INTO profile VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                &profile.id,
                &profile.public_key,
                directory.as_os_str().as_bytes(),
                config.as_os_str().as_bytes()
            ],
        )
        .map_err(|_| STORAGE)?;
        tx.commit().map_err(|_| STORAGE)
    }

    pub fn profile(&self, directory: &Path, config: &Path) -> Result<Profile> {
        version(&self.0)?;
        let profile = self
            .0
            .query_row(
                "SELECT id, public_key FROM profile
             WHERE singleton = 1 AND directory = ?1 AND config = ?2",
                params![
                    directory.as_os_str().as_bytes(),
                    config.as_os_str().as_bytes()
                ],
                |row| {
                    Ok(Profile {
                        id: row.get(0)?,
                        public_key: row.get(1)?,
                    })
                },
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => WRONG_BINDING,
                _ => STORAGE,
            })?;
        if profile.id.len() != 32 || !profile.id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SCHEMA);
        }
        Ok(profile)
    }

    #[cfg(feature = "desktop")]
    pub fn check_peer(&self, key: &[u8; 32], label: &str) -> Result<()> {
        let conflict = self
            .0
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM peers
                WHERE (public_key = ?1 AND label != ?2) OR (label = ?2 AND public_key != ?1))",
                params![key, label],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|_| STORAGE)?;
        if conflict {
            return Err(PEER_CONFLICT);
        }
        Ok(())
    }

    /// Returns whether the device was already saved.
    #[cfg(feature = "desktop")]
    pub fn save_peer(&mut self, key: &[u8; 32], label: &str) -> Result<bool> {
        self.check_peer(key, label)?;
        // The profile holds an exclusive writer lock. Pairing again with the
        // same key and label leaves the original approval time unchanged.
        let tx = self.0.transaction().map_err(|_| STORAGE)?;
        let added = tx
            .execute(
                "INSERT INTO peers VALUES (?1, ?2, unixepoch()) ON CONFLICT(public_key) DO NOTHING",
                params![key, label],
            )
            .map_err(|_| STORAGE)?;
        grants::confirm(&tx, key)?;
        tx.commit().map_err(|_| STORAGE)?;
        Ok(added == 0)
    }

    #[cfg(feature = "desktop")]
    pub fn prepare_unconfigured(&mut self) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| STORAGE)?;
        migrate(&tx)?;
        // Never reconcile an empty catalog over a previously configured profile.
        if tx
            .query_row("SELECT EXISTS(SELECT 1 FROM services)", [], |row| {
                row.get::<_, bool>(0)
            })
            .map_err(|_| STORAGE)?
        {
            return Err(WRONG_BINDING);
        }
        tx.commit().map_err(|_| STORAGE)
    }

    #[cfg(feature = "desktop")]
    pub fn activate_first(&mut self, path: &Path, services: &Catalog) -> Result<usize> {
        if !path.is_absolute() || services.is_empty() {
            return Err(WRONG_BINDING);
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| STORAGE)?;
        let changed = tx
            .execute(
                "UPDATE profile SET config = ?1 WHERE singleton = 1 AND config = ?2",
                params![path.as_os_str().as_bytes(), UNCONFIGURED.as_bytes()],
            )
            .map_err(|_| STORAGE)?;
        if changed != 1 {
            return Err(WRONG_BINDING);
        }
        reconcile(&tx, services)?;
        tx.commit().map_err(|_| STORAGE)?;
        Ok(0)
    }

    /// Reports only grants removed by the committed catalog change.
    pub fn activate(&mut self, services: &Catalog) -> Result<usize> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| STORAGE)?;
        migrate(&tx)?;
        reconcile(&tx, services)?;
        #[cfg(feature = "desktop")]
        let removed = grants::invalidate(&tx)?;
        #[cfg(not(feature = "desktop"))]
        let removed = 0;
        tx.commit().map_err(|_| STORAGE)?;
        Ok(removed)
    }
}

fn version(db: &Connection) -> Result<u32> {
    match db.query_row("PRAGMA user_version", [], |row| row.get(0)) {
        Ok(v @ 1..=SCHEMA_VERSION) => Ok(v),
        Ok(_) => Err(SCHEMA),
        Err(_) => Err(STORAGE),
    }
}

// Setup commits only the profile (v1). The first successful activation creates
// the catalog (v2) and populates it in the same transaction.
fn migrate(tx: &Transaction<'_>) -> Result<()> {
    if version(tx)? == 1 {
        tx.execute_batch(
            "CREATE TABLE services (
            id BLOB PRIMARY KEY CHECK(length(id) = 16),
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK(revision > 0),
            active INTEGER NOT NULL CHECK(active IN (0, 1))
        ) STRICT;
        CREATE UNIQUE INDEX active_name ON services(name) WHERE active = 1;
        PRAGMA user_version = 2;",
        )
        .map_err(|_| MIGRATION)?;
    }
    // Host and client profiles share the peer schema. Only a host has a catalog binding.
    if version(tx)? == 2 {
        tx.execute_batch(
            "CREATE TABLE peers (
                public_key BLOB PRIMARY KEY CHECK(length(public_key) = 32),
                label TEXT UNIQUE NOT NULL CHECK(length(label) BETWEEN 1 AND 32),
                approved_at INTEGER NOT NULL
             ) STRICT;
             PRAGMA user_version = 3;",
        )
        .map_err(|_| MIGRATION)?;
    }
    #[cfg(feature = "desktop")]
    {
        if version(tx)? == 3 {
            grants::migrate(tx)?;
        }
        if version(tx)? == 4 {
            attempts::migrate(tx)?;
        }
    }
    Ok(())
}

fn reconcile(tx: &Transaction<'_>, services: &Catalog) -> Result<()> {
    let mut query = tx
        .prepare("SELECT name, address FROM services WHERE active = 1")
        .map_err(|_| STORAGE)?;
    let mut current = query
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .and_then(|rows| rows.collect::<rusqlite::Result<BTreeMap<_, _>>>())
        .map_err(|_| STORAGE)?;
    let mut insert = tx
        .prepare("INSERT INTO services VALUES (?1, ?2, ?3, 1, 1)")
        .map_err(|_| STORAGE)?;
    let mut update = tx
        .prepare(
            "UPDATE services SET address = ?2, revision = revision + 1
             WHERE active = 1 AND name = ?1",
        )
        .map_err(|_| STORAGE)?;
    for (name, target) in services {
        let address = target.to_string();
        match current.remove(name) {
            None => {
                let mut id = [0u8; 16];
                getrandom::fill(&mut id).map_err(|_| "could not generate service ID")?;
                insert
                    .execute(params![id, name, address])
                    .map_err(|_| STORAGE)?;
            }
            Some(old) if old != address => {
                update
                    .execute(params![name, address])
                    .map_err(|_| STORAGE)?;
            }
            Some(_) => (),
        }
    }
    let mut retire = tx
        .prepare("UPDATE services SET active = 0 WHERE active = 1 AND name = ?1")
        .map_err(|_| STORAGE)?;
    for name in current.keys() {
        retire.execute([name]).map_err(|_| STORAGE)?;
    }
    Ok(())
}

// Every process spawned by a library test must take the write guard. A
// child can keep a dropped directory lock alive until exec closes the
// inherited descriptor. Wait for exit because spawn alone is not a fence.
#[cfg(test)]
pub(crate) static MIGRATION_CHILD: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    pub(super) fn setup(path: &Path) -> State {
        std::fs::File::create_new(path).unwrap();
        let mut state = State::open(path).unwrap();
        let profile = Profile {
            id: "a".repeat(32),
            public_key: [1; 32],
        };
        state.initialize(path, path, &profile).unwrap();
        state
    }

    pub(super) fn record(state: &State, name: &str) -> ([u8; 16], i64) {
        state
            .0
            .query_row(
                "SELECT id, revision FROM services WHERE name = ?1 AND active = 1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn revisions_and_retired_ids_survive_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = setup(&path);
        let original =
            crate::parse_services("services:\n  code: 127.0.0.1:1\n  Web: '[::1]:2'").unwrap();
        state.activate(&original).unwrap();
        let code = record(&state, "code");
        let web = record(&state, "Web");
        assert_ne!(code.0, web.0);
        drop(state);

        let mut state = State::open(&path).unwrap();
        let reordered =
            crate::parse_services("services:\n  Web: '[0:0:0:0:0:0:0:1]:2'\n  code: 127.0.0.1:1")
                .unwrap();
        state.activate(&reordered).unwrap();
        assert_eq!(record(&state, "Web"), web);
        assert_eq!(record(&state, "code"), code);
        let changed =
            crate::parse_services("services:\n  code: 127.0.0.1:3\n  web: '[::1]:2'").unwrap();
        state.activate(&changed).unwrap();
        assert_eq!(record(&state, "code"), (code.0, 2));
        let renamed = record(&state, "web");
        assert_ne!(renamed.0, web.0);
        state.activate(&original).unwrap();
        assert_eq!(record(&state, "code"), (code.0, 3));
        let recreated = record(&state, "Web");
        assert_ne!(recreated.0, web.0);
        assert_ne!(recreated.0, renamed.0);
        assert_eq!(recreated.1, 1);
        assert_eq!(
            state
                .0
                .query_row("SELECT count(*) FROM services WHERE active = 0", [], |r| {
                    r.get::<_, u32>(0)
                })
                .unwrap(),
            2
        );
    }

    #[test]
    fn first_activation_upgrades_v1_without_replacing_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = setup(&path);
        let original = state.profile(&path, &path).unwrap();
        assert_eq!(version(&state.0), Ok(1));
        assert!(!state.0.table_exists(None, "services").unwrap());
        let catalog = crate::parse_services("services:\n  web: 127.0.0.1:1").unwrap();
        state.activate(&catalog).unwrap();
        drop(state);

        let state = State::open(&path).unwrap();
        assert_eq!(version(&state.0), Ok(SCHEMA_VERSION));
        let profile = state.profile(&path, &path).unwrap();
        assert_eq!(profile.id, original.id);
        assert_eq!(profile.public_key, original.public_key);
        assert_eq!(record(&state, "web").1, 1);
        assert_eq!(
            state
                .0
                .query_row("SELECT count(*) FROM peers", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            state.0.table_exists(None, "grants").unwrap(),
            cfg!(feature = "desktop")
        );
    }

    #[test]
    fn upgrading_v2_preserves_the_bound_profile_and_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = setup(&path);
        let catalog = crate::parse_services("services:\n  web: 127.0.0.1:1").unwrap();
        state.activate(&catalog).unwrap();
        state
            .0
            .execute_batch(
                "DROP TABLE IF EXISTS pairing_attempts;
                 DROP VIEW IF EXISTS current_grants;
                 DROP TABLE IF EXISTS grants;
                 DROP TABLE IF EXISTS confirmed_peers;
                 DROP TABLE peers;
                 PRAGMA user_version = 2;
                 UPDATE services SET revision = 7;",
            )
            .unwrap();
        let original = record(&state, "web");
        drop(state);

        let mut state = State::open(&path).unwrap();
        assert_eq!(version(&state.0), Ok(2));
        assert_eq!(state.profile(&path, &path).unwrap().public_key, [1; 32]);
        state.activate(&catalog).unwrap();
        assert_eq!(version(&state.0), Ok(SCHEMA_VERSION));
        assert_eq!(record(&state, "web"), original);
        assert_eq!(state.profile(&path, &path).unwrap().id, "a".repeat(32));
        assert_eq!(state.profile(&path, &path).unwrap().public_key, [1; 32]);
        assert_eq!(
            state
                .0
                .query_row("SELECT count(*) FROM peers", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            state.0.table_exists(None, "grants").unwrap(),
            cfg!(feature = "desktop")
        );
    }

    #[test]
    fn failed_writes_rollback_the_entire_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = setup(&path);
        let original = crate::parse_services("services:\n  a: 127.0.0.1:1").unwrap();
        state.activate(&original).unwrap();
        let before = record(&state, "a");
        state
            .0
            .execute_batch(
                "CREATE TRIGGER fault BEFORE INSERT ON services
                               BEGIN SELECT RAISE(ABORT, 'private marker'); END;",
            )
            .unwrap();
        let changed =
            crate::parse_services("services:\n  a: 127.0.0.1:2\n  b: 127.0.0.1:3").unwrap();
        assert_eq!(state.activate(&changed), Err(STORAGE));
        drop(state);
        let state = State::open(&path).unwrap();
        assert_eq!(record(&state, "a"), before);
    }

    #[test]
    fn unknown_or_conflicting_schema_cannot_activate() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = setup(&dir.path().canonicalize().unwrap().join("db"));
        state
            .0
            .execute_batch("CREATE TABLE services (unrelated INT)")
            .unwrap();
        assert_eq!(state.activate(&Catalog::new()), Err(MIGRATION));
        assert_eq!(version(&state.0), Ok(1));
        state
            .0
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        assert_eq!(state.activate(&Catalog::new()), Err(SCHEMA));
    }

    #[test]
    fn interrupted_migration_recovers_only_committed_changes() {
        // Exit without running Rust destructors or closing SQLite. A small page
        // cache forces dirty pages to disk before the transaction commits.
        if let Some(dir) = std::env::var_os("PORTCHIME_CRASH_FIXTURE") {
            let mut state = State::open(&Path::new(&dir).join("db")).unwrap();
            state.0.execute_batch("PRAGMA cache_size = 2").unwrap();
            let tx = state.0.transaction().unwrap();
            migrate(&tx).unwrap();
            let services = (0..1000)
                .map(|i| (format!("svc{i}"), "127.0.0.1:1".parse().unwrap()))
                .collect();
            reconcile(&tx, &services).unwrap();
            if std::env::var_os("PORTCHIME_AFTER_COMMIT").is_some() {
                tx.commit().unwrap();
            }
            std::process::exit(75);
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        drop(setup(&path));
        for committed in [false, true] {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "state::tests::interrupted_migration_recovers_only_committed_changes",
                ])
                .env(
                    "PORTCHIME_CRASH_FIXTURE",
                    dir.path().canonicalize().unwrap(),
                )
                .env_remove("PORTCHIME_AFTER_COMMIT");
            if committed {
                child.env("PORTCHIME_AFTER_COMMIT", "yes");
            }
            let output = {
                let _exclusive = MIGRATION_CHILD.write().unwrap();
                child.output()
            }
            .unwrap();
            assert_eq!(output.status.code(), Some(75), "{output:?}");
            let mut state = State::open(&path).unwrap();
            assert!(state.profile(&path, &path).is_ok());
            if committed {
                assert_eq!(version(&state.0), Ok(SCHEMA_VERSION));
                let count: i64 = state
                    .0
                    .query_row("SELECT count(*) FROM services", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(count, 1000);
                state.activate(&Catalog::new()).unwrap();
            } else {
                assert_eq!(version(&state.0), Ok(1));
                assert!(!state.0.table_exists(None, "services").unwrap());
            }
        }
    }
}
