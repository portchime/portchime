//! Only the owner resolves labels and names. A session must supply both IDs.

use rusqlite::OptionalExtension;

use super::*;
use crate::forward::Open;

pub(crate) const UNCONFIRMED: &str =
    "pair this device again with the same names before granting access";
pub(crate) const STALE: &str =
    "the device or service is missing or has changed. Check status before granting access";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Preview {
    pub peer: [u8; 32],
    pub service: [u8; 16],
    pub revision: i64,
    pub target: SocketAddr,
}

pub(crate) struct PeerStatus {
    pub peer: [u8; 32],
    pub label: String,
    pub grants: Vec<(Open, String)>,
}

pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE confirmed_peers (
            public_key BLOB PRIMARY KEY REFERENCES peers(public_key) ON DELETE CASCADE
         ) STRICT;
         CREATE TABLE grants (
            id BLOB PRIMARY KEY CHECK(length(id) = 16),
            peer BLOB NOT NULL REFERENCES peers(public_key) ON DELETE CASCADE,
            service BLOB NOT NULL REFERENCES services(id),
            revision INTEGER NOT NULL CHECK(revision > 0),
            UNIQUE(peer, service)
         ) STRICT;
         CREATE VIEW current_grants AS
            SELECT g.id, g.peer, g.service, s.name, s.address
            FROM grants g
            JOIN peers p ON p.public_key = g.peer
            JOIN services s ON s.id = g.service
            WHERE s.active = 1 AND s.revision = g.revision;
         PRAGMA user_version = 4;",
    )
    .map_err(|_| MIGRATION)
}

// A v3 record does not say how the device was paired. Only a completed
// attempt, including one with the same names, can confirm the existing key.
pub(super) fn confirm(tx: &Transaction<'_>, key: &[u8; 32]) -> Result<()> {
    tx.execute(
        "INSERT INTO confirmed_peers VALUES (?1) ON CONFLICT(public_key) DO NOTHING",
        [key],
    )
    .map_err(|_| STORAGE)?;
    Ok(())
}

pub(super) fn invalidate(tx: &Transaction<'_>) -> Result<usize> {
    // Retire obsolete IDs in the catalog transaction even when activation
    // follows a restart and there are no live workers to cancel.
    tx.execute(
        "DELETE FROM grants WHERE NOT EXISTS (
            SELECT 1 FROM current_grants JOIN confirmed_peers ON peer = public_key WHERE id = grants.id
         )",
        [],
    )
    .map_err(|_| STORAGE)
}

fn target(address: &str) -> Result<SocketAddr> {
    address
        .parse::<SocketAddr>()
        .ok()
        .filter(|a| a.ip().is_loopback() && a.port() != 0 && !address.contains('%'))
        .ok_or(STORAGE)
}

fn selector(row: &rusqlite::Row<'_>) -> rusqlite::Result<Open> {
    Ok(Open {
        service: row.get("service")?,
        grant: row.get("id")?,
    })
}

impl State {
    pub(crate) fn peer(&self, label: &str) -> Result<Option<[u8; 32]>> {
        self.0
            .query_row(
                "SELECT public_key FROM peers WHERE label = ?1",
                [label],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| STORAGE)
    }

    pub(crate) fn confirmed_peer(&self, label: &str) -> Result<Option<[u8; 32]>> {
        self.0
            .query_row(
                "SELECT public_key FROM peers JOIN confirmed_peers USING(public_key)
                 WHERE label = ?1",
                [label],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| STORAGE)
    }

    pub(crate) fn paired(&self, key: &[u8; 32]) -> Result<bool> {
        self.0
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM peers JOIN confirmed_peers USING(public_key) WHERE public_key = ?1)",
                [key],
                |row| row.get(0),
            )
            .map_err(|_| STORAGE)
    }

    pub(crate) fn preview(&self, label: &str, name: &str) -> Result<Preview> {
        let peer = self.peer(label)?.ok_or(STALE)?;
        if !self.paired(&peer)? {
            return Err(UNCONFIRMED);
        }
        let (service, revision, address) = self
            .0
            .query_row(
                "SELECT id, revision, address FROM services WHERE name = ?1 AND active = 1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, String>(2)?)),
            )
            .optional()
            .map_err(|_| STORAGE)?
            .ok_or(STALE)?;
        Ok(Preview {
            peer,
            service,
            revision,
            target: target(&address)?,
        })
    }

    pub(crate) fn grant(&mut self, label: &str, name: &str, expected: Preview) -> Result<Open> {
        let mut grant = [0; 16];
        getrandom::fill(&mut grant).map_err(|_| "could not generate grant ID")?;
        let tx = self.0.transaction().map_err(|_| STORAGE)?;
        // The operator may leave a prompt open across a catalog change or
        // unpair. Match the complete approved record in the write itself.
        let inserted = tx
            .execute(
                "INSERT INTO grants (id, peer, service, revision)
                 SELECT ?1, p.public_key, s.id, s.revision
                 FROM peers p JOIN confirmed_peers USING(public_key) CROSS JOIN services s
                 WHERE p.label = ?2 AND p.public_key = ?3
                   AND s.active = 1 AND s.name = ?4 AND s.id = ?5
                   AND s.revision = ?6 AND s.address = ?7
                 ON CONFLICT(peer, service) DO UPDATE
                 SET id = excluded.id, revision = excluded.revision",
                params![
                    grant,
                    label,
                    expected.peer,
                    name,
                    expected.service,
                    expected.revision,
                    expected.target.to_string()
                ],
            )
            .map_err(|_| STORAGE)?;
        if inserted != 1 {
            return Err(STALE);
        }
        tx.commit().map_err(|_| STORAGE)?;
        Ok(Open {
            service: expected.service,
            grant,
        })
    }

    pub(crate) fn revoke(&mut self, label: &str, name: &str) -> Result<Option<Open>> {
        let tx = self.0.transaction().map_err(|_| STORAGE)?;
        let removed = tx
            .query_row(
                "DELETE FROM grants
                 WHERE peer = (SELECT public_key FROM peers WHERE label = ?1)
                   AND service = (SELECT id FROM services WHERE name = ?2 AND active = 1)
                 RETURNING service, id",
                params![label, name],
                selector,
            )
            .optional()
            .map_err(|_| STORAGE)?;
        tx.commit().map_err(|_| STORAGE)?;
        Ok(removed)
    }

    pub(crate) fn unpair(&mut self, label: &str) -> Result<Option<[u8; 32]>> {
        let tx = self.0.transaction().map_err(|_| STORAGE)?;
        let removed = tx
            .query_row(
                "DELETE FROM peers WHERE label = ?1 RETURNING public_key",
                [label],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| STORAGE)?;
        tx.commit().map_err(|_| STORAGE)?;
        Ok(removed)
    }

    pub(crate) fn authorize(&self, key: &[u8; 32], request: Open) -> Result<Option<SocketAddr>> {
        self.0
            .query_row(
                "SELECT address FROM current_grants
                 WHERE peer = ?1 AND service = ?2 AND id = ?3",
                params![key, request.service, request.grant],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| STORAGE)?
            .as_deref()
            .map(target)
            .transpose()
    }

    pub(crate) fn list(
        &self,
        key: &[u8; 32],
        after: Option<[u8; 16]>,
    ) -> Result<Vec<(Open, String)>> {
        // Even the shortest entry needs 35 bytes. A 16 KiB page always
        // overflows before the final row when the query reaches its limit.
        self.0
            .prepare(
                "SELECT service, id, name FROM current_grants
                 WHERE peer = ?1 AND service > coalesce(?2, x'')
                 ORDER BY service LIMIT 500",
            )
            .and_then(|mut statement| {
                statement
                    .query_map(params![key, after], |row| Ok((selector(row)?, row.get(2)?)))?
                    .collect()
            })
            .map_err(|_| STORAGE)
    }

    pub(crate) fn status(&self) -> Result<Vec<PeerStatus>> {
        let mut query = self
            .0
            .prepare(
                "SELECT p.public_key, p.label, g.service, g.id, g.name
                 FROM peers p LEFT JOIN current_grants g ON g.peer = p.public_key
                 ORDER BY p.label, g.name",
            )
            .map_err(|_| STORAGE)?;
        let mut rows = query.query([]).map_err(|_| STORAGE)?;
        let mut peers = Vec::<PeerStatus>::new();
        while let Some(row) = rows.next().map_err(|_| STORAGE)? {
            let peer = row.get(0).map_err(|_| STORAGE)?;
            if peers.last().is_none_or(|p| p.peer != peer) {
                peers.push(PeerStatus {
                    peer,
                    label: row.get(1).map_err(|_| STORAGE)?,
                    grants: Vec::new(),
                });
            }
            if let Some(name) = row.get(4).map_err(|_| STORAGE)? {
                peers
                    .last_mut()
                    .ok_or(STORAGE)?
                    .grants
                    .push((selector(row).map_err(|_| STORAGE)?, name));
            }
        }
        Ok(peers)
    }

    #[cfg(test)]
    pub(crate) fn fail_revoke_commit(&mut self) {
        // A deferred foreign key lets DELETE succeed and COMMIT fail. The
        // fault and supporting tables disappear with this connection.
        self.0
            .execute_batch(
                "CREATE TEMP TABLE missing (id INTEGER PRIMARY KEY);
                 CREATE TEMP TABLE commit_failure (
                    id INTEGER REFERENCES missing(id) DEFERRABLE INITIALLY DEFERRED
                 );
                 CREATE TEMP TRIGGER fault AFTER DELETE ON main.grants
                 BEGIN INSERT INTO commit_failure VALUES (1); END;",
            )
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::setup;

    const PHONE: [u8; 32] = [2; 32];
    const OTHER: [u8; 32] = [3; 32];

    fn catalog() -> Catalog {
        crate::parse_services("services:\n  code: 127.0.0.1:1\n  web: '[::1]:2'").unwrap()
    }

    fn paired(path: &Path) -> State {
        let mut state = setup(path);
        state.activate(&catalog()).unwrap();
        state.save_peer(&PHONE, "phone").unwrap();
        state
    }

    #[test]
    fn v3_migration_retains_approval_and_host_or_client_binding_without_grants() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        for (file, binding, services) in [
            ("host", dir.join("test.yaml"), catalog()),
            ("client", Path::new("").to_owned(), Catalog::new()),
        ] {
            let path = dir.join(file);
            std::fs::File::create_new(&path).unwrap();
            let mut state = State::open(&path).unwrap();
            let profile = Profile {
                id: "a".repeat(32),
                public_key: [1; 32],
            };
            state.initialize(&dir, &binding, &profile).unwrap();
            state.activate(&services).unwrap();
            state.save_peer(&PHONE, "phone").unwrap();
            state
                .0
                .execute_batch(
                    "DROP TABLE pairing_attempts;
                     DROP VIEW current_grants;
                     DROP TABLE grants;
                     DROP TABLE confirmed_peers;
                     UPDATE peers SET approved_at = 123;
                     PRAGMA user_version = 3;",
                )
                .unwrap();
            let before = if services.is_empty() {
                None
            } else {
                Some(super::super::tests::record(&state, "code"))
            };
            drop(state);

            let mut state = State::open(&path).unwrap();
            assert_eq!(version(&state.0), Ok(3));
            assert_eq!(state.profile(&dir, &binding).unwrap().id, profile.id);
            state.activate(&services).unwrap();
            assert_eq!(version(&state.0), Ok(SCHEMA_VERSION));
            assert_eq!(
                state.profile(&dir, &binding).unwrap().public_key,
                profile.public_key
            );
            assert!(matches!(state.profile(&dir, &dir), Err(WRONG_BINDING)));
            assert!(!state.paired(&PHONE).unwrap());
            assert!(matches!(state.preview("phone", "code"), Err(UNCONFIRMED)));
            assert_eq!(state.peer("phone"), Ok(Some(PHONE)));
            assert_eq!(state.confirmed_peer("phone"), Ok(None));
            assert_eq!(state.save_peer(&OTHER, "phone"), Err(PEER_CONFLICT));
            assert_eq!(state.confirmed_peer("phone"), Ok(None));
            state.save_peer(&PHONE, "phone").unwrap();
            assert_eq!(state.confirmed_peer("phone"), Ok(Some(PHONE)));
            assert!(state.paired(&PHONE).unwrap());
            if let Some((id, revision)) = before {
                let restored = state.preview("phone", "code").unwrap();
                assert_eq!((restored.service, restored.revision), (id, revision));
            }
            let approved: i64 = state
                .0
                .query_row("SELECT approved_at FROM peers", [], |row| row.get(0))
                .unwrap();
            assert_eq!(approved, 123);
            assert!(state.list(&PHONE, None).unwrap().is_empty());
        }
    }

    #[test]
    fn failed_confirmation_cannot_add_a_peer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = paired(&path);
        state
            .0
            .execute_batch(
                "CREATE TEMP TRIGGER fault BEFORE INSERT ON main.confirmed_peers
                 BEGIN SELECT RAISE(ABORT, 'private marker'); END;",
            )
            .unwrap();
        assert_eq!(state.save_peer(&OTHER, "tablet"), Err(STORAGE));
        assert_eq!(state.peer("tablet"), Ok(None));
        assert_eq!(state.confirmed_peer("phone"), Ok(Some(PHONE)));
        assert_eq!(state.unpair("phone"), Ok(Some(PHONE)));
        assert_eq!(state.confirmed_peer("phone"), Ok(None));
        let rows: i64 = state
            .0
            .query_row("SELECT count(*) FROM confirmed_peers", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn apply_and_restart_cannot_restore_old_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = paired(&path);
        let first = state.preview("phone", "code").unwrap();
        let code = state.grant("phone", "code", first).unwrap();
        let web = state
            .grant("phone", "web", state.preview("phone", "web").unwrap())
            .unwrap();
        drop(state);

        let mut state = State::open(&path).unwrap();
        let mut changed = catalog();
        changed.insert("code".into(), "127.0.0.1:3".parse().unwrap());
        assert_eq!(state.activate(&changed), Ok(1));
        assert_eq!(state.authorize(&PHONE, code), Ok(None));
        assert_eq!(state.activate(&catalog()), Ok(0));
        assert!(matches!(state.grant("phone", "code", first), Err(STALE)));
        let second = state.preview("phone", "code").unwrap();
        assert_eq!(second.service, first.service);
        assert_eq!(second.revision, first.revision + 2);
        let replacement = state.grant("phone", "code", second).unwrap();
        assert!(replacement != code);
        changed.remove("code");
        assert_eq!(state.activate(&changed), Ok(1));
        state.activate(&catalog()).unwrap();
        assert_eq!(state.authorize(&PHONE, replacement), Ok(None));
        assert!(matches!(state.grant("phone", "code", second), Err(STALE)));
        let third = state.preview("phone", "code").unwrap();
        assert_ne!(third.service, second.service);
        assert_eq!(state.authorize(&PHONE, web), Ok(Some(catalog()["web"])));
        assert!(state.list(&PHONE, None).unwrap() == [(web, "web".into())]);
    }

    #[test]
    fn authorization_needs_both_ids_and_the_current_peer_and_revision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = paired(&path);
        let preview = state.preview("phone", "code").unwrap();
        let web = state.preview("phone", "web").unwrap();
        let first = state.grant("phone", "code", preview).unwrap();
        let current = state.grant("phone", "code", preview).unwrap();
        state.save_peer(&OTHER, "tablet").unwrap();
        assert_eq!(state.authorize(&OTHER, current), Ok(None));
        assert_eq!(state.authorize(&PHONE, first), Ok(None));
        assert_eq!(
            state.authorize(
                &PHONE,
                Open {
                    service: web.service,
                    ..current
                }
            ),
            Ok(None)
        );
        assert_eq!(state.authorize(&PHONE, current), Ok(Some(preview.target)));
        let peers = state.status().unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].label, "phone");
        assert!(peers[0].grants == [(current, "code".into())]);
        assert!(peers[1].grants.is_empty());

        // Authorization must also reject a stale row independently of the
        // cleanup that normally accompanies reconciliation.
        state
            .0
            .execute(
                "UPDATE services SET revision = revision + 1 WHERE name = 'code'",
                [],
            )
            .unwrap();
        assert_eq!(state.authorize(&PHONE, current), Ok(None));
        assert!(state.list(&PHONE, None).unwrap().is_empty());
        assert_eq!(state.unpair("phone"), Ok(Some(PHONE)));
        assert_eq!(state.paired(&PHONE), Ok(false));
        assert_eq!(state.unpair("tablet"), Ok(Some(OTHER)));
        state.save_peer(&OTHER, "phone").unwrap();
        assert!(matches!(state.grant("phone", "web", web), Err(STALE)));
        assert!(state.list(&OTHER, None).unwrap().is_empty());
    }

    #[test]
    fn continuation_rechecks_grants_and_returns_only_later_service_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = paired(&path);
        let services = (0..501)
            .map(|i| (format!("test{i}"), "127.0.0.1:1".parse().unwrap()))
            .collect();
        state.activate(&services).unwrap();
        state
            .0
            .execute(
                "INSERT INTO grants SELECT randomblob(16), ?1, id, revision
                 FROM services WHERE active = 1",
                [PHONE],
            )
            .unwrap();
        let first = state.list(&PHONE, None).unwrap();
        assert_eq!(first.len(), 500);
        assert!(
            first
                .windows(2)
                .all(|pair| pair[0].0.service < pair[1].0.service)
        );
        let after = first.last().unwrap().0.service;
        let last = state.list(&PHONE, Some(after)).unwrap();
        assert_eq!(last.len(), 1);
        assert!(last[0].0.service > after);
        state.revoke("phone", &last[0].1).unwrap();
        assert!(state.list(&PHONE, Some(after)).unwrap().is_empty());
        assert!(state.list(&OTHER, None).unwrap().is_empty());
    }

    #[test]
    fn failed_commits_leave_the_previous_catalog_and_grant_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("db");
        let mut state = paired(&path);
        let preview = state.preview("phone", "code").unwrap();
        let code = state.grant("phone", "code", preview).unwrap();
        state.fail_revoke_commit();
        assert!(matches!(state.revoke("phone", "code"), Err(STORAGE)));
        assert_eq!(state.unpair("phone"), Err(STORAGE));
        assert_eq!(state.activate(&Catalog::new()), Err(STORAGE));
        drop(state);

        let mut state = State::open(&path).unwrap();
        assert!(state.preview("phone", "code") == Ok(preview));
        assert_eq!(state.authorize(&PHONE, code), Ok(Some(preview.target)));
        assert!(state.revoke("phone", "code") == Ok(Some(code)));
        assert!(state.revoke("phone", "code") == Ok(None));
        drop(state);
        let mut state = State::open(&path).unwrap();
        state.activate(&catalog()).unwrap();
        assert_eq!(state.authorize(&PHONE, code), Ok(None));
    }
}
