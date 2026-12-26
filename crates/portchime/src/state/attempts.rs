//! How often a profile may show or enter a pairing code. Every code gives
//! someone on the network one guess at its six secret digits.

use super::*;

const LIMIT: i64 = 3;
/// In seconds.
const WINDOW: i64 = 15 * 60;

/// The two kinds have separate limits.
#[derive(Clone, Copy)]
pub(crate) enum Attempt {
    Shown = 0,
    Entered = 1,
}

pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE pairing_attempts (
            entered INTEGER NOT NULL CHECK(entered IN (0, 1)),
            at INTEGER NOT NULL
         ) STRICT;
         PRAGMA user_version = 5;",
    )
    .map_err(|_| MIGRATION)
}

impl State {
    /// Returns the minutes until another code is allowed, or zero. `now` is the
    /// time of day in seconds, which still applies after a restart.
    pub(crate) fn attempt_wait(&mut self, kind: Attempt, now: i64) -> Result<i64> {
        let tx = self.0.transaction().map_err(|_| STORAGE)?;
        // A time in the future means that the clock was set back. Saving the
        // current time in its place starts one more window and not a new one
        // on every check.
        let (count, oldest) = tx
            .execute("UPDATE pairing_attempts SET at = ?1 WHERE at > ?1", [now])
            .and_then(|_| {
                tx.execute("DELETE FROM pairing_attempts WHERE at <= ?1", [now - WINDOW])
            })
            .and_then(|_| {
                tx.query_row(
                    "SELECT count(*), coalesce(min(at), 0) FROM pairing_attempts WHERE entered = ?1",
                    [kind as i64],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
            })
            .map_err(|_| STORAGE)?;
        tx.commit().map_err(|_| STORAGE)?;
        if count < LIMIT {
            return Ok(0);
        }
        Ok((oldest + WINDOW - now + 59) / 60)
    }

    /// Nothing ever takes this back, including an attempt that fails.
    pub(crate) fn count_attempt(&mut self, kind: Attempt, now: i64) -> Result<()> {
        self.0
            .execute(
                "INSERT INTO pairing_attempts VALUES (?1, ?2)",
                [kind as i64, now],
            )
            .map(drop)
            .map_err(|_| STORAGE)
    }
}

#[cfg(test)]
mod tests {
    use super::Attempt::{Entered, Shown};
    use super::*;
    use crate::state::tests::setup;

    const NOW: i64 = 1_900_000_000;

    fn profile(dir: &tempfile::TempDir) -> State {
        let mut state = setup(&dir.path().canonicalize().unwrap().join("db"));
        state.activate(&Catalog::new()).unwrap();
        state
    }

    #[test]
    fn three_codes_of_each_kind_are_allowed_in_any_15_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = profile(&dir);
        for at in [NOW, NOW + 100, NOW + 200] {
            assert_eq!(state.attempt_wait(Shown, at), Ok(0));
            state.count_attempt(Shown, at).unwrap();
        }
        assert_eq!(state.attempt_wait(Entered, NOW + 200), Ok(0));
        drop(state);

        let mut state = State::open(&dir.path().canonicalize().unwrap().join("db")).unwrap();
        for (elapsed, minutes) in [(200, 12), (240, 11), (839, 2), (840, 1), (899, 1), (900, 0)] {
            assert_eq!(state.attempt_wait(Shown, NOW + elapsed), Ok(minutes));
        }
        // Each code counts for its own 15 minutes.
        state.count_attempt(Shown, NOW + 900).unwrap();
        assert_eq!(state.attempt_wait(Shown, NOW + 900), Ok(2));
    }

    #[test]
    fn a_clock_that_was_set_back_adds_at_most_one_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = profile(&dir);
        for _ in 0..3 {
            state.count_attempt(Entered, NOW + 86_400).unwrap();
        }
        assert_eq!(state.attempt_wait(Entered, NOW), Ok(15));
        assert_eq!(state.attempt_wait(Entered, NOW + 600), Ok(5));
        assert_eq!(state.attempt_wait(Entered, NOW + 900), Ok(0));
    }

    #[test]
    fn an_attempt_that_cannot_be_saved_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = profile(&dir);
        state
            .0
            .execute_batch(
                "CREATE TRIGGER fault BEFORE INSERT ON pairing_attempts
                 BEGIN SELECT RAISE(ABORT, 'private marker'); END;",
            )
            .unwrap();
        assert_eq!(state.count_attempt(Shown, NOW), Err(STORAGE));
    }
}
