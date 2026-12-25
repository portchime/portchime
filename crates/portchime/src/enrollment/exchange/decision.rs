//! Approvals cover both permanent keys and the transcript. A save also covers
//! both approvals and the connection on which they arrived.

use ed25519_dalek::{Signer, SigningKey};
use subtle::ConstantTimeEq;

use super::{
    ALPN, Attempt, Digest, Error, Frame, Id, Key, Result, Role, Sig, Statement,
    transcript::{hash, verify},
    wire::{self, Message, input, send},
};

struct Pair {
    role: Role,
    peer: Key,
    id: Id,
    connection: Digest,
}

/// Both permanent keys are proven. Only the operators can still tell whether
/// they belong to the intended devices.
pub(crate) struct Comparison {
    pair: Pair,
    words: [&'static str; 3],
    statement: Frame,
    identity: Box<SigningKey>,
    // Keep the two signatures in transcript order, regardless of who votes first.
    votes: Box<[Option<Sig>; 2]>,
}

impl Comparison {
    pub(super) fn new(attempt: Attempt, statement: Statement, words: [&'static str; 3]) -> Self {
        let connection = hash(&input(b"connection", &[ALPN, attempt.binding.as_ref()]));
        let pair = Pair {
            role: attempt.role,
            peer: statement.peer,
            id: statement.id,
            connection,
        };
        Self {
            pair,
            words,
            statement: statement.encoded,
            identity: attempt.identity,
            votes: Box::new([None; 2]),
        }
    }

    pub fn words(&self) -> [&'static str; 3] {
        self.words
    }

    /// The other device's permanent key. Check it against the saved devices
    /// before showing the words.
    pub fn peer(&self) -> [u8; 32] {
        self.pair.peer
    }

    fn decision(&self, role: Role) -> Frame {
        input(b"decision-signature", &[role.byte(), &self.statement])
    }

    /// Records the local operator's approval and returns the vote to send.
    /// Call this only after a deliberate answer to the words on screen.
    pub fn approve(mut self) -> Result<(Self, Frame)> {
        let role = self.pair.role;
        if self.votes[role as usize].is_some() {
            return Err(Error::Rejected);
        }
        let sig = self.identity.sign(&self.decision(role)).to_bytes();
        self.votes[role as usize] = Some(sig);
        Ok((self, send(b"approve", role, &[&sig])))
    }

    /// Accepts the other operator's vote, which can arrive before the local one.
    pub fn receive(mut self, frame: &[u8]) -> Result<Self> {
        let sender = self.pair.role.other();
        if self.votes[sender as usize].is_some() {
            return Err(Error::Rejected);
        }
        let Message::Approve(sig) = wire::receive(frame, sender)? else {
            return Err(Error::Rejected);
        };
        verify(&self.pair.peer, &self.decision(sender), sig)?;
        self.votes[sender as usize] = Some(*sig);
        Ok(self)
    }

    /// Whether both votes are in, so that `finish` succeeds.
    pub fn is_complete(&self) -> bool {
        self.votes.iter().all(Option::is_some)
    }

    /// Succeeds only with both votes for this same comparison.
    pub fn finish(self) -> Result<Approved> {
        let [Some(j), Some(i)] = *self.votes else {
            return Err(Error::Rejected);
        };
        let evidence = hash(&input(b"evidence", &[&self.statement, &j, &i]));
        Ok(Approved {
            pair: self.pair,
            evidence,
            identity: self.identity,
        })
    }
}

/// Both operators approved. Save the other device before sending `saved`.
pub(crate) struct Approved {
    pair: Pair,
    evidence: Digest,
    identity: Box<SigningKey>,
}

impl Approved {
    pub fn peer(&self) -> [u8; 32] {
        self.pair.peer
    }

    /// Send this frame after the local save and before checking the peer's reply.
    pub fn saved(self) -> (Saved, Frame) {
        let role = self.pair.role;
        let saved = Saved {
            pair: self.pair,
            evidence: self.evidence,
        };
        let sig = self.identity.sign(&saved.receipt(role));
        let frame = send(
            b"saved",
            role,
            &[
                &saved.pair.id,
                &saved.evidence,
                &saved.pair.connection,
                &sig.to_bytes(),
                b"",
            ],
        );
        (saved, frame)
    }
}

/// The local save is signed. Only the other device's confirmation remains.
pub(crate) struct Saved {
    pair: Pair,
    evidence: Digest,
}

impl Saved {
    fn receipt(&self, role: Role) -> Frame {
        input(
            b"receipt-signature",
            &[
                role.byte(),
                &self.pair.id,
                &self.evidence,
                ALPN,
                &self.pair.connection,
            ],
        )
    }

    /// Checks the other device's save. It is the last frame, so
    /// the caller also has to see the stream finish cleanly.
    pub fn confirm(self, frame: &[u8]) -> Result<()> {
        let sender = self.pair.role.other();
        let Message::Saved(id, evidence, connection, sig) = wire::receive(frame, sender)? else {
            return Err(Error::Rejected);
        };
        if id != &self.pair.id
            || !bool::from(evidence.ct_eq(&self.evidence))
            || !bool::from(connection.ct_eq(&self.pair.connection))
        {
            return Err(Error::Rejected);
        }
        verify(&self.pair.peer, &self.receipt(sender), sig)
    }
}
