//! Approvals cover both permanent keys and the transcript. A save also covers
//! both approvals and the connection on which they arrived.

use std::cell::Cell;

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

struct Votes {
    identity: Box<SigningKey>,
    local: Option<Sig>,
    peer: Option<Sig>,
}

/// Both permanent keys are proven. Only the operators can still tell whether
/// they belong to the intended devices.
pub(crate) struct Comparison {
    pair: Pair,
    words: [&'static str; 3],
    statement: Frame,
    // Take the votes before checking a frame so that any error drops the
    // signing key and prevents a subsequent call to finish from succeeding.
    votes: Option<Box<Votes>>,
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
        let votes = Votes {
            identity: attempt.identity,
            local: None,
            peer: None,
        };
        Self {
            pair,
            words,
            statement: statement.encoded,
            votes: Some(Box::new(votes)),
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
    pub fn approve(&mut self) -> Result<Frame> {
        let mut votes = self.votes.take().ok_or(Error::Rejected)?;
        if votes.local.is_some() {
            return Err(Error::Rejected);
        }
        let role = self.pair.role;
        let sig = votes.identity.sign(&self.decision(role)).to_bytes();
        votes.local = Some(sig);
        self.votes = Some(votes);
        Ok(send(b"approve", role, &[&sig]))
    }

    /// Accepts the other operator's vote, which can arrive before the local one.
    pub fn receive(&mut self, frame: &[u8]) -> Result<()> {
        let mut votes = self.votes.take().ok_or(Error::Rejected)?;
        if votes.peer.is_some() {
            return Err(Error::Rejected);
        }
        let sender = self.pair.role.other();
        let Message::Approve(sig) = wire::receive(frame, sender)? else {
            return Err(Error::Rejected);
        };
        verify(&self.pair.peer, &self.decision(sender), sig)?;
        votes.peer = Some(*sig);
        self.votes = Some(votes);
        Ok(())
    }

    /// Succeeds only with both votes for this same comparison.
    pub fn finish(self) -> Result<Approved> {
        let votes = self.votes.ok_or(Error::Rejected)?;
        let [Some(j), Some(i)] = self.pair.role.ordered(votes.local, votes.peer) else {
            return Err(Error::Rejected);
        };
        let evidence = hash(&input(b"evidence", &[&self.statement, &j, &i]));
        Ok(Approved {
            pair: self.pair,
            evidence,
            save: Cell::new(Save::Ready(votes.identity)),
        })
    }
}

enum Save {
    Ready(Box<SigningKey>),
    Sent,
    Failed,
}

/// Both operators approved. Save the other device before sending `saved`.
pub(crate) struct Approved {
    pair: Pair,
    evidence: Digest,
    save: Cell<Save>,
}

impl Approved {
    pub fn peer(&self) -> [u8; 32] {
        self.pair.peer
    }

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

    /// Tells the other device that this one has saved the pairing.
    pub fn saved(&self) -> Result<Frame> {
        let Save::Ready(identity) = self.save.replace(Save::Failed) else {
            return Err(Error::Rejected);
        };
        let role = self.pair.role;
        let sig = identity.sign(&self.receipt(role));
        self.save.set(Save::Sent);
        Ok(send(
            b"saved",
            role,
            &[
                &self.pair.id,
                &self.evidence,
                &self.pair.connection,
                &sig.to_bytes(),
                b"",
            ],
        ))
    }

    /// Checks the same message from the other device. It is the last frame, so
    /// the caller also has to see the stream finish cleanly.
    pub fn confirm(self, frame: &[u8]) -> Result<()> {
        let sender = self.pair.role.other();
        let Message::Saved(id, evidence, connection, sig) = wire::receive(frame, sender)? else {
            return Err(Error::Rejected);
        };
        if !matches!(self.save.replace(Save::Failed), Save::Sent)
            || id != &self.pair.id
            || !bool::from(evidence.ct_eq(&self.evidence))
            || !bool::from(connection.ct_eq(&self.pair.connection))
        {
            return Err(Error::Rejected);
        }
        verify(&self.pair.peer, &self.receipt(sender), sig)
    }
}
