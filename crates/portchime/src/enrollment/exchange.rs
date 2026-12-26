//! The exchange that proves the code and both permanent keys.
//!
//! Every step takes the state by value and returns the next one, so an error
//! ends the attempt. Both commitments arrive before either password share, and
//! both confirmations succeed before either side opens its commitment.

mod decision;
mod pake;
mod transcript;
mod wire;

#[cfg(test)]
mod tests;

use ed25519_dalek::SigningKey;
use zeroize::{Zeroize, Zeroizing};

pub(crate) use decision::Comparison;
use pake::{Confirmed, Pake, Pending};
use transcript::{Commitments, LocalCommitment, Statement};
use wire::{Message, send};

use super::{Listing, Secret, VERSION, code::Code};

/// A complete frame, including its two-byte length.
pub(crate) type Frame = Zeroizing<Vec<u8>>;
pub(crate) type Approved = decision::Approved;
pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// A complete password confirmation failed. Different secret digits and
    /// different views of the same exchange are indistinguishable here.
    ///
    /// Normally only the host gets this, because it checks the first
    /// confirmation and then has nothing to send. The caller has to tell the
    /// joining device, where the operator typed the code.
    WrongCode,
    /// A frame was malformed, out of order, or did not match the attempt.
    Rejected,
    /// The system could not supply random bytes.
    Random,
}

/// The connection that carries the exchange. The caller has already checked the
/// protocol, the key exchange group, and the remote key.
pub(crate) struct Channel {
    /// Temporary public keys, used for this connection only.
    pub local: [u8; 32],
    pub remote: [u8; 32],
    /// The TLS exporter value for `EXPORTER`, with an empty context.
    pub binding: [u8; 32],
}

pub(crate) const MAX_PAYLOAD: usize = 1024;
pub(crate) const ALPN: &[u8] = b"portchime/pair/2";
/// The label from RFC 9266 for a value that identifies one connection.
pub(crate) const EXPORTER: &[u8] = b"EXPORTER-Channel-Binding";
const WORDS: &str = include_str!("words.txt");

type Id = [u8; 16];
type Key = [u8; 32];
type Digest = [u8; 32];
type Share = [u8; 65];
type Sig = [u8; 64];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    J = 0,
    I = 1,
}

impl Role {
    fn other(self) -> Self {
        match self {
            Self::J => Self::I,
            Self::I => Self::J,
        }
    }

    fn byte(self) -> &'static [u8; 1] {
        match self {
            Self::J => b"J",
            Self::I => b"I",
        }
    }

    // Every transcript uses the joiner first, including when the host votes first.
    fn ordered<T>(self, local: T, peer: T) -> [T; 2] {
        match self {
            Self::J => [local, peer],
            Self::I => [peer, local],
        }
    }
}

fn random<const N: usize>() -> Result<Secret<N>> {
    #[cfg(test)]
    if let Some(draw) = tests::draw() {
        return Ok(draw);
    }
    let mut bytes = Secret::new([0; N].into());
    getrandom::fill(&mut bytes[..]).map_err(|_| Error::Random)?;
    Ok(bytes)
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.binding.zeroize();
    }
}

struct Attempt {
    role: Role,
    identity: Box<SigningKey>,
    listing: Listing,
    temps: [Key; 2],
    binding: Zeroizing<Digest>,
    words: &'static str,
    method: Frame,
}

impl Attempt {
    fn new(
        role: Role,
        code: &Code,
        listing: &Listing,
        channel: Channel,
        seed: Zeroizing<Key>,
    ) -> Result<Self> {
        let identity = Box::new(SigningKey::from_bytes(&seed));
        drop(seed);
        let key = identity.verifying_key().to_bytes();
        let temps = role.ordered(channel.local, channel.remote);
        if code.number() != listing.number
            || listing.key != temps[1]
            || temps[0] == temps[1]
            || temps.contains(&key)
        {
            return Err(Error::Rejected);
        }
        for public in [&key, &temps[0], &temps[1]] {
            transcript::validate(public)?;
        }
        #[cfg(not(test))]
        let words = WORDS;
        #[cfg(test)]
        let words = tests::list();
        Ok(Self {
            role,
            identity,
            listing: *listing,
            temps,
            binding: Zeroizing::new(channel.binding),
            words,
            method: transcript::method(words),
        })
    }

    fn start(&self, code: Code, both: &Commitments) -> Result<(Pake, Share)> {
        Pake::start(
            self.role,
            code,
            &self.listing.id,
            &self.method,
            &self.temps,
            &both.aad,
            random()?,
        )
    }
}

// Each phase owns only what the next message needs. The host waits for the
// joiner's share so that both commitments arrive before either password calculation.
enum Phase {
    Reserved(Code),
    Commit(Code, LocalCommitment),
    JoinerShare(Code, Commitments),
    HostShare(Commitments, Pake, Share),
    Confirm(Commitments, [Share; 2], Pending),
    Open(Commitments, [Share; 2], Confirmed),
    Prove(Statement, Confirmed),
}

/// The exchange between the claim and the three words.
pub(crate) struct Exchange {
    attempt: Box<Attempt>,
    phase: Box<Phase>,
}

pub(crate) enum Step {
    /// Send this frame and wait for the next one.
    Reply(Exchange, Frame),
    /// Send the last frame if there is one, then show the words.
    Compare(Comparison, Option<Frame>),
}

/// A claim for one listing. The host's side only starts with one of these, so
/// that a claim for something else never uses up the code.
// Only a computer hosts.
#[cfg(any(feature = "desktop", test))]
pub(crate) struct Claim(Listing);

#[cfg(any(feature = "desktop", test))]
impl Claim {
    pub fn read(listing: &Listing, frame: &[u8]) -> Option<Self> {
        (frame == wire::claim(listing).as_slice()).then_some(Self(*listing))
    }
}

impl Exchange {
    /// Starts on the joining device and returns the claim to send. `seed` is the
    /// device's permanent private key.
    pub fn join(
        code: Code,
        listing: &Listing,
        channel: Channel,
        seed: Zeroizing<[u8; 32]>,
    ) -> Result<(Self, Frame)> {
        let attempt = Box::new(Attempt::new(Role::J, &code, listing, channel, seed)?);
        let phase = Box::new(Phase::Reserved(code));
        Ok((Self { attempt, phase }, wire::claim(listing)))
    }

    /// Starts on the host and returns the reservation to send. The code is used
    /// up from here on.
    #[cfg(any(feature = "desktop", test))]
    pub fn host(
        code: Code,
        Claim(listing): Claim,
        channel: Channel,
        seed: Zeroizing<[u8; 32]>,
    ) -> Result<(Self, Frame)> {
        let attempt = Box::new(Attempt::new(Role::I, &code, &listing, channel, seed)?);
        let id = **random()?;
        let phase = Box::new(Phase::Commit(code, attempt.commit(id)?));
        Ok((
            Self { attempt, phase },
            send(b"reserved", Role::I, &[&listing.id, &id]),
        ))
    }

    /// Takes the other device's next frame. The step that uses the digits runs
    /// for about 40 ms and needs 16 MiB, so call this where blocking is allowed.
    pub fn receive(self, frame: &[u8]) -> Result<Step> {
        let Self { attempt, phase } = self;
        let role = attempt.role;
        let message = wire::receive(frame, role.other())?;
        let (next, reply) = match (*phase, message) {
            (Phase::Reserved(code), Message::Reserved(invitation, id))
                if *invitation == attempt.listing.id =>
            {
                let local = attempt.commit(*id)?;
                let reply = local.frame(role);
                (Phase::Commit(code, local), reply)
            }
            (Phase::Commit(code, local), Message::Commit(peer)) => match role {
                Role::I => {
                    let reply = local.frame(role);
                    (Phase::JoinerShare(code, local.bind(role, *peer)), reply)
                }
                Role::J => {
                    let both = local.bind(role, *peer);
                    let (pake, share) = attempt.start(code, &both)?;
                    (
                        Phase::HostShare(both, pake, share),
                        send(b"share", role, &[&share]),
                    )
                }
            },
            (Phase::JoinerShare(code, both), Message::Share(j)) => {
                let (pake, i) = attempt.start(code, &both)?;
                let pending = pake.finish(j)?;
                (
                    Phase::Confirm(both, [*j, i], pending),
                    send(b"share", role, &[&i]),
                )
            }
            (Phase::HostShare(both, pake, j), Message::Share(i)) => {
                let pending = pake.finish(i)?;
                let reply = send(b"confirm", role, &[pending.first()?]);
                (Phase::Confirm(both, [j, *i], pending), reply)
            }
            (Phase::Confirm(both, shares, pending), Message::Confirm(tag)) => {
                let confirmed = pending.confirm(tag)?;
                let reply = match role {
                    Role::I => send(b"confirm", role, &[&confirmed.tags[1]]),
                    Role::J => both.opening(&attempt, &confirmed),
                };
                (Phase::Open(both, shares, confirmed), reply)
            }
            (Phase::Open(both, shares, confirmed), Message::Open(key, nonce)) => {
                let statement = both.check(&attempt, &shares, &confirmed, key, nonce)?;
                let reply = match role {
                    Role::I => both.opening(&attempt, &confirmed),
                    Role::J => statement.prove(role, &attempt.identity),
                };
                (Phase::Prove(statement, confirmed), reply)
            }
            (Phase::Prove(statement, confirmed), Message::Prove(sig)) => {
                statement.verify_proof(role.other(), sig)?;
                let reply = (role == Role::I).then(|| statement.prove(role, &attempt.identity));
                let words = confirmed.words(&statement.transcript, attempt.words)?;
                return Ok(Step::Compare(
                    Comparison::new(*attempt, statement, words),
                    reply,
                ));
            }
            _ => return Err(Error::Rejected),
        };
        Ok(Step::Reply(
            Self {
                attempt,
                phase: Box::new(next),
            },
            reply,
        ))
    }
}
