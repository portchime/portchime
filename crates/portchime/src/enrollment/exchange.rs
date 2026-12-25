//! The exchange that proves the code and both permanent keys.
//!
//! Every step takes the state by value and returns the next one, so an error
//! ends the attempt. Both commitments arrive before either password share, and
//! both confirmations succeed before either side opens its commitment.

use zeroize::Zeroizing;

use super::{Listing, code::Code};

/// A complete frame, including its two-byte length.
pub(crate) type Frame = Zeroizing<Vec<u8>>;
pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// The two devices used different secret digits.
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
    /// The TLS exporter value for `EXPORTER-Channel-Binding` with no context.
    pub binding: [u8; 32],
}

/// The exchange between the claim and the three words.
pub(crate) struct Exchange(());

pub(crate) enum Step {
    /// Send this frame and wait for the next one.
    Reply(Exchange, Frame),
    /// Send the last frame if there is one, then show the words.
    Compare(Comparison, Option<Frame>),
}

/// Lets the host ignore a claim for something else without using up the code.
pub(crate) fn claims(_listing: &Listing, _frame: &[u8]) -> bool {
    todo!()
}

impl Exchange {
    /// Starts on the joining device and returns the claim to send. `seed` is the
    /// device's permanent private key.
    pub fn join(
        _code: Code,
        _listing: &Listing,
        _channel: Channel,
        _seed: Zeroizing<[u8; 32]>,
    ) -> Result<(Self, Frame)> {
        todo!()
    }

    /// Starts on the host after `claims` accepted a frame, and returns the
    /// reservation to send. The code is used up from here on.
    pub fn host(
        _code: Code,
        _listing: &Listing,
        _channel: Channel,
        _seed: Zeroizing<[u8; 32]>,
    ) -> Result<(Self, Frame)> {
        todo!()
    }

    pub fn receive(self, _frame: &[u8]) -> Result<Step> {
        todo!()
    }
}

/// Both permanent keys are proven. Only the operators can still tell whether
/// they belong to the intended devices.
pub(crate) struct Comparison(());

impl Comparison {
    pub fn words(&self) -> [&'static str; 3] {
        todo!()
    }

    /// The other device's permanent key. Check it against the saved devices
    /// before showing the words.
    pub fn peer(&self) -> [u8; 32] {
        todo!()
    }

    /// Records the local operator's approval and returns the vote to send.
    /// Call this only after a deliberate answer to the words on screen.
    pub fn approve(&mut self) -> Result<Frame> {
        todo!()
    }

    /// Accepts the other operator's vote, which can arrive before the local one.
    pub fn receive(&mut self, _frame: &[u8]) -> Result<()> {
        todo!()
    }

    /// Succeeds only with both votes for this same comparison.
    pub fn finish(self) -> Result<Approved> {
        todo!()
    }
}

/// Both operators approved. Save the other device before sending `saved`.
pub(crate) struct Approved(());

impl Approved {
    pub fn peer(&self) -> [u8; 32] {
        todo!()
    }

    /// Tells the other device that this one has saved the pairing.
    pub fn saved(&self) -> Result<Frame> {
        todo!()
    }

    /// Checks the same message from the other device. It is the last frame, so
    /// the caller also has to see the stream finish cleanly.
    pub fn confirm(self, _frame: &[u8]) -> Result<()> {
        todo!()
    }
}
