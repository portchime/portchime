//! The ten digits that one operator reads from the host and types on the other
//! device.

use zeroize::Zeroizing;

/// Three public digits that find the host, six secret ones, and a check digit.
pub(crate) struct Code(Zeroizing<[u8; 10]>);

impl Code {
    /// `None` means that the system could not supply random digits.
    pub fn generate() -> Option<Self> {
        todo!()
    }

    /// Spaces are ignored. A typing mistake usually fails the check digit here,
    /// before anything leaves the device and without using up an attempt.
    pub fn parse(_text: &str) -> Option<Self> {
        todo!()
    }

    /// The only digits that may ever be published.
    pub fn number(&self) -> [u8; 3] {
        *self.0.first_chunk().unwrap()
    }

    /// Grouped for reading aloud, for example `074 538 0261`.
    pub fn text(&self) -> Zeroizing<String> {
        todo!()
    }
}
