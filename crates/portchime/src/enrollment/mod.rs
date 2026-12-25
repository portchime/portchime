//! Pair two devices with a ten-digit code and three words.
//!
//! `code` and `exchange` use no sockets, clocks, or storage, so the reference
//! values can drive them directly. `discovery` finds an address and nothing
//! else. Whatever it returns stays untrusted until the exchange succeeds.
//! `crate::pairing` runs one attempt and owns its limits, prompts, and result.

// Nothing calls these modules until `crate::pairing` moves to them.
#![allow(dead_code)]

pub(crate) mod code;
pub(crate) mod discovery;
pub(crate) mod exchange;

const VERSION: u8 = 2;

/// On the heap, so that moving a secret never leaves a copy of it behind.
type Secret<const N: usize> = Box<zeroize::Zeroizing<[u8; N]>>;

/// What the host publishes about one invitation. Anyone on the network can read
/// or forge a listing, so the exchange binds every field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    /// The three public digits of the code, in ASCII.
    pub number: [u8; 3],
    pub id: [u8; 16],
    /// Unix time in seconds.
    pub expiry: u64,
    /// The host's temporary public key, which exists for this attempt only.
    pub key: [u8; 32],
}

impl Listing {
    pub const LEN: usize = 60;

    // Only a computer publishes a listing.
    #[cfg(any(feature = "desktop", test))]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        bytes[0] = VERSION;
        bytes[1..4].copy_from_slice(&self.number);
        bytes[4..20].copy_from_slice(&self.id);
        bytes[20..28].copy_from_slice(&self.expiry.to_be_bytes());
        bytes[28..].copy_from_slice(&self.key);
        bytes
    }

    /// Checks the layout only. The key can still be invalid.
    pub fn decode(bytes: &[u8; Self::LEN]) -> Option<Self> {
        let number: [u8; 3] = bytes[1..4].try_into().unwrap();
        if bytes[0] != VERSION || number[0] != b'0' || !number.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(Self {
            number,
            id: bytes[4..20].try_into().unwrap(),
            expiry: u64::from_be_bytes(bytes[20..28].try_into().unwrap()),
            key: bytes[28..].try_into().unwrap(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_has_one_fixed_layout() {
        let listing = Listing {
            number: *b"074",
            id: std::array::from_fn(|i| i as u8),
            expiry: 1_900_000_000,
            key: [7; 32],
        };
        let bytes = listing.encode();
        assert_eq!(bytes[..4], *b"\x02074");
        assert_eq!(bytes[20..28], 1_900_000_000_u64.to_be_bytes());
        assert_eq!(Listing::decode(&bytes), Some(listing));
        // The first digit is always zero, because the rest of the range is
        // reserved for finding a host over the Internet.
        for (index, value) in [(0, 1), (1, b'1'), (2, b' '), (3, b':')] {
            let mut other = bytes;
            other[index] = value;
            assert_eq!(Listing::decode(&other), None);
        }
    }
}
