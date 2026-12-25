//! Finds the host that shows a code, through Bonjour or an address that the
//! operator types.
//!
//! Only the three public digits leave the joining device. The host publishes
//! the listing and one address, and never a device name, a permanent key, or a
//! service.

use std::net::{IpAddr, SocketAddr};

use super::Listing;

pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// No host answered for these digits in time.
    NotFound,
    /// More than one host answered for these digits.
    Conflict,
    /// Another host on this network already uses these digits.
    Taken,
    /// macOS does not allow this program to use the local network.
    Blocked,
    /// This system has no Bonjour service, so an address is needed.
    Unsupported,
    /// The network or the address cannot be used.
    Network,
}

/// Where a listing says that the host accepts one pairing connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    pub listing: Listing,
    pub address: SocketAddr,
}

/// One address of this device on a network that it can pair over.
#[cfg(feature = "desktop")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Network {
    /// The system's name for the interface, such as `en0`.
    pub name: String,
    pub address: IpAddr,
    index: u32,
}

#[cfg(feature = "desktop")]
impl Network {
    /// Lists each suitable interface once. Two interfaces on the same network
    /// are both listed, because either one works.
    pub fn available() -> Result<Vec<Self>> {
        todo!()
    }

    /// Uses the interface that has this address. This is the only way to choose
    /// loopback, which keeps tests off the network.
    pub fn with_address(_address: IpAddr) -> Result<Self> {
        todo!()
    }
}

/// Publishes one offer until it is dropped.
#[cfg(feature = "desktop")]
pub(crate) struct Announcement(());

#[cfg(feature = "desktop")]
impl Announcement {
    /// Returns once other devices can find the offer. `Taken` means that the
    /// caller should choose another code, so do this before showing one.
    pub async fn start(_network: &Network, _offer: Offer) -> Result<Self> {
        todo!()
    }

    /// The address to type on the other device if it cannot find this one.
    pub fn address(&self) -> SocketAddr {
        todo!()
    }

    /// Answers typed addresses. Returns only when publishing has failed.
    pub async fn serve(&mut self) -> Error {
        todo!()
    }
}

/// Searches one network for the host that shows these public digits.
#[cfg(feature = "desktop")]
pub(crate) async fn find(_network: &Network, _number: [u8; 3]) -> Result<Offer> {
    todo!()
}

/// Asks the host at an address that the operator typed. The phone uses this too,
/// so it must not depend on `Network`.
pub(crate) async fn ask(_bind: IpAddr, _number: [u8; 3], _address: SocketAddr) -> Result<Offer> {
    todo!()
}
