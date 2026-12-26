use std::net::{IpAddr, SocketAddr};

use nix::ifaddrs::{InterfaceAddress, getifaddrs};
use nix::net::if_::InterfaceFlags as Flags;
use nix::sys::socket::SockaddrStorage;

use super::{Error, Result, usable};

/// One address of this device on a network that it can pair over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Network {
    /// The system's name for the interface, such as `en0`.
    pub name: String,
    pub address: IpAddr,
    /// The interface to give to Bonjour, and the addresses that share its
    /// network. A VPN has neither, because Bonjour does not work over it.
    #[cfg(target_os = "macos")]
    pub(super) bonjour: Option<(u32, super::Scope)>,
}

impl Network {
    /// Lists each suitable interface once. Two interfaces on the same network
    /// are both listed, because either one works.
    pub fn available() -> Result<Vec<Self>> {
        let mut networks: Vec<Self> = Vec::new();
        for entry in getifaddrs().map_err(|_| Error::Network)? {
            if !local(entry.flags) {
                continue;
            }
            let Some(network) = Self::new(&entry) else {
                continue;
            };
            match networks.iter_mut().find(|other| other.name == network.name) {
                Some(other) if rank(network.address) < rank(other.address) => *other = network,
                Some(_) => {}
                None => networks.push(network),
            }
        }
        Self::prefer_assigned(&mut networks);
        Ok(networks)
    }

    /// Leaves out interfaces that never got an address if there is a better one.
    /// An iPhone on a USB cable looks like that, and asking the operator to
    /// choose between it and Wi-Fi would only be confusing.
    pub(super) fn prefer_assigned(networks: &mut Vec<Self>) {
        let assigned = |network: &Self| rank(network.address) < UNASSIGNED;
        if networks.iter().any(assigned) {
            networks.retain(assigned);
        }
    }

    /// Uses the interface that has this address, including one that is not
    /// listed, such as a VPN. This is the only way to choose loopback, which
    /// keeps tests off the network.
    pub fn with_address(address: IpAddr) -> Result<Self> {
        getifaddrs()
            .map_err(|_| Error::Network)?
            .filter(|entry| entry.flags.contains(Flags::IFF_UP))
            .filter_map(|entry| Self::new(&entry))
            .find(|network| network.address == address)
            .ok_or(Error::Network)
    }

    fn new(entry: &InterfaceAddress) -> Option<Self> {
        let address = ip(entry.address.as_ref())?;
        if !usable(SocketAddr::new(address, 0)) {
            return None;
        }
        Some(Self {
            name: entry.interface_name.clone(),
            address,
            #[cfg(target_os = "macos")]
            bonjour: bonjour(entry, address),
        })
    }
}

#[cfg(target_os = "macos")]
fn bonjour(entry: &InterfaceAddress, address: IpAddr) -> Option<(u32, super::Scope)> {
    let interface = if entry.flags.contains(Flags::IFF_LOOPBACK) {
        super::bonjour::LOCAL_ONLY
    } else if local(entry.flags) {
        nix::net::if_::if_nametoindex(entry.interface_name.as_str()).ok()?
    } else {
        return None;
    };
    let mask = ip(entry.netmask.as_ref())?;
    Some((interface, super::Scope { address, mask }))
}

/// Whether other devices share this interface's network, as with Wi-Fi and
/// Ethernet. A VPN connects to a single peer instead.
fn local(flags: Flags) -> bool {
    flags.contains(Flags::IFF_UP | Flags::IFF_RUNNING | Flags::IFF_MULTICAST)
        && !flags.intersects(Flags::IFF_LOOPBACK | Flags::IFF_POINTOPOINT)
}

const UNASSIGNED: u8 = 2;

/// Both devices have to choose the same kind of address. Most interfaces have
/// several IPv6 addresses but only one for IPv4. A link-local IPv4 address
/// usually means that the network did not assign one.
fn rank(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(ip) if !ip.is_link_local() => 0,
        IpAddr::V6(_) => 1,
        IpAddr::V4(_) => UNASSIGNED,
    }
}

fn ip(address: Option<&SockaddrStorage>) -> Option<IpAddr> {
    let address = address?;
    if let Some(v4) = address.as_sockaddr_in() {
        return Some(v4.ip().into());
    }
    address.as_sockaddr_in6().map(|v6| v6.ip().into())
}
