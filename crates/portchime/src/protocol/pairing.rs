//! Pair v1 has a fixed-size claim, then Ready, Confirm + FIN, and Complete + FIN.
//! After Complete the client reports its write with an application close code.
//! Losing this report cannot roll back either device's committed record.
//!
//! Request exactly four bytes from the completed TLS exporter with the label
//! `EXPORTER-portchime-compare-v1`. The 81-byte context concatenates version
//! `01`, the 16-byte invitation ID, the 32-byte host key, and the 32-byte client
//! key in that order. Render the bytes in order as two groups of four uppercase
//! hex digits separated by one space, preserving leading zeros. TLS binds the
//! output length, so truncating a longer export can produce a different code.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{EndpointId, endpoint::Connection};
use tokio::time::Instant;
#[cfg(feature = "host")]
use zeroize::Zeroizing;

#[cfg(not(feature = "host"))]
use crate::code::{InvitationCode, PrivateCode};
#[cfg(feature = "host")]
use crate::host::{InvitationCode, PrivateCode};
use crate::state::Result;
use crate::transport::valid_ip;

pub(crate) const LIFETIME: Duration = Duration::from_secs(600);
pub(crate) const INVALID: &str = "invalid invitation or unexpected host address";
pub(crate) const EXPIRED: &str =
    "invitation expired or clocks disagree. Check both clocks and request a new invitation";
pub(crate) const INTERRUPTED: &str =
    "pairing connection lost. Check both devices before trying again";
pub(crate) const DECLINED: &str = "pairing declined. Request a new invitation";
pub(crate) const CANCELLED: &str = "pairing cancelled. Request a new invitation";
pub(crate) const READY: u8 = 1;
pub(crate) const CONFIRM: u8 = 2;
pub(crate) const COMPLETE: u8 = 3;
// The same reason travels over the owner socket and, when possible, in the
// pairing connection's application close. An unexpected close is never a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Reason {
    Declined = 0x10,
    Expired = 0x13,
    Cancelled = 0x14,
    Disconnected = 0x15,
}

impl Reason {
    pub fn from_code(code: u64) -> Option<Self> {
        [
            Self::Declined,
            Self::Expired,
            Self::Cancelled,
            Self::Disconnected,
        ]
        .into_iter()
        .find(|reason| *reason as u64 == code)
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Declined => DECLINED,
            Self::Cancelled => CANCELLED,
            Self::Expired => "invitation expired. Request a new invitation",
            Self::Disconnected => INTERRUPTED,
        }
    }

    pub fn close(self, connection: &Connection) {
        connection.close((self as u32).into(), b"");
    }
}

pub(crate) const CLIENT_SAVED: u32 = 0x11;
pub(crate) const CLIENT_FAILED: u32 = 0x12;
// Pre-comparison refusals do not reveal whether the secret or a limit failed.
pub(crate) const CLAIM_DENIED: u32 = 0x16;
const VERSION: u8 = 1;
const LABEL: &[u8] = b"EXPORTER-portchime-compare-v1";
#[cfg(feature = "host")]
const RANDOM: &str = "could not generate invitation";
#[cfg(feature = "host")]
pub(crate) const TOKEN_LEN: usize = InvitationCode::TEXT_LEN;
pub(crate) type Claim = PrivateCode<48>;

pub(crate) struct Invitation {
    pub host: EndpointId,
    pub address: SocketAddr,
    pub deadline: Instant,
    pub claim: Claim,
    expires: u64,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INVALID)?
        .as_secs())
}

fn remaining(expires: u64, current: u64) -> Result<Duration> {
    let left = Duration::from_secs(expires.saturating_sub(current));
    // A slightly slow client clock must not lengthen the comparison window.
    if left.is_zero() || left > LIFETIME * 2 {
        return Err(EXPIRED);
    }
    Ok(left.min(LIFETIME))
}

impl Invitation {
    #[cfg(feature = "host")]
    pub fn issue(host: EndpointId, address: SocketAddr) -> Result<Self> {
        let mut claim = Claim::default();
        getrandom::fill(&mut claim[..16]).map_err(|_| RANDOM)?;
        getrandom::fill(&mut claim[16..]).map_err(|_| RANDOM)?;
        Ok(Self {
            host,
            address,
            claim,
            deadline: Instant::now() + LIFETIME,
            expires: now()? + LIFETIME.as_secs(),
        })
    }

    #[cfg(feature = "host")]
    pub fn encode(&self) -> Zeroizing<String> {
        let mut code = InvitationCode::default();
        let data = &mut *code;
        data[0] = VERSION;
        data[1..33].copy_from_slice(self.host.as_bytes());
        data[33..81].copy_from_slice(&self.claim[..]);
        data[81..89].copy_from_slice(&self.expires.to_be_bytes());
        match self.address.ip() {
            IpAddr::V4(ip) => {
                data[89] = 4;
                data[90..94].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                data[89] = 6;
                data[90..106].copy_from_slice(&ip.octets());
            }
        }
        data[106..].copy_from_slice(&self.address.port().to_be_bytes());
        code.text()
    }

    pub fn parse(text: &str, expected: IpAddr) -> Result<Self> {
        let code = InvitationCode::decode(text).ok_or(INVALID)?;
        let data = &*code;
        if data[0] != VERSION {
            return Err(INVALID);
        }
        let host = EndpointId::from_bytes(data[1..33].try_into().unwrap()).map_err(|_| INVALID)?;
        let ip = match data[89] {
            4 if data[94..106] == [0; 12] => {
                IpAddr::from(<[u8; 4]>::try_from(&data[90..94]).unwrap())
            }
            6 => IpAddr::from(<[u8; 16]>::try_from(&data[90..106]).unwrap()),
            _ => return Err(INVALID),
        };
        let address = SocketAddr::new(ip, u16::from_be_bytes(data[106..].try_into().unwrap()));
        if ip != expected || !valid_ip(address) || address.port() == 0 {
            return Err(INVALID);
        }
        let expires = u64::from_be_bytes(data[81..89].try_into().unwrap());
        let left = remaining(expires, now()?)?;
        let mut claim = Claim::default();
        claim.copy_from_slice(&data[33..81]);
        Ok(Self {
            host,
            address,
            claim,
            expires,
            deadline: Instant::now() + left,
        })
    }

    fn live_at(&self, monotonic: Instant, unix: u64) -> bool {
        monotonic < self.deadline && unix < self.expires
    }

    pub fn live(&self) -> bool {
        now().is_ok_and(|unix| self.live_at(Instant::now(), unix))
    }

    #[cfg(feature = "host")]
    pub async fn expired(&self) {
        // A suspended system may pause the runtime's monotonic clock. Recheck
        // the wall clock on wake and synchronously at every trust transition.
        while self.live() {
            tokio::time::sleep_until(
                self.deadline
                    .min(Instant::now() + Duration::from_millis(250)),
            )
            .await;
        }
    }

    #[cfg(feature = "host")]
    pub fn matches(&self, claim: &Claim) -> bool {
        self.claim == *claim && self.live()
    }

    fn context(&self, client: EndpointId) -> [u8; 81] {
        let mut context = [0; 81];
        context[0] = VERSION;
        context[1..17].copy_from_slice(&self.claim[..16]);
        context[17..49].copy_from_slice(self.host.as_bytes());
        context[49..].copy_from_slice(client.as_bytes());
        context
    }

    pub fn comparison(&self, connection: &Connection, client: EndpointId) -> Result<[u8; 4]> {
        let mut output = [0; 4];
        connection
            .export_keying_material(&mut output, LABEL, &self.context(client))
            .map_err(|_| INTERRUPTED)?;
        Ok(output)
    }
}

pub(crate) fn display([a, b, c, d]: [u8; 4]) -> String {
    format!("{a:02X}{b:02X} {c:02X}{d:02X}")
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use iroh::SecretKey;

    fn local() -> Invitation {
        Invitation::issue(
            SecretKey::generate().public(),
            "127.0.0.1:4242".parse().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn clock_skew_and_sleep_cannot_extend_a_claim() {
        assert_eq!(remaining(2000, 1350), Ok(LIFETIME));
        assert_eq!(remaining(1000, 950), Ok(Duration::from_secs(50)));
        assert_eq!(remaining(1000, 1000), Err(EXPIRED));
        assert_eq!(remaining(2000, 700), Err(EXPIRED));
        let token = local();
        let start = token.deadline - LIFETIME;
        assert!(token.live_at(start, token.expires - 1));
        assert!(!token.live_at(start, token.expires));
        assert!(!token.live_at(token.deadline, token.expires - 300));
    }

    #[test]
    fn fixed_width_token_requires_a_live_matching_direct_route() {
        let mut token = local();
        let ip = token.address.ip();
        let text = token.encode();
        assert_eq!(text.len(), TOKEN_LEN);
        let parsed = Invitation::parse(&text, ip).unwrap();
        assert!(parsed.matches(&token.claim));
        assert_eq!(parsed.address, token.address);
        assert_eq!(parsed.host, token.host);
        for len in 0..TOKEN_LEN {
            assert!(Invitation::parse(&text[..len], ip).is_err());
        }
        assert!(Invitation::parse(&"X".repeat(TOKEN_LEN + 1), ip).is_err());
        assert!(Invitation::parse(&text, "::1".parse().unwrap()).is_err());
        let raw = URL_SAFE_NO_PAD.decode(text.as_bytes()).unwrap();
        for (offset, value) in [(0, 2), (89, 7), (100, 1)] {
            let mut bad = raw.clone();
            bad[offset] = value;
            assert!(Invitation::parse(&URL_SAFE_NO_PAD.encode(bad), ip).is_err());
        }
        token.address = "[::1]:1234".parse().unwrap();
        assert_eq!(
            Invitation::parse(&token.encode(), token.address.ip())
                .unwrap()
                .address,
            token.address
        );
        for addr in [
            "0.0.0.0:1",
            "127.0.0.1:0",
            "[ff02::1]:1",
            "[::ffff:127.0.0.1]:2",
        ] {
            token.address = addr.parse().unwrap();
            assert!(Invitation::parse(&token.encode(), token.address.ip()).is_err());
        }
        token.address = parsed.address;
        token.expires = now().unwrap() + 86400;
        assert!(Invitation::parse(&token.encode(), ip).is_err());
        token.expires = now().unwrap();
        assert!(matches!(
            Invitation::parse(&token.encode(), ip),
            Err(EXPIRED)
        ));
        token.deadline = Instant::now();
        assert!(!token.matches(&parsed.claim));
    }

    // RFC 8446 sections 7.1 and 7.5, using a synthetic exporter master secret.
    // The production path always uses the live connection's TLS exporter.
    fn export<const N: usize>(context: &[u8]) -> [u8; N] {
        use rustls::crypto::{aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, tls13::OkmBlock};
        let suite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        let expand = |secret: &[u8], label: &[u8], input: &[u8], out: &mut [u8]| {
            let hash = suite.common.hash_provider.hash(input);
            let prefix = [0, out.len() as u8, (6 + label.len()) as u8];
            let info: &[&[u8]] = &[&prefix, b"tls13 ", label, &[32], hash.as_ref()];
            suite
                .hkdf_provider
                .expander_for_okm(&OkmBlock::new(secret))
                .expand_slice(info, out)
                .unwrap();
        };
        let secret: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mut derived = [0; 32];
        expand(&secret, LABEL, &[], &mut derived);
        let mut result = [0; N];
        expand(&derived, b"exporter", context, &mut result);
        result
    }

    #[test]
    fn independent_exporter_vectors_with_reversed_roles() {
        // Expected values from Python hmac and hashlib.sha256 with bytes(range(32)),
        // bytes(range(16)), and the first two RFC 8032 section 7.1 public keys.
        let a = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            .parse()
            .unwrap();
        let b = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
            .parse()
            .unwrap();
        let mut invite = local();
        invite.claim[..16].copy_from_slice(&(0u8..16).collect::<Vec<_>>());
        for (host, client, expected) in [(a, b, "0EC0 4B11"), (b, a, "EFCA A5D4")] {
            invite.host = host;
            let context = invite.context(client);
            let comparison = export::<4>(&context);
            assert_eq!(display(comparison), expected);
            assert_ne!(comparison, export::<32>(&context)[..4]);
        }
    }
}
