//! Local representation of private codes. Reading or rendering an invitation
//! is independent of the transport and confers no authority to accept a peer.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(feature = "host")]
use qrcode::{QrCode, render::unicode::Dense1x2};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct PrivateCode<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> std::ops::Deref for PrivateCode<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> std::ops::DerefMut for PrivateCode<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Default for PrivateCode<N> {
    fn default() -> Self {
        Self(Zeroizing::new([0; N]))
    }
}

impl<const N: usize> PartialEq for PrivateCode<N> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0[..].ct_eq(&other.0[..]))
    }
}

/// The fixed-size invitation shown on the owner's private terminal.
/// Only the pairing protocol can verify the route, expiry, and host key.
pub type InvitationCode = PrivateCode<108>;

impl InvitationCode {
    pub const TEXT_LEN: usize = 144;

    pub fn decode(text: &str) -> Option<Self> {
        if text.len() != Self::TEXT_LEN {
            return None;
        }
        let mut code = Self::default();
        let n = URL_SAFE_NO_PAD.decode_slice(text, &mut code.0[..]).ok()?;
        (n == code.0.len()).then_some(code)
    }

    #[cfg(feature = "host")]
    pub fn text(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(&self.0[..]))
    }

    #[cfg(feature = "host")]
    pub fn qr(&self) -> Option<Zeroizing<String>> {
        let qr = QrCode::new(self.text().as_bytes()).ok()?;
        Some(Zeroizing::new(qr.render::<Dense1x2>().build()))
    }
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;

    #[test]
    fn the_local_representation_is_exact_and_bounded() {
        let code = InvitationCode::default();
        let text = code.text();
        assert_eq!(text.len(), InvitationCode::TEXT_LEN);
        assert!(InvitationCode::decode(&text).unwrap() == code);
        assert!(InvitationCode::decode(&text[1..]).is_none());
        assert!(InvitationCode::decode(&"!".repeat(text.len())).is_none());
        assert!(code.qr().unwrap().lines().count() > 1);
    }
}
