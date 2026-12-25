//! SPAKE2 uses its own transcript encoding internally (RFC 9382). The two
//! identities and the confirmation data use Portchime's field encoding.

use super::{Code, Digest, Error, Id, Key, Result, Role, Share, wire::input};
use p256::{Scalar, elliptic_curve::ff::Field};
use pakery_core::{
    SharedSecret,
    crypto::{CpaceGroup, Kdf},
};
use pakery_crypto::{HkdfSha256, P256Group};
use pakery_spake2::{PartyA, PartyAState, PartyB, PartyBState, Spake2Output};
use zeroize::Zeroizing;

mod sampler;

#[cfg(not(test))]
use pakery_crypto::Spake2P256 as Suite;
#[cfg(test)]
mod observe;
#[cfg(test)]
mod tests;
#[cfg(test)]
use observe::Suite;

fn derive(salt: &[u8], secret: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
    let prk = HkdfSha256::extract(salt, secret);
    HkdfSha256::expand(&prk, info, len).map_err(|_| Error::Rejected)
}

fn reduce(bytes: &[u8]) -> Result<Zeroizing<Scalar>> {
    // Pakery expects a 512-bit integer. The mapping specifies 384 bits.
    let mut wide = Zeroizing::new([0; 64]);
    let narrow: &[u8; 48] = bytes.try_into().map_err(|_| Error::Rejected)?;
    wide[16..].copy_from_slice(narrow);
    let scalar = Zeroizing::new(
        P256Group::scalar_from_wide_bytes(wide.as_ref()).map_err(|_| Error::Rejected)?,
    );
    if bool::from(scalar.is_zero()) {
        return Err(Error::Rejected);
    }
    Ok(scalar)
}

fn password(code: Code, invitation: &Id, method: &[u8]) -> Result<Zeroizing<Scalar>> {
    let salt = input(b"password", &[invitation]);
    let mut key = Zeroizing::new([0; 32]);
    let cost = scrypt::Params::new(14, 8, 1).map_err(|_| Error::Rejected)?;
    scrypt::scrypt(code.secret(), &salt, &cost, key.as_mut()).map_err(|_| Error::Rejected)?;
    drop(code);
    let bytes = derive(&[], key.as_ref(), &input(b"scalar", &[method]), 48)?;
    #[cfg(test)]
    {
        observe::record("password_salt", &salt);
        observe::record("scrypt", key.as_ref());
        observe::record("scalar_input", &bytes);
    }
    reduce(&bytes)
}

enum Party {
    J(PartyAState<Suite>),
    I(PartyBState<Suite>),
}

pub(super) struct Pake(Party);
pub(super) struct Pending(Role, Spake2Output);
pub(super) struct Confirmed {
    key: SharedSecret,
    pub(super) tags: [Digest; 2],
}

impl Pake {
    pub(super) fn start(
        role: Role,
        code: Code,
        invitation: &Id,
        method: &[u8],
        temps: &[Key; 2],
        aad: &[u8],
        draw: Zeroizing<[u8; 32]>,
    ) -> Result<(Self, Share)> {
        let w = password(code, invitation, method)?;
        let j = input(b"identity", &[b"J", &temps[0]]);
        let i = input(b"identity", &[b"I", &temps[1]]);
        sampler::sample(draw, |rng| {
            let (share, state) = match role {
                Role::J => {
                    PartyA::<Suite>::start(&w, &j, &i, aad, rng).map(|(s, a)| (s, Party::J(a)))
                }
                Role::I => {
                    PartyB::<Suite>::start(&w, &j, &i, aad, rng).map(|(s, b)| (s, Party::I(b)))
                }
            }
            .map_err(|_| Error::Rejected)?;
            let share: Share = share.try_into().map_err(|_| Error::Rejected)?;
            if share[0] != 4 {
                return Err(Error::Rejected);
            }
            Ok((Self(state), share))
        })
    }

    pub(super) fn finish(self, share: &Share) -> Result<Pending> {
        // Pakery validates the point and rejects an identity result. With a
        // nonzero private draw that also excludes an unmasked identity.
        let (role, out) = match self.0 {
            Party::J(state) => (Role::J, state.finish(share)),
            Party::I(state) => (Role::I, state.finish(share)),
        };
        Ok(Pending(role, out.map_err(|_| Error::Rejected)?))
    }
}

impl Pending {
    fn tag(&self) -> Result<&Digest> {
        self.1
            .confirmation_mac
            .as_slice()
            .try_into()
            .map_err(|_| Error::Rejected)
    }

    pub(super) fn first(&self) -> Result<&Digest> {
        if self.0 != Role::J {
            return Err(Error::Rejected);
        }
        self.tag()
    }

    pub(super) fn confirm(self, peer: &Digest) -> Result<Confirmed> {
        self.1
            .verify_peer_confirmation(peer)
            .map_err(|_| Error::WrongCode)?;
        let tags = self.0.ordered(*self.tag()?, *peer);
        let key = self.1.into_session_key();
        #[cfg(test)]
        observe::record("Ke", key.as_bytes());
        Ok(Confirmed { key, tags })
    }
}

fn indices(w: &[u8]) -> [usize; 3] {
    // The first 33 bits span five octets. Preserve order and repeated indices.
    let prefix = Zeroizing::new(u64::from_be_bytes([0, 0, 0, w[0], w[1], w[2], w[3], w[4]]));
    [29_u32, 18, 7].map(|shift| ((*prefix >> shift) & 0x7ff) as usize)
}

impl Confirmed {
    pub(super) fn words(
        self,
        transcript: &Digest,
        list: &'static str,
    ) -> Result<[&'static str; 3]> {
        let w = derive(
            transcript,
            self.key.as_bytes(),
            &input(b"words", &[transcript]),
            32,
        )?;
        #[cfg(test)]
        observe::record("W", &w);
        let words: Vec<_> = list.lines().collect();
        Ok(indices(&w).map(|i| words[i]))
    }
}
