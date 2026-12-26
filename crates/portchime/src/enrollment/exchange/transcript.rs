//! Each device rebuilds the transcript from its own connection and the exact
//! shares and confirmations it sent and received.

use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use super::{
    ALPN, Attempt, Digest, Error, Frame, Id, Key, Result, Role, Secret, Share, Sig, VERSION,
    pake::Confirmed,
    random,
    wire::{input, send},
};

pub(super) fn hash(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

pub(super) fn validate(key: &Key) -> Result<()> {
    // Full validation requires a canonical encoding and a non-identity point
    // in the prime-order subgroup, including for the R half of a signature.
    if CompressedEdwardsY(*key).decompress_nist_full().is_none() {
        return Err(Error::Rejected);
    }
    Ok(())
}

pub(super) fn verify(key: &Key, message: &[u8], sig: &Sig) -> Result<()> {
    let signature = Signature::from_bytes(sig);
    validate(signature.r_bytes())?;
    if !bool::from(Scalar::from_canonical_bytes(*signature.s_bytes()).is_some()) {
        return Err(Error::Rejected);
    }
    VerifyingKey::from_bytes(key)
        .map_err(|_| Error::Rejected)?
        .verify_strict(message, &signature)
        .map_err(|_| Error::Rejected)
}

pub(super) fn method(list: &'static str) -> Frame {
    input(
        b"method",
        &[
            b"direct/2",
            b"SPAKE2-P256-SHA256-HKDF-HMAC",
            b"scrypt/1",
            b"words/1",
            &hash(list.as_bytes()),
        ],
    )
}

fn commitment(context: &[u8], role: Role, key: &Key, nonce: &Digest) -> Digest {
    hash(&input(b"commitment", &[context, role.byte(), key, nonce]))
}

pub(super) struct LocalCommitment {
    id: Id,
    context: Frame,
    nonce: Secret<32>,
    digest: Digest,
}

impl Attempt {
    pub(super) fn key(&self) -> Key {
        self.identity.verifying_key().to_bytes()
    }

    pub(super) fn commit(&self, id: Id) -> Result<LocalCommitment> {
        if id == self.listing.id {
            return Err(Error::Rejected);
        }
        let context = input(
            b"context",
            &[
                &self.method,
                ALPN,
                b"X25519MLKEM768",
                &[VERSION],
                &self.listing.number,
                &self.listing.id,
                &self.listing.expiry.to_be_bytes(),
                &id,
                b"J",
                &self.temps[0],
                b"I",
                &self.temps[1],
                self.binding.as_ref(),
            ],
        );
        let nonce = random()?;
        let digest = commitment(&context, self.role, &self.key(), &nonce);
        Ok(LocalCommitment {
            id,
            context,
            nonce,
            digest,
        })
    }
}

impl LocalCommitment {
    pub(super) fn frame(&self, role: Role) -> Frame {
        send(b"commit", role, &[&self.digest])
    }

    pub(super) fn bind(self, role: Role, peer: Digest) -> Commitments {
        let [j, i] = role.ordered(self.digest, peer);
        let aad = input(b"confirmation", &[&self.context, &j, &i]);
        Commitments {
            local: self,
            peer,
            aad,
        }
    }
}

pub(super) struct Commitments {
    local: LocalCommitment,
    peer: Digest,
    pub(super) aad: Frame,
}

impl Commitments {
    // Only a verified password confirmation authorizes an opening.
    pub(super) fn opening(&self, attempt: &Attempt, _confirmed: &Confirmed) -> Frame {
        send(
            b"open",
            attempt.role,
            &[&attempt.key(), &self.local.nonce[..]],
        )
    }

    pub(super) fn check(
        &self,
        attempt: &Attempt,
        shares: &[Share; 2],
        confirmed: &Confirmed,
        peer: &Key,
        nonce: &Digest,
    ) -> Result<Statement> {
        let role = attempt.role;
        let expected = commitment(&self.local.context, role.other(), peer, nonce);
        if !bool::from(expected.ct_eq(&self.peer))
            || *peer == attempt.key()
            || attempt.temps.contains(peer)
        {
            return Err(Error::Rejected);
        }
        validate(peer)?;
        let [j, i] = role.ordered(attempt.key(), *peer);
        let [nj, ni] = role.ordered(&**self.local.nonce, nonce);
        let transcript = hash(&input(
            b"transcript",
            &[
                &self.aad,
                &shares[0],
                &shares[1],
                &confirmed.tags[0],
                &confirmed.tags[1],
                &j,
                nj,
                &i,
                ni,
            ],
        ));
        let id = self.local.id;
        let encoded = input(
            b"enrollment",
            &[&attempt.method, &id, b"J", &j, b"I", &i, &transcript],
        );
        Ok(Statement {
            id,
            peer: *peer,
            transcript,
            encoded,
        })
    }
}

pub(super) struct Statement {
    pub(super) id: Id,
    pub(super) peer: Key,
    pub(super) transcript: Digest,
    pub(super) encoded: Frame,
}

impl Statement {
    fn possession(&self, role: Role) -> Frame {
        input(b"possession", &[role.byte(), &self.transcript])
    }

    pub(super) fn prove(&self, role: Role, identity: &SigningKey) -> Frame {
        let proof = identity.sign(&self.possession(role));
        send(b"prove", role, &[&proof.to_bytes()])
    }

    pub(super) fn verify_proof(&self, sender: Role, sig: &Sig) -> Result<()> {
        verify(&self.peer, &self.possession(sender), sig)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        Phase,
        tests::{reference, through},
    };
    use super::*;
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use ed25519_dalek::Verifier;
    use sha2::Sha512;

    #[test]
    fn a_committed_key_still_has_to_be_valid_and_new_to_the_attempt() {
        let (host, _, _) = reference(|| through(8));
        let Phase::Open(mut both, shares, confirmed) = *host.phase else {
            panic!()
        };
        let nonce = **random().unwrap();
        // The commitment always matches, so only the key itself can be wrong.
        let mut check = |key: Key| {
            both.peer = commitment(&both.local.context, Role::J, &key, &nonce);
            both.check(&host.attempt, &shares, &confirmed, &key, &nonce)
                .err()
        };
        let mixed = ED25519_BASEPOINT_POINT + EIGHT_TORSION[1];
        let [j, i] = host.attempt.temps;
        for key in [
            j,
            i,
            host.attempt.key(),
            [0xff; 32],
            EIGHT_TORSION[1].compress().to_bytes(),
            mixed.compress().to_bytes(),
        ] {
            assert_eq!(check(key), Some(Error::Rejected));
        }
        assert_eq!(check(ED25519_BASEPOINT_POINT.compress().to_bytes()), None);
    }

    #[test]
    fn a_signature_with_the_identity_point_is_rejected() {
        let identity = SigningKey::from_bytes(&[1; 32]);
        let key = identity.verifying_key();
        let mut r = [0; 32];
        r[0] = 1;
        let digest = Sha512::new()
            .chain_update(r)
            .chain_update(key.as_bytes())
            .chain_update(b"message")
            .finalize();
        let s = Scalar::from_bytes_mod_order_wide(&digest.into()) * identity.to_scalar();
        let signature = Signature::from_components(r, s.to_bytes());
        // The ordinary check accepts this one.
        key.verify(b"message", &signature).unwrap();
        assert_eq!(
            verify(key.as_bytes(), b"message", &signature.to_bytes()),
            Err(Error::Rejected)
        );
    }
}
