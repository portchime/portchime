//! A message and a signed input use the same field encoding. Only a message
//! has an outer length and a sender immediately after the tag.

use super::{
    Digest, Error, Frame, Id, Key, Listing, MAX_PAYLOAD, Result, Role, Share, Sig, VERSION,
};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"portchime/2";

fn encode<'a>(parts: impl Iterator<Item = &'a [u8]> + Clone, framed: bool) -> Frame {
    // Only fixed protocol fields reach the encoder. Allocate once so that an
    // opening never leaves a copy in a discarded allocation.
    let size = parts.clone().map(|p| 2 + p.len()).sum::<usize>();
    let mut bytes = Zeroizing::new(Vec::with_capacity(size + 2));
    if framed {
        assert!(size <= MAX_PAYLOAD);
        bytes.extend_from_slice(&(size as u16).to_be_bytes());
    }
    for part in parts {
        bytes.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}

pub(super) fn input(tag: &[u8], fields: &[&[u8]]) -> Frame {
    encode(
        [DOMAIN, tag].into_iter().chain(fields.iter().copied()),
        false,
    )
}

pub(super) fn send(tag: &[u8], role: Role, fields: &[&[u8]]) -> Frame {
    encode(
        [DOMAIN, tag, role.byte()]
            .into_iter()
            .chain(fields.iter().copied()),
        true,
    )
}

pub(super) fn claim(listing: &Listing) -> Frame {
    send(
        b"claim",
        Role::J,
        &[
            &[VERSION],
            &listing.number,
            &listing.id,
            &listing.expiry.to_be_bytes(),
            &listing.key,
        ],
    )
}

pub(super) enum Message<'a> {
    Reserved(&'a Id, &'a Id),
    Commit(&'a Digest),
    Share(&'a Share),
    Confirm(&'a Digest),
    Open(&'a Key, &'a Digest),
    Prove(&'a Sig),
    Approve(&'a Sig),
    Saved(&'a Id, &'a Digest, &'a Digest, &'a Sig),
}

fn field<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (size, rest) = cursor.split_first_chunk::<2>().ok_or(Error::Rejected)?;
    let (value, tail) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*size)))
        .ok_or(Error::Rejected)?;
    *cursor = tail;
    Ok(value)
}

fn fixed<'a, const N: usize>(cursor: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    field(cursor)?.try_into().map_err(|_| Error::Rejected)
}

pub(super) fn receive(mut frame: &[u8], sender: Role) -> Result<Message<'_>> {
    let mut body = field(&mut frame)?;
    if !frame.is_empty() || body.len() > MAX_PAYLOAD || field(&mut body)? != DOMAIN {
        return Err(Error::Rejected);
    }
    let tag = field(&mut body)?;
    if field(&mut body)? != sender.byte() {
        return Err(Error::Rejected);
    }
    let message = match tag {
        b"reserved" => Message::Reserved(fixed(&mut body)?, fixed(&mut body)?),
        b"commit" => Message::Commit(fixed(&mut body)?),
        b"share" => {
            let point: &Share = fixed(&mut body)?;
            if point[0] != 4 {
                return Err(Error::Rejected);
            }
            Message::Share(point)
        }
        b"confirm" => Message::Confirm(fixed(&mut body)?),
        b"open" => Message::Open(fixed(&mut body)?, fixed(&mut body)?),
        b"prove" => Message::Prove(fixed(&mut body)?),
        b"approve" => Message::Approve(fixed(&mut body)?),
        b"saved" => {
            let saved = Message::Saved(
                fixed(&mut body)?,
                fixed(&mut body)?,
                fixed(&mut body)?,
                fixed(&mut body)?,
            );
            // The route is present on the wire, but pairing saves no route.
            fixed::<0>(&mut body)?;
            saved
        }
        _ => return Err(Error::Rejected),
    };
    if !body.is_empty() {
        return Err(Error::Rejected);
    }
    Ok(message)
}
