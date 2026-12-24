//! A session stream carries one request. Only a successful Open permits raw data.

use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_PAYLOAD: usize = 16 * 1024;
const OPEN: [u8; 5] = [2, 0, 0, 0, 32];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FrameError {
    Invalid,
    Unsupported,
    Interrupted,
}

impl From<std::io::Error> for FrameError {
    fn from(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::Invalid
        } else {
            Self::Interrupted
        }
    }
}

/// An opaque selector. Neither ID identifies a network address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Open {
    pub service: [u8; 16],
    pub grant: [u8; 16],
}

impl Open {
    pub(crate) fn encode(self) -> [u8; 37] {
        let mut bytes = [0; 37];
        bytes[..5].copy_from_slice(&OPEN);
        bytes[5..21].copy_from_slice(&self.service);
        bytes[21..].copy_from_slice(&self.grant);
        bytes
    }

    pub(crate) async fn read(mut input: impl AsyncRead + Unpin) -> Result<Self, FrameError> {
        let mut header = [0; 5];
        input.read_exact(&mut header).await?;
        Self::body(header, input).await
    }

    async fn body(header: [u8; 5], mut input: impl AsyncRead + Unpin) -> Result<Self, FrameError> {
        let [op, a, b, c, d] = header;
        if op != OPEN[0] && u32::from_be_bytes([a, b, c, d]) as usize <= MAX_PAYLOAD {
            // A newer peer may try an optional operation. Close just its stream.
            return Err(FrameError::Unsupported);
        }
        // Open has no variable fields. Even a length below the control frame
        // limit would be invalid if it allowed a third field.
        if header != OPEN {
            return Err(FrameError::Invalid);
        }
        let mut service = [0; 16];
        let mut grant = [0; 16];
        input.read_exact(&mut service).await?;
        input.read_exact(&mut grant).await?;
        Ok(Self { service, grant })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Status {
    Ok = 0,
    Denied = 1,
    Invalid = 2,
    Unavailable = 3,
    Busy = 4,
}

impl Status {
    pub(crate) fn encode(self) -> [u8; 5] {
        [self as u8, 0, 0, 0, 0]
    }

    pub(crate) async fn read(mut input: impl AsyncRead + Unpin) -> Result<Self, FrameError> {
        let mut header = [0; 5];
        input.read_exact(&mut header).await?;
        Self::decode(header)
    }

    fn decode(header: [u8; 5]) -> Result<Self, FrameError> {
        match header {
            [0, 0, 0, 0, 0] => Ok(Self::Ok),
            [1, 0, 0, 0, 0] => Ok(Self::Denied),
            [2, 0, 0, 0, 0] => Ok(Self::Invalid),
            [3, 0, 0, 0, 0] => Ok(Self::Unavailable),
            [4, 0, 0, 0, 0] => Ok(Self::Busy),
            _ => Err(FrameError::Invalid),
        }
    }
}

#[cfg(feature = "desktop")]
pub(crate) use desktop::Request;
#[cfg(any(feature = "desktop", all(test, feature = "client")))]
pub(crate) use desktop::page;
#[cfg(any(feature = "desktop", feature = "client"))]
pub(crate) use desktop::{FULL, ListReply, UNPAIRED, list};

#[cfg(any(feature = "desktop", feature = "client"))]
mod desktop {
    use super::*;

    // Codes for closing a session. A client stops for good after UNPAIRED and
    // tries again after any other. The forward's session budget uses 2.
    pub(crate) const UNPAIRED: u32 = 3;
    pub(crate) const FULL: u32 = 4;

    #[cfg(feature = "desktop")]
    pub(crate) enum Request {
        List(Option<[u8; 16]>),
        Open(Open),
    }

    async fn require_fin(mut input: impl AsyncRead + Unpin) -> Result<(), FrameError> {
        if input.read(&mut [0]).await? != 0 {
            return Err(FrameError::Invalid);
        }
        Ok(())
    }

    #[cfg(feature = "desktop")]
    impl Request {
        pub(crate) async fn read(mut input: impl AsyncRead + Unpin) -> Result<Self, FrameError> {
            let mut header = [0; 5];
            input.read_exact(&mut header).await?;
            let after = match header {
                [1, 0, 0, 0, 0] => None,
                [1, 0, 0, 0, 16] => {
                    let mut id = [0; 16];
                    input.read_exact(&mut id).await?;
                    Some(id)
                }
                [1, ..] => return Err(FrameError::Invalid),
                _ => return Open::body(header, input).await.map(Self::Open),
            };
            require_fin(input).await?;
            Ok(Self::List(after))
        }
    }

    pub(crate) fn list(after: Option<[u8; 16]>) -> Vec<u8> {
        if let Some(id) = after {
            let mut request = vec![1, 0, 0, 0, 16];
            request.extend(id);
            request
        } else {
            vec![1, 0, 0, 0, 0]
        }
    }

    // The query returns more rows than can fit even at the minimum entry size.
    // A continuation always starts after the last service actually advertised.
    #[cfg(any(feature = "desktop", test))]
    pub(crate) fn page(entries: &[(Open, String)]) -> Vec<u8> {
        let mut reply = vec![0; 7];
        let mut count = 0_u16;
        for (selector, name) in entries {
            if name.len() > 255 || !crate::valid_service_name(name) {
                return Status::Invalid.encode().to_vec();
            }
            if reply.len() + 34 + name.len() + 1 > 5 + MAX_PAYLOAD {
                break;
            }
            reply.extend(selector.service);
            reply.extend(selector.grant);
            reply.extend((name.len() as u16).to_be_bytes());
            reply.extend(name.as_bytes());
            count += 1;
        }
        reply.push(u8::from(usize::from(count) < entries.len()));
        let length = (reply.len() - 5) as u32;
        reply[1..5].copy_from_slice(&length.to_be_bytes());
        reply[5..7].copy_from_slice(&count.to_be_bytes());
        reply
    }

    pub(crate) enum ListReply {
        Entries(Vec<(Open, String)>, bool),
        Refused(Status),
    }

    fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], FrameError> {
        let (value, rest) = bytes.split_first_chunk().ok_or(FrameError::Invalid)?;
        *bytes = rest;
        Ok(*value)
    }

    impl ListReply {
        pub(crate) async fn read(mut input: impl AsyncRead + Unpin) -> Result<Self, FrameError> {
            let mut header = [0; 5];
            input.read_exact(&mut header).await?;
            let [status, a, b, c, d] = header;
            if status != 0 {
                let status = Status::decode(header)?;
                require_fin(input).await?;
                return Ok(Self::Refused(status));
            }
            let size = u32::from_be_bytes([a, b, c, d]) as usize;
            if !(3..=MAX_PAYLOAD).contains(&size) {
                return Err(FrameError::Invalid);
            }
            let mut payload = vec![0; size];
            input.read_exact(&mut payload).await?;
            require_fin(input).await?;
            let mut bytes = payload.as_slice();
            let count = u16::from_be_bytes(take(&mut bytes)?);
            let mut entries = Vec::new();
            for _ in 0..count {
                let service = take(&mut bytes)?;
                let grant = take(&mut bytes)?;
                let n = u16::from_be_bytes(take(&mut bytes)?) as usize;
                let (name, rest) = bytes.split_at_checked(n).ok_or(FrameError::Invalid)?;
                bytes = rest;
                let name = std::str::from_utf8(name).map_err(|_| FrameError::Invalid)?;
                if n > 255 || !crate::valid_service_name(name) {
                    return Err(FrameError::Invalid);
                }
                entries.push((Open { service, grant }, name.to_owned()));
            }
            match bytes {
                [0] => Ok(Self::Entries(entries, false)),
                [1] if count > 0 => Ok(Self::Entries(entries, true)),
                _ => Err(FrameError::Invalid),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: Open = Open {
        service: *b"0123456789abcdef",
        grant: *b"fedcba9876543210",
    };

    #[cfg(feature = "desktop")]
    #[tokio::test]
    async fn only_list_requires_a_finished_request() {
        for after in [None, Some(REQUEST.service)] {
            let mut request = list(after);
            for split in 0..=request.len() {
                let input = request[..split].chain(&request[split..]);
                assert!(matches!(Request::read(input).await, Ok(Request::List(id)) if id == after));
                if split < request.len() {
                    assert!(Request::read(&request[..split]).await.is_err());
                }
            }
            request.push(42);
            assert!(Request::read(&request[..]).await.is_err());
        }
        for size in [1_u32, 15, 17, 16_384, u32::MAX] {
            let mut header = [1; 5];
            header[1..].copy_from_slice(&size.to_be_bytes());
            assert!(matches!(
                Request::read(&header[..]).await,
                Err(FrameError::Invalid)
            ));
        }
        let mut input = REQUEST.encode().to_vec();
        input.push(42);
        let mut input = input.as_slice();
        assert!(
            matches!(Request::read(&mut input).await, Ok(Request::Open(open)) if open == REQUEST)
        );
        assert_eq!(input, [42]);
    }

    #[cfg(feature = "desktop")]
    #[tokio::test]
    async fn list_rejects_bad_lengths_names_flags_and_trailing_bytes() {
        assert_eq!(page(&[]), [0, 0, 0, 0, 3, 0, 0, 0]);
        let valid = page(&[(REQUEST, "x".to_owned())]);
        assert_eq!(&valid[..7], [0, 0, 0, 0, 38, 0, 1]);
        for split in 0..valid.len() {
            let input = valid[..split].chain(&valid[split..]);
            assert!(
                matches!(ListReply::read(input).await, Ok(ListReply::Entries(items, false)) if items == [(REQUEST, "x".into())])
            );
            assert!(ListReply::read(&valid[..split]).await.is_err());
        }
        let mut invalid = vec![
            vec![0, 0, 0, 0, 3, 0, 0, 1],
            vec![0, 0, 0, 64, 1],
            vec![0, 255, 255, 255, 255],
            vec![1, 0, 0, 0, 1, 0],
            vec![1, 0, 0, 0, 0, 0],
            vec![5, 0, 0, 0, 0],
        ];
        for (index, byte) in [(6, 2), (40, 0), (40, 2), (41, 27), (41, 255), (42, 2)] {
            let mut reply = valid.clone();
            reply[index] = byte;
            invalid.push(reply);
        }
        let mut extra = valid.clone();
        extra.push(0);
        invalid.push(extra);
        let mut oversized = valid;
        oversized[1..5].copy_from_slice(&293_u32.to_be_bytes());
        oversized[39..41].copy_from_slice(&256_u16.to_be_bytes());
        oversized.splice(41..42, [b'x'; 256]);
        invalid.push(oversized);
        for reply in invalid {
            assert!(ListReply::read(&reply[..]).await.is_err());
        }
    }

    #[tokio::test]
    async fn every_split_preserves_the_first_raw_byte() {
        let bytes = b"\x02\0\0\0\x200123456789abcdeffedcba9876543210!";
        assert_eq!(REQUEST.encode(), bytes[..37]);
        for split in 0..=37 {
            let mut input = bytes[..split].chain(&bytes[split..]);
            assert!(Open::read(&mut input).await.unwrap() == REQUEST);
            assert_eq!(input.read_u8().await.unwrap(), b'!');
            if split < 37 {
                assert!(Open::read(&bytes[..split]).await.is_err());
            }
        }
        for (code, status) in [
            Status::Ok,
            Status::Denied,
            Status::Invalid,
            Status::Unavailable,
            Status::Busy,
        ]
        .into_iter()
        .enumerate()
        {
            let bytes = [code as u8, 0, 0, 0, 0, 42];
            assert_eq!(status.encode(), bytes[..5]);
            for split in 0..=5 {
                let mut input = bytes[..split].chain(&bytes[split..]);
                assert_eq!(Status::read(&mut input).await, Ok(status));
                assert_eq!(input.read_u8().await.unwrap(), 42);
                if split < 5 {
                    assert!(Status::read(&bytes[..split]).await.is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn rejects_every_single_byte_header_mutation() {
        let mut frame = REQUEST.encode();
        for index in 0..5 {
            for byte in 0..=255 {
                frame[index] = byte;
                assert_eq!(Open::read(&frame[..]).await.is_ok(), frame[..5] == OPEN);
                let mut reply = [0; 5];
                reply[index] = byte;
                assert_eq!(
                    Status::read(&reply[..]).await.is_ok(),
                    byte == 0 || (index == 0 && byte <= 4)
                );
            }
            frame[index] = OPEN[index];
        }
    }
}
