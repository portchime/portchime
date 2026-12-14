//! Each session stream carries one fixed-width Open followed by an empty status.

use tokio::io::{AsyncRead, AsyncReadExt};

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
        let [op, a, b, c, d] = header;
        if op != OPEN[0] && u32::from_be_bytes([a, b, c, d]) <= 16 * 1024 {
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

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: Open = Open {
        service: *b"0123456789abcdef",
        grant: *b"fedcba9876543210",
    };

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
