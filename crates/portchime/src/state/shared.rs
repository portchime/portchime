pub(crate) type Result<T> = std::result::Result<T, &'static str>;

#[cfg(feature = "network")]
pub(crate) const PEER_CONFLICT: &str =
    "pairing declined. A different key or name is already paired";
