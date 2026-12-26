//! Observe the fixed examples at Pakery's KDF and MAC boundaries. Neither
//! delegate changes the inputs, outputs, scalar sampler, or group.
use pakery_core::{
    PakeError,
    crypto::{Kdf, Mac},
};
use pakery_crypto::Spake2P256;
use pakery_spake2::Spake2Ciphersuite;
use std::{cell::RefCell, collections::BTreeMap};
use zeroize::Zeroizing;

type Fields = BTreeMap<&'static str, Zeroizing<Vec<u8>>>;

thread_local! {
    static FIELDS: RefCell<Option<Fields>> = const { RefCell::new(None) };
}

pub(super) fn capture(run: impl FnOnce()) -> Fields {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            FIELDS.set(None);
        }
    }

    assert!(disabled());
    let _clear = Clear;
    FIELDS.set(Some(Fields::new()));
    run();
    FIELDS.take().unwrap()
}

pub(super) fn disabled() -> bool {
    FIELDS.with_borrow(Option::is_none)
}

pub(super) fn record(name: &'static str, bytes: &[u8]) {
    FIELDS.with_borrow_mut(|capture| {
        if let Some(fields) = capture {
            let first = fields
                .entry(name)
                .or_insert_with(|| Zeroizing::new(bytes.to_vec()));
            assert!(first.as_slice() == bytes, "roles disagree on {name}");
        }
    });
}

pub(super) struct Suite;
type OriginalKdf = <Spake2P256 as Spake2Ciphersuite>::Kdf;
type OriginalMac = <Spake2P256 as Spake2Ciphersuite>::Mac;

impl Spake2Ciphersuite for Suite {
    type Group = <Spake2P256 as Spake2Ciphersuite>::Group;
    type Hash = <Spake2P256 as Spake2Ciphersuite>::Hash;
    type Kdf = Self;
    type Mac = Self;
    const NH: usize = Spake2P256::NH;
    const M_BYTES: &'static [u8] = Spake2P256::M_BYTES;
    const N_BYTES: &'static [u8] = Spake2P256::N_BYTES;
}

impl Kdf for Suite {
    const EXTRACT_SIZE: usize = OriginalKdf::EXTRACT_SIZE;

    fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
        record("Ka", ikm);
        OriginalKdf::extract(salt, ikm)
    }

    fn expand(prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, PakeError> {
        let keys = OriginalKdf::expand(prk, info, len)?;
        let (a, b) = keys.split_at(Self::NH / 2);
        record("KcA", a);
        record("KcB", b);
        Ok(keys)
    }
}

impl Mac for Suite {
    const OUTPUT_SIZE: usize = OriginalMac::OUTPUT_SIZE;

    fn mac(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, PakeError> {
        record("TT", msg);
        OriginalMac::mac(key, msg)
    }
}
