use ed25519_compact::{KeyPair, Seed};
use zeroize::Zeroizing;

use super::Result;

const PURPOSE: &str = "com.portchime.host.ed25519.v1";
#[cfg(target_os = "macos")]
pub(super) const KEYCHAIN_DENIED: &str = "Keychain access denied for this build. If you trust it, retry host run with --allow-keychain-prompt";
const UNAVAILABLE: &str = "protected key store locked or unavailable. Unlock it and retry";
const MISSING: &str = "protected identity missing or invalid. Check the original key store before creating a new --profile directory";

fn public_key(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut seed = Seed::from_slice(bytes).map_err(|_| MISSING)?;
    let pair = KeyPair::try_from_seed(seed);
    seed.wipe_mut();
    Ok(*pair.map_err(|_| MISSING)?.pk)
}

pub(super) struct Identity {
    seed: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| "could not generate the profile identity")?;
        let public_key = public_key(seed.as_ref())?;
        Ok(Self { seed, public_key })
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let public_key = public_key(bytes)?;
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(bytes);
        Ok(Self { seed, public_key })
    }

    #[cfg(feature = "network")]
    pub fn transport_key(&self) -> Result<iroh::SecretKey> {
        let key = iroh::SecretKey::from_bytes(&self.seed);
        if key.public().as_bytes() != &self.public_key {
            return Err(MISSING);
        }
        Ok(key)
    }

    pub fn store(self, id: &str) -> Result<()> {
        platform::store(id, self.seed.as_ref())
    }
}

pub(super) use platform::load;
#[cfg(target_os = "macos")]
pub(super) use platform::load_with_prompt;

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use core_foundation::base::{CFTypeRef, TCFType};
    use security_framework::os::macos::keychain::SecKeychain;
    use std::os::unix::fs::MetadataExt;

    unsafe extern "C" {
        fn SecKeychainGetStatus(keychain: CFTypeRef, status: *mut u32) -> i32;
    }
    const UNLOCKED: u32 = 1;
    const READABLE: u32 = 2;
    const WRITABLE: u32 = 4;
    const ITEM_NOT_FOUND: i32 = -25300;
    const INTERACTION_NOT_ALLOWED: i32 = -25308;
    const AUTH_FAILED: i32 = -25293;
    const USER_CANCELED: i32 = -128;

    fn keychain(required: u32) -> Result<SecKeychain> {
        let keychain = match std::env::var_os("PORTCHIME_KEYCHAIN") {
            Some(path) => {
                let meta = std::fs::symlink_metadata(&path).map_err(|_| UNAVAILABLE)?;
                if !meta.is_file() || meta.uid() != nix::unistd::geteuid().as_raw() {
                    return Err(UNAVAILABLE);
                }
                SecKeychain::open(path)
            }
            None => SecKeychain::default(),
        }
        .map_err(|_| UNAVAILABLE)?;
        // SecKeychainOpen can return a handle to a nonexistent keychain. Adding
        // an item to that handle can write to the default keychain instead.
        let mut status = 0;
        // SAFETY: The retained keychain and writable UInt32 live through the call.
        let result = unsafe { SecKeychainGetStatus(keychain.as_CFTypeRef(), &mut status) };
        if result != 0 || status & required != required {
            return Err(UNAVAILABLE);
        }
        Ok(keychain)
    }

    pub(super) fn store(id: &str, seed: &[u8]) -> Result<()> {
        let _interaction = SecKeychain::disable_user_interaction().map_err(|_| UNAVAILABLE)?;
        keychain(UNLOCKED | READABLE | WRITABLE)?
            .add_generic_password(PURPOSE, id, seed)
            .map_err(|_| UNAVAILABLE)
    }

    pub(in crate::host) fn load(id: &str) -> Result<Identity> {
        let _interaction = SecKeychain::disable_user_interaction().map_err(|_| UNAVAILABLE)?;
        read(id, false)
    }

    pub(in crate::host) fn load_with_prompt(id: &str) -> Result<Identity> {
        read(id, true)
    }

    fn read(id: &str, prompt: bool) -> Result<Identity> {
        // An upgraded executable can need approval for the original item even
        // when the keychain is unlocked. Never change the item's access list.
        let (secret, _) = keychain(UNLOCKED | READABLE)?
            .find_generic_password(PURPOSE, id)
            .map_err(|err| match err.code() {
                ITEM_NOT_FOUND => MISSING,
                INTERACTION_NOT_ALLOWED | AUTH_FAILED if !prompt => KEYCHAIN_DENIED,
                INTERACTION_NOT_ALLOWED | AUTH_FAILED | USER_CANCELED => {
                    "Keychain access was not approved. Check permission for this build"
                }
                _ => UNAVAILABLE,
            })?;
        Identity::from_bytes(&secret)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use dbus_secret_service::{Collection, EncryptionType, SecretService};
    use std::collections::HashMap;

    fn service() -> Result<SecretService> {
        // Do not let a D-Bus address select a network connection or autolaunch.
        let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").map_err(|_| UNAVAILABLE)?;
        if !bus.split(';').all(|address| address.starts_with("unix:")) {
            return Err(UNAVAILABLE);
        }
        SecretService::connect_with_max_prompt_timeout(EncryptionType::Dh, 0)
            .map_err(|_| UNAVAILABLE)
    }

    fn collection(service: &SecretService) -> Result<Collection<'_>> {
        // A session-only collection loses the identity at logout.
        let collection = service.get_default_collection().map_err(|_| UNAVAILABLE)?;
        if collection.is_locked().map_err(|_| UNAVAILABLE)?
            || service
                .get_collection_by_alias("session")
                .is_ok_and(|c| c.path == collection.path)
        {
            return Err(UNAVAILABLE);
        }
        Ok(collection)
    }

    fn attributes(id: &str) -> HashMap<&str, &str> {
        HashMap::from([("application", PURPOSE), ("profile", id)])
    }

    pub(super) fn store(id: &str, seed: &[u8]) -> Result<()> {
        let service = service()?;
        collection(&service)?
            .create_item(
                "Portchime host",
                attributes(id),
                seed,
                false,
                "application/octet-stream",
            )
            .map_err(|_| UNAVAILABLE)?;
        Ok(())
    }

    pub(in crate::host) fn load(id: &str) -> Result<Identity> {
        let service = service()?;
        let collection = collection(&service)?;
        let items = collection
            .search_items(attributes(id))
            .map_err(|_| UNAVAILABLE)?;
        let [item] = items.as_slice() else {
            return Err(MISSING);
        };
        if item.is_locked().map_err(|_| UNAVAILABLE)? {
            return Err(UNAVAILABLE);
        }
        let secret = Zeroizing::new(item.get_secret().map_err(|_| UNAVAILABLE)?);
        Identity::from_bytes(&secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_8032_section_7_1_first_ed25519_key() {
        let seed = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        assert_eq!(
            public_key(&seed).unwrap(),
            [
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ]
        );
    }

    #[test]
    fn malformed_seeds_fail_without_a_replacement() {
        for bytes in [&[1u8; 31][..], &[0u8; 32], &[1u8; 33]] {
            assert_eq!(public_key(bytes), Err(MISSING));
        }
    }
}
