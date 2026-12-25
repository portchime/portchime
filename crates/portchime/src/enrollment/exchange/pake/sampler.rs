use super::{Error, Result};
use rand_core::{Infallible, TryCryptoRng, TryRng};
use std::panic::{UnwindSafe, catch_unwind, resume_unwind};
use zeroize::Zeroizing;

pub(super) struct Draw(Option<Zeroizing<[u8; 32]>>);

struct SamplerChanged;

// Pakery 0.6.2 requires an infallible RNG. A changed request cannot be
// satisfied safely. Unwind only to the start boundary, without a panic hook.
fn reject_request() -> ! {
    resume_unwind(Box::new(SamplerChanged))
}

impl TryRng for Draw {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        reject_request()
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        reject_request()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Infallible> {
        match self.0.take() {
            Some(bytes) if dest.len() == bytes.len() => dest.copy_from_slice(bytes.as_ref()),
            _ => reject_request(),
        }
        Ok(())
    }
}

impl TryCryptoRng for Draw {}

pub(super) fn sample<T>(
    bytes: Zeroizing<[u8; 32]>,
    start: impl FnOnce(&mut Draw) -> Result<T> + UnwindSafe,
) -> Result<T> {
    // Validate before the infallible sampler can accept zero or need a redraw.
    p256::SecretKey::from_slice(bytes.as_ref()).map_err(|_| Error::Random)?;
    match catch_unwind(move || {
        let mut draw = Draw(Some(bytes));
        let result = start(&mut draw)?;
        if draw.0.is_some() {
            return Err(Error::Random);
        }
        Ok(result)
    }) {
        Ok(result) => result,
        Err(e) if e.is::<SamplerChanged>() => Err(Error::Random),
        Err(e) => resume_unwind(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampler_contract() {
        for invalid in [[0; 32], [255; 32]] {
            assert!(matches!(
                sample(Zeroizing::new(invalid), |_| panic!("invalid draw consumed")),
                Err::<(), _>(Error::Random)
            ));
        }

        for sizes in [vec![], vec![31], vec![64], vec![32, 32]] {
            let result = sample(Zeroizing::new([1; 32]), |rng| {
                for size in sizes {
                    rng.try_fill_bytes(&mut vec![0; size]).unwrap();
                }
                Ok(())
            });
            assert!(matches!(result, Err(Error::Random)));
        }
    }
}
