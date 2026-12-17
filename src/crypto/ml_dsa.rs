//! ML-DSA (FIPS 204) in the parameter sets ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! A signing key is the 32-byte seed `ξ` of FIPS 204, the private key form of RFC 9964 (`priv`
//! of an `AKP` JWK). Signatures are made over the message itself ("pure" ML-DSA) with an empty
//! context string, as RFC 9964 requires for JOSE and COSE.

use std::{borrow::Cow, num::NonZeroUsize};

use ::ml_dsa::{
    common::getrandom::{self, SysRng},
    signature::rand_core::TryCryptoRng,
    EncodedVerifyingKey, Keypair, MlDsaParams, Seed, Signature, SigningKey, VerifyingKey,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{AlgoSignature, Algorithm, Error, SigningKey as SKey, VerifyingKey as VKey};

/// Length in bytes of an ML-DSA signing key: the seed `ξ` of FIPS 204, for every parameter set.
pub const ML_DSA_SEED_LENGTH: usize = 32;

/// Context string of FIPS 204. Empty in JOSE and COSE (RFC 9964, section 5).
const CONTEXT: &[u8] = &[];

// The keys are zeroized when dropped only with the `zeroize` feature of `ml-dsa`.
const _: fn() = || {
    fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<SigningKey<::ml_dsa::MlDsa44>>();
    zeroize_on_drop::<SigningKey<::ml_dsa::MlDsa65>>();
    zeroize_on_drop::<SigningKey<::ml_dsa::MlDsa87>>();
};

/// Returns a new random seed from the operating system. Callers that only store the key use this
/// instead of [`Algorithm::generate_signing_key`], which also expands the key.
pub(crate) fn generate_seed() -> Result<Zeroizing<Vec<u8>>, getrandom::Error> {
    generate_seed_with(&mut SysRng)
}

fn generate_seed_with<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
) -> Result<Zeroizing<Vec<u8>>, R::Error> {
    let mut seed = Zeroizing::new(vec![0u8; ML_DSA_SEED_LENGTH]);
    rng.try_fill_bytes(&mut seed)?;
    Ok(seed)
}

fn signing_key_from_seed<P: MlDsaParams>(raw: &[u8]) -> crate::Result<SigningKey<P>> {
    // The seed is borrowed, not copied. The key expansion of `ml-dsa` still leaves secrets
    // derived from it on the stack, and its signing does too.
    let seed = <&Seed>::try_from(raw).map_err(|_| Error::MlDsaSigningKeyLength(raw.len()))?;
    Ok(SigningKey::from_seed(seed))
}

fn verifying_key_from_slice<P: MlDsaParams>(raw: &[u8]) -> crate::Result<VerifyingKey<P>> {
    let encoded =
        <&EncodedVerifyingKey<P>>::try_from(raw).map_err(|_| Error::MlDsaVerifyingKeyLength {
            expected: size_of::<EncodedVerifyingKey<P>>(),
            actual: raw.len(),
        })?;
    Ok(VerifyingKey::decode(encoded))
}

fn signature_from_slice<P: MlDsaParams>(raw: &[u8], length: usize) -> crate::Result<Signature<P>> {
    if raw.len() != length {
        return Err(Error::MlDsaSignatureLength {
            expected: length,
            actual: raw.len(),
        });
    }
    Signature::try_from(raw).map_err(|_| Error::MlDsaMalformedSignature)
}

/// Hedged signing (FIPS 204, algorithm 2): every signature takes fresh randomness from the
/// operating system, so two signatures of one message differ.
fn try_sign<P: MlDsaParams>(
    signing_key: &SigningKey<P>,
    message: &[u8],
) -> crate::Result<Signature<P>> {
    try_sign_with(signing_key, message, &mut SysRng)
}

fn try_sign_with<P: MlDsaParams, R: TryCryptoRng + ?Sized>(
    signing_key: &SigningKey<P>,
    message: &[u8],
    rng: &mut R,
) -> crate::Result<Signature<P>> {
    // `ml-dsa` signs with randomness only through the expanded key, and `expanded_key` is its one
    // way to borrow that key. It is public but hidden from the documentation of `ml-dsa`.
    // `ExpandedSigningKey::from_seed` would expand the key again for every signature and hold the
    // copy on the stack.
    signing_key
        .expanded_key()
        .sign_randomized(message, CONTEXT, rng)
        .map_err(|_| Error::MlDsaSigningFailed)
}

macro_rules! ml_dsa_algorithm {
    ($Algorithm:ident, $Params:ty, $name:literal, $signature_length:literal) => {
        impl AlgoSignature for Signature<$Params> {
            const LENGTH: Option<NonZeroUsize> = NonZeroUsize::new($signature_length);

            fn try_from_slice(slice: &[u8]) -> crate::Result<Self> {
                signature_from_slice(slice, $signature_length)
            }

            fn as_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Owned(self.encode().to_vec())
            }
        }

        #[doc = concat!("`", $name, "` signing algorithm (FIPS 204).")]
        #[derive(Debug, Default)]
        pub struct $Algorithm;

        impl $Algorithm {
            /// Signs a message with a `SigningKey`. Signing is hedged: it takes fresh randomness
            /// from the operating system for every signature.
            ///
            /// Returns an error if that randomness is not available.
            pub fn try_sign(
                &self,
                signing_key: &SigningKey<$Params>,
                message: &[u8],
            ) -> crate::Result<Signature<$Params>> {
                try_sign(signing_key, message)
            }
        }

        impl Algorithm for $Algorithm {
            type SigningKey = SigningKey<$Params>;
            type VerifyingKey = VerifyingKey<$Params>;
            type Signature = Signature<$Params>;

            fn name(&self) -> Cow<'static, str> {
                Cow::Borrowed($name)
            }

            /// ML-DSA has no curve.
            fn curve(&self) -> Cow<'static, str> {
                Cow::Borrowed("")
            }

            /// Generates a new random signing key.
            ///
            /// # Panics
            ///
            /// Panics if the operating system gives no randomness.
            fn generate_signing_key(&self) -> Self::SigningKey {
                let seed = generate_seed().expect(concat!($name, " key generation failed"));
                signing_key_from_seed(&seed).expect("a generated seed has the length of a seed")
            }

            /// Signs a message with a `SigningKey`, like [`Self::try_sign`].
            ///
            /// # Panics
            ///
            /// Panics if the operating system gives no randomness.
            fn sign(&self, signing_key: &Self::SigningKey, message: &[u8]) -> Self::Signature {
                try_sign(signing_key, message).expect(concat!($name, " signing failed"))
            }

            fn verify_signature(
                &self,
                signature: &Self::Signature,
                verifying_key: &Self::VerifyingKey,
                message: &[u8],
            ) -> bool {
                verifying_key.verify_with_context(message, CONTEXT, signature)
            }
        }

        impl SKey<$Algorithm> for SigningKey<$Params> {
            /// Creates the key from its seed of [`ML_DSA_SEED_LENGTH`] bytes.
            fn from_slice(raw: &[u8]) -> crate::Result<Self> {
                signing_key_from_seed(raw)
            }

            fn to_verifying_key(&self) -> VerifyingKey<$Params> {
                Keypair::verifying_key(self)
            }

            /// Returns the seed of the key.
            fn as_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Borrowed(self.as_seed().as_slice())
            }
        }

        impl VKey<$Algorithm> for VerifyingKey<$Params> {
            /// Creates the key from its encoding of FIPS 204 (`pkEncode`), the `pub` of an `AKP`
            /// JWK.
            fn from_slice(raw: &[u8]) -> crate::Result<Self> {
                verifying_key_from_slice(raw)
            }

            fn as_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Owned(self.encode().to_vec())
            }
        }
    };
}

ml_dsa_algorithm!(MlDsa44, ::ml_dsa::MlDsa44, "ML-DSA-44", 2420);
ml_dsa_algorithm!(MlDsa65, ::ml_dsa::MlDsa65, "ML-DSA-65", 3309);
ml_dsa_algorithm!(MlDsa87, ::ml_dsa::MlDsa87, "ML-DSA-87", 4627);

#[cfg(test)]
mod tests {
    use std::fmt;

    use ::ml_dsa::signature::rand_core::TryRng;

    use super::*;

    #[derive(Debug)]
    struct NoRandomness;

    impl fmt::Display for NoRandomness {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("no randomness")
        }
    }

    impl std::error::Error for NoRandomness {}

    /// A source of randomness that fails.
    struct FailingRng;

    impl TryRng for FailingRng {
        type Error = NoRandomness;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(NoRandomness)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(NoRandomness)
        }

        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Err(NoRandomness)
        }
    }

    impl TryCryptoRng for FailingRng {}

    /// A source of "randomness" that gives one byte over and over.
    struct ConstantRng(u8);

    impl TryRng for ConstantRng {
        type Error = NoRandomness;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_ne_bytes([self.0; 4]))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_ne_bytes([self.0; 8]))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(self.0);
            Ok(())
        }
    }

    impl TryCryptoRng for ConstantRng {}

    #[test]
    fn a_seed_takes_all_its_bytes_from_the_source_of_randomness() {
        let seed = generate_seed_with(&mut ConstantRng(0xa5)).unwrap();
        assert_eq!(seed.as_slice(), [0xa5; ML_DSA_SEED_LENGTH]);
    }

    #[test]
    fn no_seed_without_randomness() {
        assert!(generate_seed_with(&mut FailingRng).is_err());
    }

    #[test]
    fn no_signature_without_randomness() {
        fn check<P: MlDsaParams>() {
            let signing_key = signing_key_from_seed::<P>(&[1; ML_DSA_SEED_LENGTH]).unwrap();
            let error = try_sign_with(&signing_key, b"message", &mut FailingRng).unwrap_err();
            assert!(matches!(error, Error::MlDsaSigningFailed));
        }

        check::<::ml_dsa::MlDsa44>();
        check::<::ml_dsa::MlDsa65>();
        check::<::ml_dsa::MlDsa87>();
    }

    #[test]
    fn a_signature_depends_on_the_randomness() {
        fn check<P: MlDsaParams>() {
            let signing_key = signing_key_from_seed::<P>(&[1; ML_DSA_SEED_LENGTH]).unwrap();
            let sign = |byte| {
                try_sign_with(&signing_key, b"message", &mut ConstantRng(byte))
                    .unwrap()
                    .encode()
            };

            assert_eq!(sign(1), sign(1));
            assert_ne!(sign(1), sign(2));

            // Randomness of all zeros is the deterministic variant of FIPS 204, which the hedged
            // signing with the operating system as source does not give.
            let deterministic = signing_key
                .expanded_key()
                .sign_deterministic(b"message", CONTEXT)
                .unwrap()
                .encode();
            assert_eq!(sign(0), deterministic);
            assert_ne!(
                try_sign(&signing_key, b"message").unwrap().encode(),
                deterministic
            );
        }

        check::<::ml_dsa::MlDsa44>();
        check::<::ml_dsa::MlDsa65>();
        check::<::ml_dsa::MlDsa87>();
    }
}
