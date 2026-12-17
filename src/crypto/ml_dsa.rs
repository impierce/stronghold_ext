//! ML-DSA (FIPS 204) in the parameter sets ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! A signing key is the 32-byte seed `ξ` of FIPS 204, the private key form of RFC 9964 (`priv`
//! of an `AKP` JWK). Signatures are made over the message itself ("pure" ML-DSA) with an empty
//! context string, as RFC 9964 requires for JOSE and COSE.

use std::{borrow::Cow, num::NonZeroUsize};

use ::ml_dsa::{
    common::getrandom::{self, SysRng},
    EncodedVerifyingKey, Generate, MlDsaParams, Seed, Signature, SigningKey, VerifyingKey,
};
use zeroize::Zeroizing;

use crate::{AlgoSignature, Algorithm, Error, SigningKey as SKey, VerifyingKey as VKey};

/// Length in bytes of an ML-DSA signing key: the seed `ξ` of FIPS 204, for every parameter set.
pub const ML_DSA_SEED_LENGTH: usize = 32;

/// Context string of FIPS 204. Empty in JOSE and COSE (RFC 9964, section 5).
const CONTEXT: &[u8] = &[];

/// Returns a new random seed. Callers that only store the key use this instead of
/// [`Algorithm::generate_signing_key`], which also expands the key.
pub(crate) fn generate_seed() -> Result<Zeroizing<Vec<u8>>, getrandom::Error> {
    let mut seed = Zeroizing::new(vec![0u8; ML_DSA_SEED_LENGTH]);
    getrandom::fill(&mut seed)?;
    Ok(seed)
}

fn signing_key_from_seed<P: MlDsaParams>(raw: &[u8]) -> crate::Result<SigningKey<P>> {
    // Borrow the seed where it is, so that no copy of it is left behind.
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
    signing_key
        .expanded_key()
        .sign_randomized(message, CONTEXT, &mut SysRng)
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

            fn generate_signing_key(&self) -> Self::SigningKey {
                Self::SigningKey::generate()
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
                self.expanded_key().verifying_key()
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
