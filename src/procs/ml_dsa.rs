macro_rules! ml_dsa_procedures {
    ($module:ident, $Algorithm:ident, $Procs:ident, $name:literal) => {
        #[doc = concat!("Procedures for the [`", stringify!($Algorithm), "`](crate::", stringify!($Algorithm), ") algorithm.")]
        pub mod $module {
            use crate::{
                crypto::ml_dsa::generate_seed, ext_procs, generic_procedures, AlgoSignature,
                Algorithm, ProcedureExt, SigningKey, VerifyingKey, $Algorithm,
            };

            use engine::runtime::memories::buffer::Buffer;
            use iota_stronghold::procedures::{Procedure, ProcedureError, Runner};
            use iota_stronghold::{
                procedures::{
                    FatalProcedureError, GenerateSecret, ProcedureOutput, Products, UseSecret,
                },
                Location,
            };
            use serde::{Deserialize, Serialize};
            use stronghold_utils::GuardDebug;

            #[doc = concat!("The primary procedures for the [`", stringify!($Algorithm), "`] algorithm.")]
            #[derive(Clone, GuardDebug, Serialize, Deserialize)]
            pub enum $Procs {
                GenerateKey(GenerateKey),
                PublicKey(PublicKey),
                Sign(Sign),
                Verify(Verify),
            }

            #[doc = concat!("Returns the ", $name, " public key (`pkEncode` of FIPS 204) of an already existing private key in the vault.")]
            #[derive(Clone, GuardDebug, Serialize, Deserialize)]
            pub struct PublicKey {
                pub private_key: Location,
            }

            #[doc = concat!("Generates a random ", $name, " private key and stores it in the vault at the supplied [`Location`].")]
            ///
            /// The vault holds the 32-byte seed of the key. The seed does not record its parameter
            /// set: with the procedures of another parameter set it gives another key.
            #[derive(Clone, GuardDebug, Serialize, Deserialize)]
            pub struct GenerateKey {
                pub output: Location,
            }

            /// Signs a message using the indicated private key from the vault.
            ///
            /// Signing is hedged, so signing one message twice gives two signatures.
            #[derive(Clone, GuardDebug, Serialize, Deserialize)]
            pub struct Sign {
                pub msg: Vec<u8>,
                pub private_key: Location,
            }

            /// Verifies that a message was signed by the indicated private key in the vault.
            /// Derives the public key from the private key to perform this verification; the public
            /// key is discarded. Returns 1 if the signature is valid, 0 otherwise, also for a
            /// signature of another length or encoding.
            ///
            /// Note this verifies against a key *held in the vault*. To check a signature made by a
            #[doc = concat!("third party, use [`", stringify!($Algorithm), "::verify_signature`](crate::Algorithm::verify_signature) with their public key.")]
            #[derive(Clone, GuardDebug, Serialize, Deserialize)]
            pub struct Verify {
                pub msg: Vec<u8>,
                pub signature: Vec<u8>,
                pub private_key: Location,
            }

            generic_procedures!($Procs, UseSecret<1> => {PublicKey, Sign, Verify});
            ext_procs!($Procs, GenerateSecret => {GenerateKey});

            fn signing_key(
                guard: &[Buffer<u8>; 1],
            ) -> Result<<$Algorithm as Algorithm>::SigningKey, FatalProcedureError> {
                Ok(
                    <$Algorithm as Algorithm>::SigningKey::from_slice(&guard[0].borrow())
                        .map_err(|e| format!(concat!($name, ": failed to get signing key: {:?}"), e))?,
                )
            }

            impl UseSecret<1> for PublicKey {
                type Output = Vec<u8>;

                fn use_secret(
                    self,
                    guard: [Buffer<u8>; 1],
                ) -> Result<Self::Output, FatalProcedureError> {
                    let sk = signing_key(&guard)?;
                    Ok(sk.to_verifying_key().as_bytes().to_vec())
                }

                fn source(&self) -> [Location; 1] {
                    [self.private_key.clone()]
                }
            }

            impl UseSecret<1> for Sign {
                type Output = Vec<u8>;

                fn use_secret(
                    self,
                    guard: [Buffer<u8>; 1],
                ) -> Result<Self::Output, FatalProcedureError> {
                    let sk = signing_key(&guard)?;
                    let signature = $Algorithm
                        .try_sign(&sk, &self.msg)
                        .map_err(|e| format!(concat!($name, ": failed to sign: {:?}"), e))?;
                    Ok(signature.as_bytes().to_vec())
                }

                fn source(&self) -> [Location; 1] {
                    [self.private_key.clone()]
                }
            }

            impl UseSecret<1> for Verify {
                type Output = Vec<u8>;

                fn use_secret(
                    self,
                    guard: [Buffer<u8>; 1],
                ) -> Result<Self::Output, FatalProcedureError> {
                    let sk = signing_key(&guard)?;
                    let valid =
                        match <$Algorithm as Algorithm>::Signature::try_from_slice(&self.signature)
                        {
                            Ok(sig) => $Algorithm.verify_signature(
                                &sig,
                                &sk.to_verifying_key(),
                                &self.msg,
                            ),
                            Err(_) => false,
                        };
                    Ok(if valid { 1u8 } else { 0u8 }.to_be_bytes().to_vec())
                }

                fn source(&self) -> [Location; 1] {
                    [self.private_key.clone()]
                }
            }

            impl GenerateSecret for GenerateKey {
                type Output = ();

                fn generate(self) -> Result<Products<Self::Output>, FatalProcedureError> {
                    // The key is its seed, so the seed goes to the vault as it is generated, with
                    // no copy of it in a key struct.
                    let seed = generate_seed()
                        .map_err(|e| format!(concat!($name, ": failed to generate key: {:?}"), e))?;

                    Ok(Products {
                        secret: seed,
                        output: (),
                    })
                }

                fn target(&self) -> &Location {
                    &self.output
                }
            }

            impl ProcedureExt for $Procs {
                fn input(&self) -> Option<Location> {
                    match self {
                        Self::GenerateKey(_) => None,
                        Self::PublicKey(proc) => Some(proc.private_key.clone()),
                        Self::Sign(proc) => Some(proc.private_key.clone()),
                        Self::Verify(proc) => Some(proc.private_key.clone()),
                    }
                }

                fn output(&self) -> Option<Location> {
                    match self {
                        Self::GenerateKey(proc) => Some(proc.output.clone()),
                        Self::PublicKey(_) | Self::Sign(_) | Self::Verify(_) => None,
                    }
                }
            }

            impl Procedure for $Procs {
                type Output = ProcedureOutput;

                fn execute<R: Runner>(self, runner: &R) -> Result<Self::Output, ProcedureError> {
                    match self {
                        Self::GenerateKey(proc) => proc.execute(runner).map(Into::into),
                        Self::PublicKey(proc) => proc.execute(runner).map(Into::into),
                        Self::Sign(proc) => proc.execute(runner).map(Into::into),
                        Self::Verify(proc) => proc.execute(runner).map(Into::into),
                    }
                }
            }
        }
    };
}

ml_dsa_procedures!(ml_dsa_44, MlDsa44, MlDsa44Procs, "ML-DSA-44");
ml_dsa_procedures!(ml_dsa_65, MlDsa65, MlDsa65Procs, "ML-DSA-65");
ml_dsa_procedures!(ml_dsa_87, MlDsa87, MlDsa87Procs, "ML-DSA-87");
