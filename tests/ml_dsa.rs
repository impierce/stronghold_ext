#[cfg(feature = "ml-dsa")]
mod ml_dsa_test {
    use iota_stronghold::{Client, Location, Stronghold};
    use stronghold_ext::{
        execute_procedure_chained_ext, execute_procedure_ext, AlgoSignature, Algorithm, Error,
        MlDsa44, MlDsa65, MlDsa87, ProcedureExt, SigningKey, VerifyingKey, ML_DSA_SEED_LENGTH,
    };
    use zeroize::Zeroizing;

    struct KeyGenVector {
        parameter_set: &'static str,
        tc_id: u32,
        seed: &'static str,
        public_key: &'static str,
    }

    struct SigVerGroup {
        parameter_set: &'static str,
        public_key: &'static str,
        tests: &'static [SigVerTest],
    }

    struct SigVerTest {
        tc_id: u32,
        comment: &'static str,
        msg: &'static str,
        signature: &'static str,
        valid: bool,
    }

    struct InteropVector {
        parameter_set: &'static str,
        seed: &'static str,
        public_key: &'static str,
        msg: &'static str,
        signature: &'static str,
    }

    const ACVP_KEY_GENERATION: &[KeyGenVector] = &include!("fixtures/ml_dsa_acvp_keygen.rs");
    const WYCHEPROOF: &[SigVerGroup] = &include!("fixtures/ml_dsa_wycheproof.rs");
    const OPENSSL: &[InteropVector] = &include!("fixtures/ml_dsa_openssl.rs");

    /// A seed that is the same for every parameter set.
    const SEED: [u8; ML_DSA_SEED_LENGTH] = [0x5a; ML_DSA_SEED_LENGTH];

    fn paths(location: Option<Location>) -> Option<(Vec<u8>, Vec<u8>)> {
        location.map(|location| {
            (
                location.vault_path().to_vec(),
                location.record_path().to_vec(),
            )
        })
    }

    fn client(name: &[u8]) -> Client {
        Stronghold::default().create_client(name).unwrap()
    }

    macro_rules! parameter_set_tests {
        (
            $module:ident,
            $Algorithm:ident,
            $Procs:ident,
            $name:literal,
            $public_key_length:literal,
            $signature_length:literal
        ) => {
            mod $module {
                use super::*;
                use stronghold_ext::procs::$module::{GenerateKey, PublicKey, Sign, Verify, $Procs};

                type SKey = <$Algorithm as Algorithm>::SigningKey;
                type VKey = <$Algorithm as Algorithm>::VerifyingKey;
                type Signature = <$Algorithm as Algorithm>::Signature;

                fn location(record: &[u8]) -> Location {
                    Location::generic($name.as_bytes().to_vec(), record.to_vec())
                }

                fn public_key_of(client: &Client, private_key: &Location) -> Vec<u8> {
                    execute_procedure_ext(
                        client,
                        $Procs::PublicKey(PublicKey {
                            private_key: private_key.clone(),
                        }),
                    )
                    .unwrap()
                    .into()
                }

                fn sign(client: &Client, private_key: &Location, msg: &[u8]) -> Vec<u8> {
                    execute_procedure_ext(
                        client,
                        $Procs::Sign(Sign {
                            msg: msg.to_vec(),
                            private_key: private_key.clone(),
                        }),
                    )
                    .unwrap()
                    .into()
                }

                fn verify(
                    client: &Client,
                    private_key: &Location,
                    msg: &[u8],
                    signature: &[u8],
                ) -> Vec<u8> {
                    execute_procedure_ext(
                        client,
                        $Procs::Verify(Verify {
                            msg: msg.to_vec(),
                            signature: signature.to_vec(),
                            private_key: private_key.clone(),
                        }),
                    )
                    .unwrap()
                    .into()
                }

                #[test]
                fn names_the_algorithm_of_rfc_9964() {
                    assert_eq!($Algorithm.name(), $name);
                    assert_eq!($Algorithm.curve(), "");
                    assert_eq!(Signature::LENGTH.unwrap().get(), $signature_length);
                }

                #[test]
                fn round_trip_and_tampering() {
                    let signing_key = $Algorithm.generate_signing_key();
                    let seed = signing_key.as_bytes();
                    assert_eq!(seed.len(), ML_DSA_SEED_LENGTH);

                    let imported_signing_key = SKey::from_slice(&seed).unwrap();
                    let verifying_key = imported_signing_key.to_verifying_key();
                    let encoded_public_key = verifying_key.as_bytes();
                    assert_eq!(encoded_public_key.len(), $public_key_length);
                    assert_eq!(
                        signing_key.to_verifying_key().as_bytes(),
                        encoded_public_key
                    );
                    let imported_verifying_key = VKey::from_slice(&encoded_public_key).unwrap();

                    let long_message = vec![0xa5u8; 10_000];
                    for message in [b"".as_slice(), b"ML-DSA test message", &long_message] {
                        let signature = $Algorithm.sign(&imported_signing_key, message);
                        let encoded = signature.as_bytes();
                        assert_eq!(encoded.len(), $signature_length);
                        let imported = Signature::try_from_slice(&encoded).unwrap();
                        assert_eq!(imported.as_bytes(), encoded);

                        assert!($Algorithm.verify_signature(
                            &imported,
                            &imported_verifying_key,
                            message
                        ));
                        assert!(!$Algorithm.verify_signature(
                            &imported,
                            &imported_verifying_key,
                            b"tampered message"
                        ));
                    }
                }

                #[test]
                fn a_signature_does_not_verify_with_another_key() {
                    let signing_key = $Algorithm.generate_signing_key();
                    let other_key = $Algorithm.generate_signing_key();
                    assert_ne!(signing_key.as_bytes(), other_key.as_bytes());

                    let signature = $Algorithm.sign(&signing_key, b"message");
                    assert!(!$Algorithm.verify_signature(
                        &signature,
                        &other_key.to_verifying_key(),
                        b"message"
                    ));
                }

                #[test]
                fn a_signature_with_one_bit_changed_does_not_verify() {
                    let signing_key = SKey::from_slice(&SEED).unwrap();
                    let verifying_key = signing_key.to_verifying_key();
                    let signature = $Algorithm.sign(&signing_key, b"message").as_bytes().to_vec();

                    // One bit in the challenge, in the response and in the hints.
                    for position in [0, $signature_length / 2, $signature_length - 1] {
                        let mut changed = signature.clone();
                        changed[position] ^= 0x01;
                        let valid = match Signature::try_from_slice(&changed) {
                            Ok(parsed) => {
                                $Algorithm.verify_signature(&parsed, &verifying_key, b"message")
                            }
                            Err(_) => false,
                        };
                        assert!(!valid, "bit flip at byte {position} was accepted");
                    }
                }

                #[test]
                fn signing_is_hedged() {
                    let signing_key = SKey::from_slice(&SEED).unwrap();
                    let verifying_key = signing_key.to_verifying_key();

                    // Each way to sign on its own, so that neither can be the deterministic one.
                    let signatures = [
                        $Algorithm.sign(&signing_key, b"message"),
                        $Algorithm.sign(&signing_key, b"message"),
                        $Algorithm.try_sign(&signing_key, b"message").unwrap(),
                        $Algorithm.try_sign(&signing_key, b"message").unwrap(),
                    ];

                    for (index, signature) in signatures.iter().enumerate() {
                        assert!($Algorithm.verify_signature(signature, &verifying_key, b"message"));
                        for other in &signatures[index + 1..] {
                            assert_ne!(signature.as_bytes(), other.as_bytes());
                        }
                    }
                }

                #[test]
                fn a_signing_key_is_a_seed_of_32_bytes() {
                    for length in [0, 1, 31, 33, 64, 2560] {
                        let error = SKey::from_slice(&vec![7u8; length]).unwrap_err();
                        assert!(
                            matches!(error, Error::MlDsaSigningKeyLength(actual) if actual == length),
                            "{length}: {error}"
                        );
                    }
                    assert!(SKey::from_slice(&[0u8; ML_DSA_SEED_LENGTH]).is_ok());
                    assert!(SKey::from_slice(&[0xffu8; ML_DSA_SEED_LENGTH]).is_ok());
                }

                #[test]
                fn a_verifying_key_of_another_length_is_refused() {
                    let encoded = SKey::from_slice(&SEED)
                        .unwrap()
                        .to_verifying_key()
                        .as_bytes()
                        .to_vec();

                    let mut long = encoded.clone();
                    long.push(0);
                    for raw in [&[][..], &encoded[..$public_key_length - 1], &long] {
                        let error = VKey::from_slice(raw).unwrap_err();
                        assert!(
                            matches!(
                                error,
                                Error::MlDsaVerifyingKeyLength { expected: $public_key_length, actual }
                                    if actual == raw.len()
                            ),
                            "{}: {error}",
                            raw.len()
                        );
                    }
                }

                #[test]
                fn a_signature_of_another_length_is_refused() {
                    let signing_key = SKey::from_slice(&SEED).unwrap();
                    let encoded = $Algorithm.sign(&signing_key, b"message").as_bytes().to_vec();

                    let mut long = encoded.clone();
                    long.push(0);
                    for raw in [&[][..], &encoded[..$signature_length - 1], &long] {
                        let error = Signature::try_from_slice(raw).unwrap_err();
                        assert!(
                            matches!(
                                error,
                                Error::MlDsaSignatureLength { expected: $signature_length, actual }
                                    if actual == raw.len()
                            ),
                            "{}: {error}",
                            raw.len()
                        );
                    }
                }

                #[test]
                fn a_signature_with_hints_out_of_order_is_refused() {
                    // The hints end the signature: ω bytes with the positions of the hints of each
                    // of the k polynomials, ascending, then k bytes with the running number of
                    // hints. Two positions in descending order are no encoding (FIPS 204,
                    // algorithm 21), although they name the same hints.
                    let (k, omega): (usize, usize) = match $name {
                        "ML-DSA-44" => (4, 80),
                        "ML-DSA-65" => (6, 55),
                        _ => (8, 75),
                    };
                    let signing_key = SKey::from_slice(&SEED).unwrap();
                    let mut raw = $Algorithm.sign(&signing_key, b"message").as_bytes().to_vec();
                    let hints = $signature_length - omega - k;

                    raw[hints..].fill(0);
                    raw[hints] = 3;
                    raw[hints + 1] = 9;
                    raw[hints + omega..].fill(2);
                    assert!(Signature::try_from_slice(&raw).is_ok());

                    raw[hints] = 9;
                    raw[hints + 1] = 3;
                    let error = Signature::try_from_slice(&raw).unwrap_err();
                    assert!(matches!(error, Error::MlDsaMalformedSignature), "{error}");
                }

                #[test]
                fn generates_the_public_keys_of_nist_acvp() {
                    let vectors: Vec<_> = ACVP_KEY_GENERATION
                        .iter()
                        .filter(|vector| vector.parameter_set == $name)
                        .collect();
                    assert_eq!(vectors.len(), 2);

                    for vector in vectors {
                        let signing_key =
                            SKey::from_slice(&hex::decode(vector.seed).unwrap()).unwrap();
                        assert_eq!(
                            hex::encode(signing_key.to_verifying_key().as_bytes()),
                            vector.public_key,
                            "ACVP key generation test {}",
                            vector.tc_id
                        );
                    }
                }

                #[test]
                fn verifies_wycheproof_vectors() {
                    let (mut valid, mut invalid) = (0, 0);

                    for group in WYCHEPROOF.iter().filter(|group| group.parameter_set == $name) {
                        let verifying_key =
                            VKey::from_slice(&hex::decode(group.public_key).unwrap());

                        for test in group.tests {
                            let message = hex::decode(test.msg).unwrap();
                            let signature =
                                Signature::try_from_slice(&hex::decode(test.signature).unwrap());
                            let verified = match (&verifying_key, &signature) {
                                (Ok(verifying_key), Ok(signature)) => {
                                    $Algorithm.verify_signature(signature, verifying_key, &message)
                                }
                                _ => false,
                            };

                            assert_eq!(
                                verified, test.valid,
                                "Wycheproof test {} ({})",
                                test.tc_id, test.comment
                            );
                            if test.valid {
                                valid += 1;
                            } else {
                                invalid += 1;
                            }
                        }
                    }

                    assert!(valid >= 1, "{valid} valid vectors");
                    assert!(invalid >= 7, "{invalid} invalid vectors");
                }

                #[test]
                fn verifies_a_signature_of_openssl() {
                    let vectors: Vec<_> = OPENSSL
                        .iter()
                        .filter(|vector| vector.parameter_set == $name)
                        .collect();
                    assert_eq!(vectors.len(), 1);
                    let vector = vectors[0];

                    let signing_key =
                        SKey::from_slice(&hex::decode(vector.seed).unwrap()).unwrap();
                    assert_eq!(
                        hex::encode(signing_key.to_verifying_key().as_bytes()),
                        vector.public_key
                    );

                    let verifying_key =
                        VKey::from_slice(&hex::decode(vector.public_key).unwrap()).unwrap();
                    let signature =
                        Signature::try_from_slice(&hex::decode(vector.signature).unwrap())
                            .unwrap();
                    let message = hex::decode(vector.msg).unwrap();

                    assert!($Algorithm.verify_signature(&signature, &verifying_key, &message));
                    assert!(!$Algorithm.verify_signature(&signature, &verifying_key, b"other"));
                }

                #[test]
                fn procedures() {
                    let client = client(concat!($name, " procedures").as_bytes());
                    let private_key = location(b"private");
                    let message = b"procedure message";

                    execute_procedure_ext(
                        &client,
                        $Procs::GenerateKey(GenerateKey {
                            output: private_key.clone(),
                        }),
                    )
                    .unwrap();

                    let results = execute_procedure_chained_ext(
                        &client,
                        vec![
                            $Procs::PublicKey(PublicKey {
                                private_key: private_key.clone(),
                            }),
                            $Procs::Sign(Sign {
                                msg: message.to_vec(),
                                private_key: private_key.clone(),
                            }),
                        ],
                    )
                    .unwrap();

                    let public_key: Vec<u8> = results[0].clone().into();
                    let signature: Vec<u8> = results[1].clone().into();
                    assert_eq!(public_key.len(), $public_key_length);
                    assert_eq!(signature.len(), $signature_length);

                    // The signature of the vault verifies outside it, with the public key alone.
                    let imported = VKey::from_slice(&public_key).unwrap();
                    let parsed = Signature::try_from_slice(&signature).unwrap();
                    assert!($Algorithm.verify_signature(&parsed, &imported, message));

                    assert_eq!(verify(&client, &private_key, message, &signature), vec![1]);
                    assert_eq!(
                        verify(&client, &private_key, b"tampered message", &signature),
                        vec![0]
                    );

                    // The same key signs again, with another signature.
                    let second = sign(&client, &private_key, message);
                    assert_ne!(second, signature);
                    assert_eq!(verify(&client, &private_key, message, &second), vec![1]);
                    assert_eq!(public_key_of(&client, &private_key), public_key);
                }

                #[test]
                fn the_verify_procedure_answers_0_for_any_other_signature() {
                    let client = client(concat!($name, " verify").as_bytes());
                    let private_key = location(b"private");
                    let other_key = location(b"other");
                    for output in [&private_key, &other_key] {
                        execute_procedure_ext(
                            &client,
                            $Procs::GenerateKey(GenerateKey {
                                output: output.clone(),
                            }),
                        )
                        .unwrap();
                    }
                    assert_ne!(
                        public_key_of(&client, &private_key),
                        public_key_of(&client, &other_key)
                    );

                    let message = b"message";
                    let signature = sign(&client, &private_key, message);
                    assert_eq!(verify(&client, &private_key, message, &signature), vec![1]);

                    // A signature of another key in the vault.
                    assert_eq!(verify(&client, &other_key, message, &signature), vec![0]);

                    // Another length, no bytes at all, and a changed bit.
                    let mut long = signature.clone();
                    long.push(0);
                    let mut changed = signature.clone();
                    changed[0] ^= 0x80;
                    for other in [&signature[..$signature_length - 1], &long, &[], &changed] {
                        assert_eq!(
                            verify(&client, &private_key, message, other),
                            vec![0],
                            "signature of {} bytes",
                            other.len()
                        );
                    }
                }

                #[test]
                fn procedures_use_a_seed_in_the_vault() {
                    let vector = ACVP_KEY_GENERATION
                        .iter()
                        .find(|vector| vector.parameter_set == $name)
                        .unwrap();
                    let client = client(concat!($name, " seed").as_bytes());
                    let private_key = location(b"imported");
                    client
                        .vault(private_key.vault_path())
                        .write_secret(
                            private_key.clone(),
                            Zeroizing::new(hex::decode(vector.seed).unwrap()),
                        )
                        .unwrap();

                    let public_key = public_key_of(&client, &private_key);
                    assert_eq!(hex::encode(&public_key), vector.public_key);

                    let signature = sign(&client, &private_key, b"message");
                    let parsed = Signature::try_from_slice(&signature).unwrap();
                    let verifying_key = VKey::from_slice(&public_key).unwrap();
                    assert!($Algorithm.verify_signature(&parsed, &verifying_key, b"message"));
                }

                #[test]
                fn procedures_refuse_a_secret_that_is_no_seed() {
                    let client = client(concat!($name, " no seed").as_bytes());

                    for length in [31usize, 33, 64] {
                        let private_key = location(format!("secret of {length}").as_bytes());
                        client
                            .vault(private_key.vault_path())
                            .write_secret(private_key.clone(), Zeroizing::new(vec![1u8; length]))
                            .unwrap();

                        let procedures = [
                            $Procs::PublicKey(PublicKey {
                                private_key: private_key.clone(),
                            }),
                            $Procs::Sign(Sign {
                                msg: b"message".to_vec(),
                                private_key: private_key.clone(),
                            }),
                            $Procs::Verify(Verify {
                                msg: b"message".to_vec(),
                                signature: vec![0u8; $signature_length],
                                private_key: private_key.clone(),
                            }),
                        ];
                        for procedure in procedures {
                            let error = execute_procedure_ext(&client, procedure).unwrap_err();
                            let text = format!("{error:?}");
                            assert!(
                                text.contains(concat!($name, ": failed to get signing key")),
                                "{text}"
                            );
                            assert!(text.contains(&length.to_string()), "{text}");
                        }
                    }
                }

                #[test]
                fn the_verify_procedure_answers_0_for_a_malformed_signature() {
                    let client = client(concat!($name, " malformed").as_bytes());
                    let private_key = location(b"private");
                    execute_procedure_ext(
                        &client,
                        $Procs::GenerateKey(GenerateKey {
                            output: private_key.clone(),
                        }),
                    )
                    .unwrap();

                    // Of the right length, but with the positions of two hints descending.
                    let (k, omega): (usize, usize) = match $name {
                        "ML-DSA-44" => (4, 80),
                        "ML-DSA-65" => (6, 55),
                        _ => (8, 75),
                    };
                    let mut signature = sign(&client, &private_key, b"message");
                    let hints = $signature_length - omega - k;
                    signature[hints..].fill(0);
                    signature[hints] = 9;
                    signature[hints + 1] = 3;
                    signature[hints + omega..].fill(2);
                    assert!(matches!(
                        Signature::try_from_slice(&signature),
                        Err(Error::MlDsaMalformedSignature)
                    ));

                    assert_eq!(
                        verify(&client, &private_key, b"message", &signature),
                        vec![0]
                    );
                }

                #[test]
                fn a_failing_chain_revokes_the_key_it_generated() {
                    let client = client(concat!($name, " rollback").as_bytes());
                    let generated = location(b"generated");

                    let result = execute_procedure_chained_ext(
                        &client,
                        vec![
                            $Procs::GenerateKey(GenerateKey {
                                output: generated.clone(),
                            }),
                            $Procs::Sign(Sign {
                                msg: b"message".to_vec(),
                                private_key: location(b"missing"),
                            }),
                        ],
                    );

                    assert!(result.is_err());
                    assert!(!client.record_exists(&generated).unwrap());
                }

                #[test]
                fn procedures_name_their_input_and_output() {
                    let private_key = location(b"private");

                    let generate = $Procs::GenerateKey(GenerateKey {
                        output: private_key.clone(),
                    });
                    assert_eq!(paths(generate.input()), None);
                    assert_eq!(paths(generate.output()), paths(Some(private_key.clone())));

                    let procedures = [
                        $Procs::PublicKey(PublicKey {
                            private_key: private_key.clone(),
                        }),
                        $Procs::Sign(Sign {
                            msg: Vec::new(),
                            private_key: private_key.clone(),
                        }),
                        $Procs::Verify(Verify {
                            msg: Vec::new(),
                            signature: Vec::new(),
                            private_key: private_key.clone(),
                        }),
                    ];
                    for procedure in procedures {
                        assert_eq!(paths(procedure.input()), paths(Some(private_key.clone())));
                        assert_eq!(paths(procedure.output()), None);
                    }
                }

                #[test]
                fn a_procedure_survives_serialization() {
                    let private_key = location(b"private");

                    let procedure = $Procs::Verify(Verify {
                        msg: b"message".to_vec(),
                        signature: vec![1, 2, 3],
                        private_key: private_key.clone(),
                    });
                    let json = serde_json::to_string(&procedure).unwrap();
                    let $Procs::Verify(verify) = serde_json::from_str(&json).unwrap() else {
                        panic!("another procedure came back");
                    };
                    assert_eq!(verify.msg, b"message");
                    assert_eq!(verify.signature, [1, 2, 3]);
                    assert_eq!(
                        paths(Some(verify.private_key)),
                        paths(Some(private_key.clone()))
                    );

                    let procedure = $Procs::Sign(Sign {
                        msg: b"message".to_vec(),
                        private_key: private_key.clone(),
                    });
                    let json = serde_json::to_string(&procedure).unwrap();
                    let $Procs::Sign(sign) = serde_json::from_str(&json).unwrap() else {
                        panic!("another procedure came back");
                    };
                    assert_eq!(sign.msg, b"message");
                    assert_eq!(paths(Some(sign.private_key)), paths(Some(private_key.clone())));

                    let json = serde_json::to_string(&$Procs::PublicKey(PublicKey {
                        private_key: private_key.clone(),
                    }))
                    .unwrap();
                    let $Procs::PublicKey(public_key) = serde_json::from_str(&json).unwrap() else {
                        panic!("another procedure came back");
                    };
                    assert_eq!(
                        paths(Some(public_key.private_key)),
                        paths(Some(private_key.clone()))
                    );

                    let json = serde_json::to_string(&$Procs::GenerateKey(GenerateKey {
                        output: private_key.clone(),
                    }))
                    .unwrap();
                    let $Procs::GenerateKey(generate) = serde_json::from_str(&json).unwrap() else {
                        panic!("another procedure came back");
                    };
                    assert_eq!(paths(Some(generate.output)), paths(Some(private_key)));
                }

                #[test]
                fn a_procedure_without_a_key_fails() {
                    let client = client(concat!($name, " no key").as_bytes());
                    let result = execute_procedure_ext(
                        &client,
                        $Procs::Sign(Sign {
                            msg: b"message".to_vec(),
                            private_key: location(b"missing"),
                        }),
                    );
                    assert!(result.is_err());
                }
            }
        };
    }

    parameter_set_tests!(ml_dsa_44, MlDsa44, MlDsa44Procs, "ML-DSA-44", 1312, 2420);
    parameter_set_tests!(ml_dsa_65, MlDsa65, MlDsa65Procs, "ML-DSA-65", 1952, 3309);
    parameter_set_tests!(ml_dsa_87, MlDsa87, MlDsa87Procs, "ML-DSA-87", 2592, 4627);

    #[test]
    fn one_seed_gives_another_key_for_each_parameter_set() {
        let key_44 = <MlDsa44 as Algorithm>::SigningKey::from_slice(&SEED).unwrap();
        let key_65 = <MlDsa65 as Algorithm>::SigningKey::from_slice(&SEED).unwrap();
        let key_87 = <MlDsa87 as Algorithm>::SigningKey::from_slice(&SEED).unwrap();

        // The public key starts with the 32 bytes of the seed of its matrix.
        let rho_44 = key_44.to_verifying_key().as_bytes()[..32].to_vec();
        let rho_65 = key_65.to_verifying_key().as_bytes()[..32].to_vec();
        let rho_87 = key_87.to_verifying_key().as_bytes()[..32].to_vec();
        assert_ne!(rho_44, rho_65);
        assert_ne!(rho_44, rho_87);
        assert_ne!(rho_65, rho_87);
    }

    #[test]
    fn a_signature_of_one_parameter_set_is_refused_by_another() {
        let key_44 = <MlDsa44 as Algorithm>::SigningKey::from_slice(&SEED).unwrap();
        let signature = MlDsa44.sign(&key_44, b"message").as_bytes().to_vec();

        let error = <MlDsa65 as Algorithm>::Signature::try_from_slice(&signature).unwrap_err();
        assert!(matches!(
            error,
            Error::MlDsaSignatureLength {
                expected: 3309,
                actual: 2420
            }
        ));
        assert!(<MlDsa87 as Algorithm>::Signature::try_from_slice(&signature).is_err());

        let public_key = key_44.to_verifying_key().as_bytes().to_vec();
        assert!(<MlDsa65 as Algorithm>::VerifyingKey::from_slice(&public_key).is_err());
        assert!(<MlDsa87 as Algorithm>::VerifyingKey::from_slice(&public_key).is_err());
    }

    /// The vault holds a seed, and a seed does not say which parameter set it is for.
    #[test]
    fn the_procedures_of_a_parameter_set_decide_the_key_of_a_seed() {
        use stronghold_ext::procs::{ml_dsa_44, ml_dsa_65};

        let client = client(b"ML-DSA parameter sets");
        let private_key = Location::generic(b"ML-DSA".to_vec(), b"private".to_vec());
        execute_procedure_ext(
            &client,
            ml_dsa_44::MlDsa44Procs::GenerateKey(ml_dsa_44::GenerateKey {
                output: private_key.clone(),
            }),
        )
        .unwrap();

        let signature: Vec<u8> = execute_procedure_ext(
            &client,
            ml_dsa_44::MlDsa44Procs::Sign(ml_dsa_44::Sign {
                msg: b"message".to_vec(),
                private_key: private_key.clone(),
            }),
        )
        .unwrap()
        .into();

        let public_key_65: Vec<u8> = execute_procedure_ext(
            &client,
            ml_dsa_65::MlDsa65Procs::PublicKey(ml_dsa_65::PublicKey {
                private_key: private_key.clone(),
            }),
        )
        .unwrap()
        .into();
        assert_eq!(public_key_65.len(), 1952);

        let result: Vec<u8> = execute_procedure_ext(
            &client,
            ml_dsa_65::MlDsa65Procs::Verify(ml_dsa_65::Verify {
                msg: b"message".to_vec(),
                signature,
                private_key,
            }),
        )
        .unwrap()
        .into();
        assert_eq!(result, vec![0]);
    }

    #[test]
    fn errors_name_the_lengths() {
        let error = <MlDsa44 as Algorithm>::SigningKey::from_slice(&[0u8; 31]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "ML-DSA signing key must be a seed of 32 bytes, not 31"
        );
        let error = <MlDsa65 as Algorithm>::VerifyingKey::from_slice(&[0u8; 1312]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "ML-DSA verifying key must be 1952 bytes, not 1312"
        );
        let error = <MlDsa87 as Algorithm>::Signature::try_from_slice(&[0u8; 3309]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "ML-DSA signature must be 4627 bytes, not 3309"
        );
    }
}
