// The multi-key snapshot needs both EC algorithms; the RS256 and ML-DSA sections below are additive.
#[cfg(all(feature = "es256", feature = "es256k"))]
mod snapshot_test {
    use iota_stronghold::{KeyProvider, Location, SnapshotPath, Stronghold};
    #[cfg(feature = "rs256")]
    use rsa::traits::PublicKeyParts;
    #[cfg(any(feature = "rs256", feature = "ml-dsa"))]
    use stronghold_ext::AlgoSignature;
    use stronghold_ext::{
        execute_procedure_chained_ext, execute_procedure_ext,
        procs::{es256::Es256Procs, es256k::Es256kProcs, *},
        Algorithm, Es256, Es256k, VerifyingKey,
    };
    #[cfg(feature = "rs256")]
    use stronghold_ext::{procs::rs256::Rs256Procs, Rs256, RS256_MINIMUM_BITS};
    #[cfg(feature = "ml-dsa")]
    use stronghold_ext::{
        procs::{ml_dsa_44::MlDsa44Procs, ml_dsa_65::MlDsa65Procs, ml_dsa_87::MlDsa87Procs},
        MlDsa44, MlDsa65, MlDsa87,
    };

    static STRONGHOLD_CLIENT_PATH: &[u8] = b"iota_identity_client";

    #[test]
    fn snapshot_generation_test() {
        let stronghold = Stronghold::default();

        let client_path = "./snapshots/multi-key-stronghold.bin".to_owned();

        let snapshot_path = SnapshotPath::from_path(client_path.clone());
        let key_provider = KeyProvider::with_passphrase_hashed_blake2b(b"sup3rSecr3t".to_vec())
            .expect("failed to load key");

        let client = stronghold.create_client(STRONGHOLD_CLIENT_PATH).unwrap();

        let es256k_loc = Location::generic(b"iota_identity_vault".to_vec(), b"key-1".to_vec());

        let es256_loc: Location =
            Location::generic(b"iota_identity_vault".to_vec(), b"key-2".to_vec());

        let gen_key = Es256kProcs::GenerateKey(es256k::GenerateKey {
            output: es256k_loc.clone(),
        });

        // create es256k secret key and put it into the stronghold vault.2
        let _ = execute_procedure_ext(&client, gen_key).unwrap();

        let gen_key = Es256Procs::GenerateKey(es256::GenerateKey {
            output: es256_loc.clone(),
        });

        // create es256 secret key and put it into the stronghold vault.
        let _ = execute_procedure_ext(&client, gen_key).unwrap();

        // RS256 private keys are ~1.2 KB of variable-length PKCS#1 DER rather than a fixed
        // 32-byte scalar, so they exercise the vault's storage differently to the EC keys.
        #[cfg(feature = "rs256")]
        let rs256_loc: Location =
            Location::generic(b"iota_identity_vault".to_vec(), b"key-3".to_vec());

        #[cfg(feature = "rs256")]
        {
            let gen_key = Rs256Procs::GenerateKey(rs256::GenerateKey {
                output: rs256_loc.clone(),
            });
            let _ = execute_procedure_ext(&client, gen_key).unwrap();
        }

        // An ML-DSA private key is a 32-byte seed. The three parameter sets share one vault.
        #[cfg(feature = "ml-dsa")]
        let ml_dsa_locs: [Location; 3] = [b"key-4", b"key-5", b"key-6"]
            .map(|record| Location::generic(b"iota_identity_vault".to_vec(), record.to_vec()));

        #[cfg(feature = "ml-dsa")]
        {
            let _ = execute_procedure_ext(
                &client,
                MlDsa44Procs::GenerateKey(ml_dsa_44::GenerateKey {
                    output: ml_dsa_locs[0].clone(),
                }),
            )
            .unwrap();
            let _ = execute_procedure_ext(
                &client,
                MlDsa65Procs::GenerateKey(ml_dsa_65::GenerateKey {
                    output: ml_dsa_locs[1].clone(),
                }),
            )
            .unwrap();
            let _ = execute_procedure_ext(
                &client,
                MlDsa87Procs::GenerateKey(ml_dsa_87::GenerateKey {
                    output: ml_dsa_locs[2].clone(),
                }),
            )
            .unwrap();
        }

        // The public keys before the snapshot, to compare with those after reloading it.
        #[cfg(feature = "ml-dsa")]
        let ml_dsa_public_keys: [Vec<u8>; 3] = [
            execute_procedure_ext(
                &client,
                MlDsa44Procs::PublicKey(ml_dsa_44::PublicKey {
                    private_key: ml_dsa_locs[0].clone(),
                }),
            )
            .unwrap()
            .into(),
            execute_procedure_ext(
                &client,
                MlDsa65Procs::PublicKey(ml_dsa_65::PublicKey {
                    private_key: ml_dsa_locs[1].clone(),
                }),
            )
            .unwrap()
            .into(),
            execute_procedure_ext(
                &client,
                MlDsa87Procs::PublicKey(ml_dsa_87::PublicKey {
                    private_key: ml_dsa_locs[2].clone(),
                }),
            )
            .unwrap()
            .into(),
        ];

        // Set the work factor to 10 to speed up the commit.
        engine::snapshot::try_set_encrypt_work_factor(10).unwrap();

        stronghold
            .write_client(STRONGHOLD_CLIENT_PATH)
            .expect("store client state into snapshot state failed");

        stronghold
            .commit_with_keyprovider(&snapshot_path, &key_provider)
            .expect("stronghold could not commit");

        // clear the stronghold client state.
        stronghold.clear().unwrap();

        // reload the client.
        let client = stronghold
            .load_client_from_snapshot(STRONGHOLD_CLIENT_PATH, &key_provider, &snapshot_path)
            .expect("read client state from snapshot state failed");

        let pub_key = Es256kProcs::PublicKey(es256k::PublicKey {
            private_key: es256k_loc.clone(),
        });

        let sign = Es256kProcs::Sign(es256k::Sign {
            msg: b"test".to_vec(),
            private_key: es256k_loc.clone(),
        });

        // Chain together the public key and sign procedures.
        let res = execute_procedure_chained_ext(&client, vec![pub_key, sign]).unwrap();

        let pk: Vec<u8> = res[0].clone().into();
        // Public key is sec1 encoded which means it should be 33 bytes long.  leading byte should be either 2, 3 or 4 because its a compressed point.
        assert_eq!(pk.len(), 33);

        // check to see that the public key is valid.
        let vk = <Es256k as Algorithm>::VerifyingKey::from_slice(&pk);
        assert!(vk.is_ok());

        // get the signature bytes for verification.
        let sig = res[1].clone();

        let verify = Es256kProcs::Verify(es256k::Verify {
            msg: b"test".to_vec(),
            signature: sig.into(),
            private_key: es256k_loc.clone(),
        });

        let res: [u8; 1] = execute_procedure_ext(&client, verify)
            .unwrap()
            .try_into()
            .unwrap();

        assert_eq!(res[0], 1);

        let pub_key = Es256Procs::PublicKey(es256::PublicKey {
            private_key: es256_loc.clone(),
        });

        let sign = Es256Procs::Sign(es256::Sign {
            msg: b"test".to_vec(),
            private_key: es256_loc.clone(),
        });

        // Chain together the public key and sign procedures.
        let res = execute_procedure_chained_ext(&client, vec![pub_key, sign]).unwrap();

        let pk: Vec<u8> = res[0].clone().into();
        // Public key is sec1 encoded which means it should be 33 bytes long.  leading byte should be either 2, 3 or 4 because its a compressed point.
        assert_eq!(pk.len(), 33);

        // check to see that the public key is valid.
        let vk = <Es256 as Algorithm>::VerifyingKey::from_slice(&pk);
        assert!(vk.is_ok());

        // get the signature bytes for verification.
        let sig = res[1].clone();

        let verify = Es256Procs::Verify(es256::Verify {
            msg: b"test".to_vec(),
            signature: sig.into(),
            private_key: es256_loc.clone(),
        });

        let res: [u8; 1] = execute_procedure_ext(&client, verify)
            .unwrap()
            .try_into()
            .unwrap();

        assert_eq!(res[0], 1);

        #[cfg(feature = "rs256")]
        {
            let pub_key = Rs256Procs::PublicKey(rs256::PublicKey {
                private_key: rs256_loc.clone(),
            });

            let sign = Rs256Procs::Sign(rs256::Sign {
                msg: b"test".to_vec(),
                private_key: rs256_loc.clone(),
            });

            let res = execute_procedure_chained_ext(&client, vec![pub_key, sign]).unwrap();

            let pk: Vec<u8> = res[0].clone().into();
            let sig: Vec<u8> = res[1].clone().into();

            // The key survived the snapshot round trip intact: it still decodes, is still the
            // advertised size, and still verifies what it signed after reloading.
            let vk = <Rs256 as Algorithm>::VerifyingKey::from_slice(&pk)
                .expect("rs256 public key did not survive the snapshot round trip");
            assert_eq!(vk.n().bits(), RS256_MINIMUM_BITS);
            assert_eq!(sig.len(), vk.size());

            let parsed = <Rs256 as Algorithm>::Signature::try_from_slice(&sig).unwrap();
            assert!(Rs256.verify_signature(&parsed, &vk, b"test"));

            let verify = Rs256Procs::Verify(rs256::Verify {
                msg: b"test".to_vec(),
                signature: sig,
                private_key: rs256_loc.clone(),
            });

            let res: [u8; 1] = execute_procedure_ext(&client, verify)
                .unwrap()
                .try_into()
                .unwrap();

            assert_eq!(res[0], 1);
        }

        #[cfg(feature = "ml-dsa")]
        {
            macro_rules! check {
                ($Algorithm:ident, $Procs:ident, $module:ident, $index:literal, $public_key_length:literal) => {{
                    let private_key = &ml_dsa_locs[$index];
                    let res = execute_procedure_chained_ext(
                        &client,
                        vec![
                            $Procs::PublicKey($module::PublicKey {
                                private_key: private_key.clone(),
                            }),
                            $Procs::Sign($module::Sign {
                                msg: b"test".to_vec(),
                                private_key: private_key.clone(),
                            }),
                        ],
                    )
                    .unwrap();

                    let pk: Vec<u8> = res[0].clone().into();
                    let sig: Vec<u8> = res[1].clone().into();

                    // The key survived the snapshot round trip intact: it is the key from
                    // before the snapshot and it verifies what it signs after reloading.
                    assert_eq!(pk.len(), $public_key_length);
                    assert_eq!(pk, ml_dsa_public_keys[$index]);
                    let vk = <$Algorithm as Algorithm>::VerifyingKey::from_slice(&pk).unwrap();
                    let parsed =
                        <$Algorithm as Algorithm>::Signature::try_from_slice(&sig).unwrap();
                    assert!($Algorithm.verify_signature(&parsed, &vk, b"test"));

                    let res: [u8; 1] = execute_procedure_ext(
                        &client,
                        $Procs::Verify($module::Verify {
                            msg: b"test".to_vec(),
                            signature: sig,
                            private_key: private_key.clone(),
                        }),
                    )
                    .unwrap()
                    .try_into()
                    .unwrap();

                    assert_eq!(res[0], 1);
                }};
            }

            check!(MlDsa44, MlDsa44Procs, ml_dsa_44, 0, 1312);
            check!(MlDsa65, MlDsa65Procs, ml_dsa_65, 1, 1952);
            check!(MlDsa87, MlDsa87Procs, ml_dsa_87, 2, 2592);
        }
    }
}
