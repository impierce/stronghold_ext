# Stronghold Extensions

A library for extending stronghold with user defined cryptographic procedures.  
Also includes implementations for ES256, ES256K, RS256 (RSASSA-PKCS1-v1_5 with SHA-256), and
ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204).

## Features

| Feature  | Default | Algorithm                                  |
| -------- | ------- | ------------------------------------------ |
| `es256`  | yes     | ECDSA on NIST P-256                        |
| `es256k` | yes     | ECDSA on secp256k1                         |
| `rs256`  | **no**  | RSASSA-PKCS1-v1_5 with SHA-256             |
| `ml-dsa` | **no**  | ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204) |

`rs256` is opt-in because it pulls in the [`rsa`](https://crates.io/crates/rsa) crate, which
carries [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071) (Marvin attack)
with no patched release available. Consumers that only need the elliptic-curve algorithms should
not inherit that advisory.

```toml
stronghold_ext = { version = "0.1", features = ["rs256"] }
```

`ml-dsa` is opt-in because consumers of the other algorithms do not need the
[`ml-dsa`](https://crates.io/crates/ml-dsa) crate and its dependencies.

```toml
stronghold_ext = { version = "0.1", features = ["ml-dsa"] }
```

## RS256 notes

- Keys are PKCS#1 DER encoded and must be at least 2048 bits, per RFC 7518 § 3.3.
- Signing blinds the private-key exponentiation to mitigate RUSTSEC-2023-0071. This does not
  change the signature bytes; RSASSA-PKCS1-v1_5 stays deterministic.
- Key generation is a probabilistic prime search and is markedly slower than the elliptic-curve
  algorithms. Procedures execute synchronously on the calling thread.
- The `Verify` procedure checks a signature against a key held _in the vault_. To verify a
  signature made by a third party, call `Rs256::verify_signature` with their public key.

## ML-DSA notes

- One feature gives the three parameter sets: `MlDsa44`, `MlDsa65` and `MlDsa87`, with the
  procedures in `procs::ml_dsa_44`, `procs::ml_dsa_65` and `procs::ml_dsa_87`.
- A private key is the 32-byte seed of FIPS 204, as in the `priv` of an `AKP` JWK (RFC 9964). The
  vault holds the seed. A public key is the `pkEncode` of FIPS 204, as in the `pub` of that JWK,
  and is 1312, 1952 or 2592 bytes long. A signature is 2420, 3309 or 4627 bytes long.
- A seed does not record its parameter set. The procedures of another parameter set give another
  key for the same seed, so keep the parameter set with the location of the key.
- A record of the vault does not record its algorithm either: the ML-DSA procedures take any
  secret of 32 bytes as a seed, also an ES256 or ES256K private key, and the other way round. Use
  a record with one algorithm only. A record used with both makes the ML-DSA key as weak as the
  elliptic-curve key.
- Signatures are "pure" ML-DSA over the message with an empty context string, the form RFC 9964
  uses for the JOSE algorithms `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. HashML-DSA and context
  strings are not supported.
- Signing is hedged: every signature takes fresh randomness from the operating system, so signing
  one message twice gives two signatures. `Algorithm::sign` panics when that randomness is not
  available; `try_sign` and the `Sign` procedure return an error.
- Key expansion needs far more stack than the elliptic-curve algorithms. In a release build on
  x86-64 Linux the procedures used about 110, 160 and 210 KiB for the three parameter sets, and a
  debug build uses more.
- The `ml-dsa` crate zeroizes a key when it is dropped. Its key expansion and its signing leave
  secrets derived from the seed on the stack, and an unoptimized build leaves the seed there too.
- Signing borrows the expanded key through `SigningKey::expanded_key` of `ml-dsa`, a function that
  is public but hidden from its documentation. A later 0.1 release of `ml-dsa` can remove it.
- The `Verify` procedure checks a signature against a key held _in the vault_, and answers 0 for a
  signature of another length or encoding. To verify a signature made by a third party, call
  `verify_signature` with their public key.

## Tests

`cargo test` covers every algorithm: `rs256` and `ml-dsa` are enabled for the test targets through
a dev-dependency on this crate, so no extra flags are needed.
