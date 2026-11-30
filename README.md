# STARK signing chains and HQC encryption

A single Rust implementation file, compiled for both the host and the RISC Zero guest. The host hashes the message. The guest proves that it derived the public key from a private preimage and commits the public key and message digest. Verification accepts composite STARK receipts for a pinned guest. The host also verifies scoped, expiring delegation chains and implements HQC-128 + HKDF-SHA-256 + ChaCha20-Poly1305 encryption.

This is a research demo. The chosen-message unforgeability of using RISC Zero receipts as signatures has not been established here. The prover sees the signing key, so the library invokes a local prover. The HQC binding uses the PQClean submission. The delegated scope, root of trust, clock, and replay or revocation policies are supplied by the application. Authenticate a recipient's HQC public key before using it.

## Proof backend selection

The signer needs a proof that hides the signing key from the verifier and avoids RSA, elliptic curves, and lattices throughout the proof and verification path. The benchmark uses RISC Zero's composite STARK receipt without a pairing-based wrapper.

- **OpenVM 2.1.0:** The native CPU prover commits to the execution trace without blinding and includes opened rows in the proof. Its EVM proof path wraps the STARK in Halo2 over BN254. [Trace commitment](https://github.com/openvm-org/stark-backend/blob/v2.1.0/crates/cpu-backend/src/device.rs#L69) · [Proof openings](https://github.com/openvm-org/stark-backend/blob/v2.1.0/crates/cpu-backend/src/whir.rs#L229) · [EVM proof path](https://docs.openvm.dev/book/writing-apps/generating-proofs/)
- **Jolt:** The Dory backend supports zero knowledge and relies on BN254 pairings. The Akita backend uses lattices and currently lacks zero-knowledge support. [Dory](https://jolt.a16zcrypto.com/how/dory.html) · [Akita](https://jolt.a16zcrypto.com/how/akita.html)
- **Succinct SP1 Turbo and Hypercube:** Succinct documents zero knowledge for its Groth16 and PLONK wrappers, both over BN254. Core and Compressed are STARK modes, and the security model does not give either mode a witness-privacy guarantee. They can serve as execution-proof baselines with public inputs. [SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model) · [Proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)

**Candidate to revisit:** LayerZero is developing a hash-based polynomial commitment backend for Jolt Pro, its prover for Zero. It is a candidate for this benchmark once we can test the signing guest and verify that the proof mode hides the witness without elliptic curves or lattices. [Jolt Pro announcement](https://www.layerzero.org/blog/hash-based-proving-jolt-pro)

## Benchmark

Install [Just](https://just.systems/) and use [rzup](https://dev.risczero.com/api/zkvm/install) to install the RISC Zero Rust toolchain and r0vm 3.1.0. From the repository root, run the full sweep or pass one payload size in KiB.

```sh
just bench           # 1 KiB, 10 KiB, 100 KiB, 1 MiB, 10 MiB
just bench-size 10   # 10 KiB only
```

The benchmark warms up each operation, and reports median wall-clock latency. Key generation and delegation issuance are outside the timed operations. STARK signing includes the cost of launching the local prover and verifying its output. The verifier benchmark measures one receipt and a two-grant chain with a leaf receipt. The RSA comparison uses RustCrypto RSA-2048 PSS/SHA-256 and OAEP/SHA-256. Both encryption paths use ChaCha20-Poly1305. These are runtime baselines with different cryptographic assumptions.

The GitHub Actions job runs the same command and puts the measurements in its run summary.

### GitHub Actions results

Median wall-clock times in milliseconds. Each payload ran on a separate Ubuntu 24.04 runner. CPU models varied, so differences across columns include runner variation. Each cell uses 100 timed samples, except STARK signing, which uses five.

| Operation | 1 KiB | 10 KiB | 100 KiB | 1 MiB | 10 MiB |
|---|---:|---:|---:|---:|---:|
| RISC Zero STARK sign (local r0vm) | 29274.7695 | 23582.8504 | 29385.3773 | 34755.8886 | 34793.1145 |
| RISC Zero STARK verify | 15.0450 | 12.3969 | 15.1073 | 18.1891 | 24.9758 |
| RISC Zero verify two grants + leaf | 45.1595 | 37.2334 | 45.2558 | 53.1543 | 59.8791 |
| RSA-2048 PSS sign (RustCrypto) | 1.8143 | 1.3781 | 1.8792 | 2.9315 | 8.8972 |
| RSA-2048 PSS verify (RustCrypto) | 0.1796 | 0.1543 | 0.2361 | 0.8935 | 6.8695 |
| HQC-128 + ChaCha20-Poly1305 encrypt | 3.2265 | 2.3848 | 3.3021 | 4.5701 | 11.5696 |
| HQC-128 + ChaCha20-Poly1305 decrypt | 5.0674 | 3.6064 | 4.9546 | 6.5375 | 13.5923 |
| RSA-2048 OAEP + ChaCha20-Poly1305 encrypt | 0.1834 | 0.1588 | 0.2465 | 1.0086 | 7.9969 |
| RSA-2048 OAEP + ChaCha20-Poly1305 decrypt | 1.8162 | 1.3869 | 1.8904 | 3.0456 | 10.0851 |

The guest receives a fixed-size digest. The host hashes the full payload during signing and verification. The [matrix run](https://github.com/brianretford/zkvm-hqc/actions/runs/46486820521) contains four sizes, and the [10 KiB retry](https://github.com/brianretford/zkvm-hqc/actions/runs/46487400913) supplies the remaining column. The [original 1 KiB run](https://github.com/brianretford/zkvm-hqc/actions/runs/46476442358) is also available.

### Local OpenSSL baseline

Separate from the Rust benchmark, OpenSSL 3.6.4 on Darwin arm64 reported these average latencies in two-second samples per operation. These timings cover RSA primitives on a separate machine.

| OpenSSL baseline | Sign | Verify | Encapsulate | Decapsulate |
|---|---:|---:|---:|---:|
| RSA-2048 | 0.334 ms | 0.009 ms | 0.010 ms | 0.336 ms |
| RSA-3072 | 0.963 ms | 0.018 ms | 0.020 ms | 0.964 ms |

Command: `openssl speed -seconds 2 rsa2048 rsa3072`.
