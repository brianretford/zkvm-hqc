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

### Local results (Apple Silicon)

Median wall-clock latencies from the local Mac run. Each payload size uses five samples for STARK signing and 100 for every other operation.

| Operation | 1 KiB | 10 KiB | 100 KiB | 1 MiB | 10 MiB |
|---|---:|---:|---:|---:|---:|
| RISC Zero STARK sign (local r0vm) | 3.50 s | 3.71 s | 3.85 s | 3.56 s | 3.65 s |
| RISC Zero STARK verify | 9.612 ms | 9.728 ms | 9.893 ms | 11.511 ms | 28.347 ms |
| RISC Zero verify two grants + leaf | 28.963 ms | 29.043 ms | 29.244 ms | 30.887 ms | 47.612 ms |
| RSA-2048 PSS sign (RustCrypto) | 874.5 µs | 891.9 µs | 1.056 ms | 2.744 ms | 19.404 ms |
| RSA-2048 PSS verify (RustCrypto) | 90.9 µs | 106.7 µs | 269.4 µs | 1.937 ms | 18.630 ms |
| HQC-128 + ChaCha20-Poly1305 encrypt | 701.6 µs | 715.2 µs | 855.8 µs | 2.312 ms | 16.635 ms |
| HQC-128 + ChaCha20-Poly1305 decrypt | 1.060 ms | 1.075 ms | 1.217 ms | 2.654 ms | 16.972 ms |
| RSA-2048 OAEP + ChaCha20-Poly1305 encrypt | 95.5 µs | 109.2 µs | 249.2 µs | 1.690 ms | 15.992 ms |
| RSA-2048 OAEP + ChaCha20-Poly1305 decrypt | 876.8 µs | 883.8 µs | 1.032 ms | 2.506 ms | 16.804 ms |

#### Latency penalty over RSA-2048

At **1 KiB**, STARK signing took **3.50 s (4,007× RSA-PSS)** and verification took **9.61 ms (106×)**. At **100 KiB**, signing took **3.85 s (3,650×)** and verification took **9.89 ms (37×)**. At **10 MiB**, the penalties were **188×** and **1.52×**, respectively. STARK verification added about **10 ms** at both 1 KiB and 10 MiB. The host hashes the full payload and the guest receives a fixed-size digest.

| Latency ratio (1× = RSA-2048) | 1 KiB | 10 KiB | 100 KiB | 1 MiB | 10 MiB |
|---|---:|---:|---:|---:|---:|
| STARK sign / RSA-PSS sign | 4006.93× | 4163.30× | 3649.87× | 1295.97× | 188.23× |
| STARK verify / RSA-PSS verify | 105.74× | 91.17× | 36.72× | 5.94× | 1.52× |
| HQC envelope encrypt / RSA-OAEP envelope encrypt | 7.35× | 6.55× | 3.43× | 1.37× | 1.04× |
| HQC envelope decrypt / RSA-OAEP envelope decrypt | 1.21× | 1.22× | 1.18× | 1.06× | 1.01× |

### Post-quantum signature baselines

OpenSSL 3.6.4 on an Apple M4 Max, measured over two-second elapsed-time windows. These are mean latencies for OpenSSL’s benchmark input and settings. The Rust payload sweep above reports medians.

| OpenSSL signature | Assumption | Sign | Verify |
|---|---|---:|---:|
| RSA-2048 | Factoring | 371 µs | 10 µs |
| ML-DSA-44 | Module lattices | 367 µs | 55 µs |
| SLH-DSA-SHA2-128f | Hash-based | 6.745 ms | 404 µs |

[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) provides a lattice-based baseline. [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) provides a lattice-free baseline for ordinary signatures.

~~~sh
openssl speed -elapsed -seconds 2 -signature-algorithms rsa2048 ML-DSA-44 SLH-DSA-SHA2-128f
~~~

### Local OpenSSL baseline

Separate from the Rust benchmark, OpenSSL 3.6.4 on Darwin arm64 reported these average latencies in two-second samples per operation. These earlier measurements cover RSA primitives.

| OpenSSL baseline | Sign | Verify | Encapsulate | Decapsulate |
|---|---:|---:|---:|---:|
| RSA-2048 | 334.0 µs | 9.0 µs | 10.0 µs | 336.0 µs |
| RSA-3072 | 963.0 µs | 18.0 µs | 20.0 µs | 964.0 µs |

Command: `openssl speed -seconds 2 rsa2048 rsa3072`.
