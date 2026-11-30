# STARK signing chains and HQC encryption

A single Rust implementation file, compiled for both the host and the RISC Zero guest. The host hashes the message. The guest proves that it derived the public key from a private preimage and commits the public key and message digest. Verification accepts composite STARK receipts for a pinned guest. The host also verifies scoped, expiring delegation chains and implements HQC-128 + HKDF-SHA-256 + ChaCha20-Poly1305 encryption.

This is a research demo. The chosen-message unforgeability of using RISC Zero receipts as signatures has not been established here. The prover sees the signing key, so the library invokes a local prover. The HQC binding uses the PQClean submission. The delegated scope, root of trust, clock, and replay or revocation policies are supplied by the application. Authenticate a recipient's HQC public key before using it.

## Benchmark

Install the RISC Zero Rust toolchain and r0vm 3.1.0 using [rzup](https://dev.risczero.com/api/zkvm/install), then run:

```sh
cargo run --release --example bench
```

The benchmark uses a 1 KiB payload, warms up each operation, and reports median wall-clock latency. Key generation and delegation issuance are outside the timed operations. STARK signing includes the cost of launching the local prover and verifying its output. The verifier benchmark measures one receipt and a two-grant chain with a leaf receipt. The RSA comparison uses RustCrypto RSA-2048 PSS/SHA-256 and OAEP/SHA-256. Both encryption paths use ChaCha20-Poly1305. These are runtime baselines with different cryptographic assumptions.

The GitHub Actions job runs the same command and puts the measurements in its run summary.

### Local OpenSSL baseline

Separate from the Rust benchmark, OpenSSL 3.6.4 on Darwin arm64 reported these average latencies in two-second samples per operation. These are primitive timings, not the 1 KiB envelope measurements above.

| OpenSSL baseline | Sign | Verify | Encapsulate | Decapsulate |
|---|---:|---:|---:|---:|
| RSA-2048 | 0.334 ms | 0.009 ms | 0.010 ms | 0.336 ms |
| RSA-3072 | 0.963 ms | 0.018 ms | 0.020 ms | 0.964 ms |

Command: `openssl speed -seconds 2 rsa2048 rsa3072`.
