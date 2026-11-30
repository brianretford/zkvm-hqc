# STARK signing chains and HQC encryption

A single Rust implementation file, compiled for both the host and the RISC Zero guest. The host hashes the message. The guest proves that it derived the public key from a private preimage and commits the public key and message digest. Verification accepts composite STARK receipts for a pinned guest. The host also verifies scoped, expiring delegation chains and implements HQC-128 + HKDF-SHA-256 + ChaCha20-Poly1305 encryption.

This is a research demo. The chosen-message unforgeability of using RISC Zero receipts as signatures has not been established here. The prover sees the signing key, so the library invokes a local prover. The HQC binding uses the PQClean submission. The delegated scope, root of trust, clock, and replay or revocation policies are supplied by the application. Authenticate a recipient's HQC public key before using it.

## Benchmark

Install [Just](https://just.systems/) and use [rzup](https://dev.risczero.com/api/zkvm/install) to install the RISC Zero Rust toolchain and r0vm 3.1.0. From the repository root, run the full sweep or pass one payload size in KiB.

```sh
just bench           # 1 KiB, 10 KiB, 100 KiB, 1 MiB, 10 MiB
just bench-size 10   # 10 KiB only
```

The benchmark warms up each operation, and reports median wall-clock latency. Key generation and delegation issuance are outside the timed operations. STARK signing includes the cost of launching the local prover and verifying its output. The verifier benchmark measures one receipt and a two-grant chain with a leaf receipt. The RSA comparison uses RustCrypto RSA-2048 PSS/SHA-256 and OAEP/SHA-256. Both encryption paths use ChaCha20-Poly1305. These are runtime baselines with different cryptographic assumptions.

The GitHub Actions job runs the same command and puts the measurements in its run summary.

### Local results (Apple Silicon)

Median wall-clock latency from the local `just bench` run. Each size uses five samples for STARK signing and 100 for every other operation.

| Operation | 1 KiB (ms) | 10 KiB (ms) | 100 KiB (ms) | 1 MiB (ms) | 10 MiB (ms) |
|---|---:|---:|---:|---:|---:|
| RISC Zero STARK sign (local r0vm) | 3504.0567 | 3713.2495 | 3854.2640 | 3556.6490 | 3652.5263 |
| RISC Zero STARK verify | 9.6120 | 9.7277 | 9.8932 | 11.5110 | 28.3468 |
| RISC Zero verify two grants + leaf | 28.9632 | 29.0426 | 29.2439 | 30.8870 | 47.6120 |
| RSA-2048 PSS sign (RustCrypto) | 0.8745 | 0.8919 | 1.0560 | 2.7444 | 19.4044 |
| RSA-2048 PSS verify (RustCrypto) | 0.0909 | 0.1067 | 0.2694 | 1.9374 | 18.6302 |
| HQC-128 + ChaCha20-Poly1305 encrypt | 0.7016 | 0.7152 | 0.8558 | 2.3120 | 16.6350 |
| HQC-128 + ChaCha20-Poly1305 decrypt | 1.0597 | 1.0754 | 1.2167 | 2.6536 | 16.9721 |
| RSA-2048 OAEP + ChaCha20-Poly1305 encrypt | 0.0955 | 0.1092 | 0.2492 | 1.6902 | 15.9917 |
| RSA-2048 OAEP + ChaCha20-Poly1305 decrypt | 0.8768 | 0.8838 | 1.0325 | 2.5062 | 16.8044 |

#### Latency penalty over RSA-2048

At **1 KiB**, STARK signing took **3.50 s (4,007× RSA-PSS)** and verification took **9.61 ms (106× RSA-PSS)**. At **10 MiB**, those ratios fell to **188×** and **1.52×**, respectively. HQC envelope encryption went from **7.35×** to **1.04×** RSA-OAEP, while decryption went from **1.21×** to **1.01×**. Both envelope paths include payload encryption or decryption.

| Operation ratio (1× = RSA-2048) | 1 KiB | 10 KiB | 100 KiB | 1 MiB | 10 MiB |
|---|---:|---:|---:|---:|---:|
| STARK sign / RSA-PSS sign | 4006.93× | 4163.30× | 3649.87× | 1295.97× | 188.23× |
| STARK verify / RSA-PSS verify | 105.74× | 91.17× | 36.72× | 5.94× | 1.52× |
| HQC envelope encrypt / RSA-OAEP envelope encrypt | 7.35× | 6.55× | 3.43× | 1.37× | 1.04× |
| HQC envelope decrypt / RSA-OAEP envelope decrypt | 1.21× | 1.22× | 1.18× | 1.06× | 1.01× |

### Post-quantum signature baselines

OpenSSL 3.6.4 on an Apple M4 Max, using two-second elapsed-time windows. These are mean signature-operation latencies with OpenSSL's benchmark input and settings. The payload sweep above uses the Rust benchmark and reports medians.

| OpenSSL signature | Assumption | Sign (ms/op) | Verify (ms/op) |
|---|---|---:|---:|
| RSA-2048 | Factoring | 0.371 | 0.010 |
| ML-DSA-44 | Module lattices | 0.367 | 0.055 |
| SLH-DSA-SHA2-128f | Hash-based | 6.745 | 0.404 |

[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) provides a lattice-based baseline. [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) provides the lattice-free baseline for ordinary digital signatures.

~~~sh
openssl speed -elapsed -seconds 2 -signature-algorithms rsa2048 ML-DSA-44 SLH-DSA-SHA2-128f
~~~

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

Separate from the Rust benchmark, OpenSSL 3.6.4 on Darwin arm64 reported these average latencies in two-second samples per operation. These earlier timings cover RSA primitives.

| OpenSSL baseline | Sign | Verify | Encapsulate | Decapsulate |
|---|---:|---:|---:|---:|
| RSA-2048 | 0.334 ms | 0.009 ms | 0.010 ms | 0.336 ms |
| RSA-3072 | 0.963 ms | 0.018 ms | 0.020 ms | 0.964 ms |

Command: `openssl speed -seconds 2 rsa2048 rsa3072`.
