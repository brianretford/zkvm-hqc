//! A signing-chain demo using RISC Zero STARK receipts and HQC-128.
//!
//! Build this file as both a native library and a RISC Zero guest binary.
//! Guest dependency is risc0-zkvm 3.1,
//! with default features disabled. Host dependencies are risc0-zkvm 3.1
//! (client feature), anyhow 1, getrandom 0.3, pqcrypto-hqc 0.2.2 with
//! pqcrypto-traits 0.3, hkdf 0.12, sha2 0.10, and chacha20poly1305 0.10.
//! Set the guest package's binary path to this file and build it for
//! riscv32im-risc0-zkvm-elf. Use matching RISC Zero tools and pass the
//! resulting ELF and its trusted image ID to `Signer`.
//! Verify a leaf action by passing the result of `authorized_key`
//! into `verify_public` or `verify_hidden`.
//!
//! Experimental. Receipt verification alone does not establish that this
//! signature construction is unforgeable under chosen-message attacks.
//! Prove locally on a trusted machine. The prover receives the signing key.
//! The HQC binding is to the PQClean submission, not a final NIST wire format.

#![cfg_attr(target_os = "zkvm", no_main)]

use risc0_zkvm::sha::{Impl, Sha256};

type Bytes32 = [u8; 32];

fn hash(bytes: &[u8]) -> Bytes32 {
    let mut digest = [0; 32];
    digest.copy_from_slice(Impl::hash_bytes(bytes).as_bytes());
    digest
}

fn public_key(secret: &Bytes32) -> Bytes32 {
    let mut input = [0; 38];
    input[..6].copy_from_slice(b"key-v1");
    input[6..].copy_from_slice(secret);
    hash(&input)
}

#[cfg(target_os = "zkvm")]
risc0_zkvm::guest::entry!(main);

#[cfg(target_os = "zkvm")]
fn main() {
    use risc0_zkvm::guest::env;

    let secret: Bytes32 = env::read();
    let digest: Bytes32 = env::read();
    env::commit_slice(&public_key(&secret));
    env::commit_slice(&digest);
}

#[cfg(not(target_os = "zkvm"))]
pub use host::*;

#[cfg(not(target_os = "zkvm"))]
mod host {
    use super::{hash, public_key, Bytes32};
    use anyhow::{ensure, Result};
    use risc0_zkvm::{ExecutorEnv, InnerReceipt, ProverOpts, Receipt};

    pub type PublicKey = Bytes32;
    pub type Scope = Bytes32;
    pub type Opening = Bytes32;

    pub struct SigningKey(Bytes32);

    impl SigningKey {
        pub fn generate() -> Result<Self> {
            Ok(Self(random()?))
        }

        pub fn public_key(&self) -> PublicKey {
            public_key(&self.0)
        }
    }

    // Use the ELF and image ID from the same trusted guest build.
    pub struct Signer<'a> {
        pub guest_elf: &'a [u8],
        pub guest_id: [u32; 8],
    }

    pub struct Grant {
        pub delegate: PublicKey,
        pub scope: Scope,
        pub may_delegate: bool,
        pub expires_at: u64, // exclusive, Unix seconds
    }

    pub struct Certificate {
        pub grant: Grant,
        pub receipt: Receipt,
    }

    fn random<const N: usize>() -> Result<[u8; N]> {
        let mut bytes = [0; N];
        getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS randomness: {e}"))?;
        Ok(bytes)
    }

    fn digest(tag: &[u8], parts: &[&[u8]]) -> Bytes32 {
        let mut bytes = tag.to_vec();
        for part in parts {
            bytes.extend_from_slice(part);
        }
        hash(&bytes)
    }

    impl Grant {
        fn digest(&self) -> Bytes32 {
            digest(
                b"grant-v1",
                &[
                    &self.scope,
                    &self.delegate,
                    &[u8::from(self.may_delegate)],
                    &self.expires_at.to_be_bytes(),
                ],
            )
        }
    }

    pub fn commitment(message: &[u8], opening: &Opening) -> Bytes32 {
        digest(b"commit-v1", &[opening, message])
    }

    impl Signer<'_> {
        fn sign(&self, key: &SigningKey, digest: Bytes32) -> Result<Receipt> {
            let mut env = ExecutorEnv::builder();
            env.write(&key.0)?.write(&digest)?;
            // Select the local prover explicitly. Remote proving exposes the key.
            let prover = risc0_zkvm::ExternalProver::new("r0vm", "r0vm");
            let receipt = risc0_zkvm::Prover::prove_with_opts(
                &prover,
                env.build()?,
                self.guest_elf,
                &ProverOpts::composite(),
            )?
            .receipt;
            self.verify(key.public_key(), digest, &receipt)?;
            Ok(receipt)
        }

        fn verify(&self, key: PublicKey, digest: Bytes32, receipt: &Receipt) -> Result<()> {
            ensure!(
                matches!(&receipt.inner, InnerReceipt::Composite(_)),
                "expected a composite STARK"
            );
            receipt.verify(self.guest_id)?;
            ensure!(
                receipt.journal.bytes == [key, digest].concat(),
                "journal mismatch"
            );
            Ok(())
        }

        pub fn delegate(&self, key: &SigningKey, grant: Grant) -> Result<Certificate> {
            let receipt = self.sign(key, grant.digest())?;
            Ok(Certificate { grant, receipt })
        }

        pub fn sign_public(
            &self,
            key: &SigningKey,
            scope: Scope,
            message: &[u8],
        ) -> Result<Receipt> {
            self.sign(key, digest(b"public-v1", &[&scope, message]))
        }

        pub fn sign_hidden(
            &self,
            key: &SigningKey,
            scope: Scope,
            message: &[u8],
        ) -> Result<(Receipt, Bytes32, Opening)> {
            let opening = random()?;
            let commitment = commitment(message, &opening);
            let receipt = self.sign(key, digest(b"hidden-v1", &[&scope, &commitment]))?;
            Ok((receipt, commitment, opening))
        }

        // The caller supplies the trusted root, scope, and evaluation time.
        // Grants apply to one exact scope. Revocation and replay are application policy.
        pub fn authorized_key(
            &self,
            root: PublicKey,
            scope: Scope,
            now: u64,
            chain: &[Certificate],
        ) -> Result<PublicKey> {
            let mut issuer = root;
            let mut may_delegate = true;
            for Certificate { grant, receipt } in chain {
                ensure!(may_delegate, "issuer cannot delegate");
                ensure!(
                    grant.scope == scope && now < grant.expires_at,
                    "grant is out of scope or expired"
                );
                self.verify(issuer, grant.digest(), receipt)?;
                issuer = grant.delegate;
                may_delegate = grant.may_delegate;
            }
            Ok(issuer)
        }

        pub fn verify_public(
            &self,
            key: PublicKey,
            scope: Scope,
            message: &[u8],
            receipt: &Receipt,
        ) -> Result<()> {
            self.verify(key, digest(b"public-v1", &[&scope, message]), receipt)
        }

        pub fn verify_hidden(
            &self,
            key: PublicKey,
            scope: Scope,
            commitment: Bytes32,
            receipt: &Receipt,
        ) -> Result<()> {
            self.verify(key, digest(b"hidden-v1", &[&scope, &commitment]), receipt)
        }
    }

    pub mod encryption {
        use anyhow::Result;
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
        use hkdf::Hkdf;
        use pqcrypto_hqc::hqc128;
        use pqcrypto_traits::kem::{Ciphertext as _, SharedSecret as _};
        use sha2::Sha256;

        pub use hqc128::{keypair, PublicKey, SecretKey};

        pub struct Envelope {
            pub encapsulation: hqc128::Ciphertext,
            pub nonce: [u8; 12],
            pub ciphertext: Vec<u8>,
        }

        fn cipher(
            secret: &hqc128::SharedSecret,
            encapsulation: &hqc128::Ciphertext,
        ) -> ChaCha20Poly1305 {
            let mut key = [0; 32];
            Hkdf::<Sha256>::new(Some(encapsulation.as_bytes()), secret.as_bytes())
                .expand(b"hqc128-chacha20poly1305-v1", &mut key)
                .expect("32 bytes is a valid HKDF-SHA256 output length");
            ChaCha20Poly1305::new((&key).into())
        }

        pub fn encrypt(recipient: &PublicKey, plaintext: &[u8]) -> Result<Envelope> {
            let (secret, encapsulation) = hqc128::encapsulate(recipient);
            let nonce = super::random()?;
            let ciphertext = cipher(&secret, &encapsulation)
                .encrypt(Nonce::from_slice(&nonce), plaintext)
                .map_err(|_| anyhow::anyhow!("encryption failed"))?;
            Ok(Envelope {
                encapsulation,
                nonce,
                ciphertext,
            })
        }

        pub fn decrypt(recipient: &SecretKey, envelope: &Envelope) -> Result<Vec<u8>> {
            let secret = hqc128::decapsulate(&envelope.encapsulation, recipient);
            cipher(&secret, &envelope.encapsulation)
                .decrypt(
                    Nonce::from_slice(&envelope.nonce),
                    envelope.ciphertext.as_slice(),
                )
                .map_err(|_| anyhow::anyhow!("decryption failed"))
        }
    }
}
