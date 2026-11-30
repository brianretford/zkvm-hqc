use std::{hint::black_box, time::Instant};

use anyhow::{ensure, Result};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use rand::{rngs::OsRng, RngCore};
use rsa::{
    pss::{BlindedSigningKey as RsaSigner, Signature},
    signature::{RandomizedSigner, Verifier},
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use sha2::Sha256;
use zkvm_hqc::{encryption, Grant, Signer, SigningKey};

include!(concat!(env!("OUT_DIR"), "/methods.rs"));

fn bench<T>(name: &str, count: usize, mut operation: impl FnMut() -> Result<T>) -> Result<()> {
    black_box(operation()?); // Warm up once.
    let mut times = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        let result = operation()?;
        times.push(start.elapsed().as_secs_f64() * 1_000.0);
        black_box(result);
    }
    times.sort_by(f64::total_cmp);
    let median = (times[(count - 1) / 2] + times[count / 2]) / 2.0;
    println!("| {name} | {count} | {median:.4} |");
    Ok(())
}

fn main() -> Result<()> {
    let kib = std::env::args().nth(1).as_deref().unwrap_or("1").parse::<usize>()?;
    ensure!((1..=10_240).contains(&kib), "payload size must be 1–10,240 KiB");
    let message = vec![42; kib * 1024];
    let scope = [1; 32];
    let guest = Signer {
        guest_id: SIGN_GUEST_ID,
        guest_elf: SIGN_GUEST_ELF,
    };
    let root = SigningKey::generate()?;
    let issuer = SigningKey::generate()?;
    let leaf = SigningKey::generate()?;
    let grant = |delegate, may_delegate| Grant {
        delegate,
        may_delegate,
        scope,
        expires_at: 100,
    };
    let chain = [
        guest.delegate(&root, grant(issuer.public_key(), true))?,
        guest.delegate(&issuer, grant(leaf.public_key(), false))?,
    ];
    let receipt = guest.sign_public(&leaf, scope, &message)?;
    ensure!(guest
        .verify_public(leaf.public_key(), scope, b"other message", &receipt)
        .is_err());
    ensure!(guest
        .authorized_key(root.public_key(), scope, 100, &chain)
        .is_err());

    let rsa_key = RsaPrivateKey::new(&mut OsRng, 2048)?;
    let rsa_public = RsaPublicKey::from(&rsa_key);
    let rsa_signer = RsaSigner::<Sha256>::new(rsa_key.clone());
    let rsa_verifier = rsa::pss::VerifyingKey::<Sha256>::new(rsa_public.clone());
    let signature: Signature = rsa_signer.sign_with_rng(&mut OsRng, &message);

    let (hqc_public, hqc_secret) = encryption::keypair();
    let hqc_envelope = encryption::encrypt(&hqc_public, &message)?;
    ensure!(encryption::decrypt(&hqc_secret, &hqc_envelope)? == message);

    let rsa_encrypt = || -> Result<_> {
        let mut key = [0; 32];
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut key);
        OsRng.fill_bytes(&mut nonce);
        let wrapped = rsa_public.encrypt(&mut OsRng, Oaep::new::<Sha256>(), &key)?;
        let body = ChaCha20Poly1305::new((&key).into())
            .encrypt(Nonce::from_slice(&nonce), message.as_slice())
            .map_err(|_| anyhow::anyhow!("AEAD encryption failed"))?;
        Ok((wrapped, nonce, body))
    };
    let (wrapped, nonce, body) = rsa_encrypt()?;
    let rsa_decrypt = || -> Result<Vec<u8>> {
        let key = rsa_key.decrypt_blinded(&mut OsRng, Oaep::new::<Sha256>(), &wrapped)?;
        let key: [u8; 32] = key.as_slice().try_into()?;
        ChaCha20Poly1305::new((&key).into())
            .decrypt(Nonce::from_slice(&nonce), body.as_slice())
            .map_err(|_| anyhow::anyhow!("AEAD decryption failed"))
    };
    ensure!(rsa_decrypt()? == message);

    println!("| Operation ({kib} KiB payload) | Samples | Median (ms) |");
    println!("|---|---:|---:|");
    bench("RISC Zero STARK sign (local r0vm)", 5, || {
        guest.sign_public(&leaf, scope, &message)
    })?;
    let leaf_public = leaf.public_key();
    let root_public = root.public_key();
    bench("RISC Zero STARK verify", 100, || {
        guest.verify_public(leaf_public, scope, &message, &receipt)
    })?;
    bench("RISC Zero verify two grants + leaf", 100, || {
        let delegate = guest.authorized_key(root_public, scope, 1, &chain)?;
        guest.verify_public(delegate, scope, &message, &receipt)
    })?;
    bench("RSA-2048 PSS sign (RustCrypto)", 100, || {
        Ok(rsa_signer.try_sign_with_rng(&mut OsRng, &message)?)
    })?;
    bench("RSA-2048 PSS verify (RustCrypto)", 100, || {
        Ok(rsa_verifier.verify(&message, &signature)?)
    })?;
    bench("HQC-128 + ChaCha20-Poly1305 encrypt", 100, || {
        encryption::encrypt(&hqc_public, &message)
    })?;
    bench("HQC-128 + ChaCha20-Poly1305 decrypt", 100, || {
        encryption::decrypt(&hqc_secret, &hqc_envelope)
    })?;
    bench(
        "RSA-2048 OAEP + ChaCha20-Poly1305 encrypt",
        100,
        rsa_encrypt,
    )?;
    bench(
        "RSA-2048 OAEP + ChaCha20-Poly1305 decrypt",
        100,
        rsa_decrypt,
    )?;
    Ok(())
}
