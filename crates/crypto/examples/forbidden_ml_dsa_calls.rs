// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the ML-DSA entries of `clippy.toml` (ADR 0012 section
//! 2.8, decision D-SIG condition 6; card PS-265): calls each of the 39
//! forbidden `ml-dsa`, `signature` and `crypto-common` methods once, so
//! `cargo clippy --example forbidden_ml_dsa_calls --features lint-negative-controls`
//! must report exactly 39 `disallowed_methods` errors (`tests/clippy_disallowed.rs`
//! runs it). The other two ML-DSA entries, the `from_seed` constructors, have
//! their own control, `tests/forbidden_ml_dsa_seed_calls.rs`: 41 in all. Never
//! part of a normal build (it needs the feature) and never run.
#![allow(
    clippy::missing_panics_doc,
    clippy::expect_used,
    clippy::unwrap_used,
    deprecated,
    reason = "throwaway negative control, never run"
)]

use core::convert::Infallible;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{B32, ExpandedSigningKey, KeyInit, MlDsa65, Signature, SigningKey};

/// A stand-in generator: the control only has to type-check.
struct Zeros;

impl TryRng for Zeros {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        destination.fill(0);
        Ok(())
    }
}

impl TryCryptoRng for Zeros {}

type Sig = Signature<MlDsa65>;

fn main() {
    let seed = B32::default();
    let key = <SigningKey<MlDsa65> as KeyInit>::new(&seed);
    let expanded = key.expanded_key();
    let verifying = expanded.verifying_key();
    let signature: Sig = expanded.sign_randomized(b"m", b"c", &mut Zeros).unwrap();
    let message: &[&[u8]] = &[b"m"];

    // ml-dsa inherent methods.
    let _ = key.as_seed();
    let _ = key.to_seed();
    let _ = expanded.sign_internal(message, &seed);
    let _ = expanded.sign_deterministic(b"m", b"c");
    let _ = expanded.sign_mu_deterministic(&Default::default());
    let _ = expanded.sign_mu_randomized(&Default::default(), &mut Zeros);
    let _ = ExpandedSigningKey::<MlDsa65>::from_expanded(&Default::default());
    let _ = expanded.to_expanded();
    let _ = verifying.verify_internal(b"m", &signature);
    let _ = verifying.verify_mu(&Default::default(), &signature);
    let _ = verifying.compute_mu(|_| Ok(()), b"c");

    // signature traits.
    let _: Sig = ml_dsa::signature::Signer::sign(&key, b"m");
    let _: Result<Sig, _> = ml_dsa::signature::Signer::try_sign(&key, b"m");
    let _: Sig = ml_dsa::signature::MultipartSigner::multipart_sign(&key, message);
    let _: Result<Sig, _> = ml_dsa::signature::MultipartSigner::try_multipart_sign(&key, message);
    let _: Sig = ml_dsa::signature::DigestSigner::sign_digest(&key, |_: &mut shake::Shake256| {});
    let _: Result<Sig, _> =
        ml_dsa::signature::DigestSigner::try_sign_digest(&key, |_: &mut shake::Shake256| Ok(()));
    let _: Sig = ml_dsa::signature::RandomizedSigner::sign_with_rng(expanded, &mut Zeros, b"m");
    let _: Result<Sig, _> =
        ml_dsa::signature::RandomizedSigner::try_sign_with_rng(expanded, &mut Zeros, b"m");
    let _: Sig = ml_dsa::signature::RandomizedMultipartSigner::multipart_sign_with_rng(
        expanded, &mut Zeros, message,
    );
    let _: Result<Sig, _> =
        ml_dsa::signature::RandomizedMultipartSigner::try_multipart_sign_with_rng(
            expanded, &mut Zeros, message,
        );
    let _: Sig = ml_dsa::signature::RandomizedDigestSigner::sign_digest_with_rng(
        expanded,
        &mut Zeros,
        |_: &mut shake::Shake256| {},
    );
    let _: Result<Sig, _> = ml_dsa::signature::RandomizedDigestSigner::try_sign_digest_with_rng(
        expanded,
        &mut Zeros,
        |_: &mut shake::Shake256| Ok(()),
    );
    let mut owned = expanded.clone();
    let _: Sig =
        ml_dsa::signature::RandomizedSignerMut::sign_with_rng(&mut owned, &mut Zeros, b"m");
    let _: Result<Sig, _> =
        ml_dsa::signature::RandomizedSignerMut::try_sign_with_rng(&mut owned, &mut Zeros, b"m");
    let _ = ml_dsa::signature::AsyncSigner::<Sig>::sign_async(&key, b"m");
    let mut rng = Zeros;
    let _ = ml_dsa::signature::AsyncRandomizedSigner::<Sig>::sign_with_rng_async(
        expanded, &mut rng, b"m",
    );
    let mut rng = Zeros;
    let _ = ml_dsa::signature::AsyncRandomizedSigner::<Sig>::try_sign_with_rng_async(
        expanded, &mut rng, b"m",
    );
    let _ = ml_dsa::signature::Verifier::verify(&verifying, b"m", &signature);
    let _ = ml_dsa::signature::MultipartVerifier::multipart_verify(&verifying, message, &signature);
    let _ = ml_dsa::signature::DigestVerifier::verify_digest(
        &verifying,
        |_: &mut shake::Shake256| Ok(()),
        &signature,
    );
    let _ = ml_dsa::signature::AsyncVerifier::verify_async(&verifying, b"m", &signature);
    let _ = ml_dsa::signature::AsyncMultipartVerifier::multipart_verify_async(
        &verifying, message, &signature,
    );

    // crypto-common.
    let _ = ml_dsa::KeyExport::to_bytes(&key);
    let _ = <SigningKey<MlDsa65> as ml_dsa::Generate>::try_generate_from_rng(&mut Zeros);
    let _ = <SigningKey<MlDsa65> as ml_dsa::Generate>::generate_from_rng(&mut Zeros);
    // Present through feature unification (aes-gcm-siv -> aead "getrandom").
    let _ = <SigningKey<MlDsa65> as ml_dsa::Generate>::generate();
    let _ = <[u8; 32] as ml_dsa::Generate>::try_generate();
    let _ = <SigningKey<MlDsa65> as KeyInit>::generate_key(&mut Zeros);
}
