// SPDX-License-Identifier: AGPL-3.0-only
//! Fuzz target of ADR 0012 section 2.8 condition 5 (card PS-265): the dual
//! verifier is fed malformed keys and signatures from the network. It must
//! never panic and never accept: lengths are checked before any decode, and
//! every mutation of a valid record signature is refused.
//!
//! A property test (`proptest`, run by `just ci`), not a `cargo-fuzz` target:
//! the toolchain image has no nightly compiler. Each property runs its default
//! 256 cases with a fresh random seed per run; a failure prints the seed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::OnceLock;

use pigeon_crypto::dual_signature::{
    CLASSICAL_SIGNATURE_LEN, DualSignature, dual_sign, dual_verify,
};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN, PQ_SIGNATURE_LEN};
use pigeon_crypto::seed::Seed;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// A real account and one valid record signature, made once.
struct Fixture {
    public: IdentityPublicKey,
    public_pq: IdentityPqPublicKey,
    domain: Vec<u8>,
    signature: DualSignature,
}

const FIELDS: &[u8] = b"record fields";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        // A record domain, read from the vector file (the registered strings
        // are defined by the record card, not in this crate).
        let domain = crate::vector_files::ML_DSA_87_OPENSSL_FROZEN
            .lines()
            .find_map(|line| line.strip_prefix("sig."))
            .and_then(|rest| rest.split(" = ").next())
            .expect("a domain")
            .as_bytes()
            .to_vec();
        let seed = Seed::from_provisioning(
            b"fuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzzfuzz",
        )
        .expect("canonical");
        let identity = seed.identity().unwrap();
        let identity_pq = seed.identity_pq().unwrap();
        let signature = dual_sign(&identity, &identity_pq, &domain, FIELDS).unwrap();
        Fixture {
            public: identity.public_key().unwrap(),
            public_pq: identity_pq.public_key().unwrap(),
            domain,
            signature,
        }
    })
}

#[test]
fn the_fixture_signature_verifies() {
    let f = fixture();
    assert_eq!(
        dual_verify(
            &f.public,
            &f.public_pq,
            None,
            &f.domain,
            FIELDS,
            &f.signature
        ),
        Ok(())
    );
}

proptest! {
    // No regression file is written into the repository: a failure prints its
    // seed instead (handbook: no scratch files in the tree).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..ProptestConfig::default()
    })]

    /// Any byte string as a PQ key: only 2 592 bytes are read, and a random
    /// key never verifies the fixture signature.
    #[test]
    fn a_random_pq_key_never_panics_and_never_verifies(key in proptest::collection::vec(any::<u8>(), 0..PQ_PUBLIC_KEY_LEN + 200)) {
        let f = fixture();
        match IdentityPqPublicKey::from_bytes(&key) {
            Err(_) => prop_assert_ne!(key.len(), PQ_PUBLIC_KEY_LEN),
            Ok(key) => {
                prop_assert!(dual_verify(&f.public, &key, None, &f.domain, FIELDS, &f.signature).is_err());
            }
        }
    }

    /// Any pair of byte strings as the two signature fields.
    #[test]
    fn random_signature_fields_never_panic_and_never_verify(
        classical in proptest::collection::vec(any::<u8>(), 0..80),
        post_quantum in proptest::collection::vec(any::<u8>(), 0..PQ_SIGNATURE_LEN + 200),
    ) {
        let f = fixture();
        match DualSignature::from_parts(&classical, &post_quantum) {
            Err(_) => prop_assert!(classical.len() != CLASSICAL_SIGNATURE_LEN || post_quantum.len() != PQ_SIGNATURE_LEN),
            Ok(signature) => {
                prop_assert!(dual_verify(&f.public, &f.public_pq, None, &f.domain, FIELDS, &signature).is_err());
            }
        }
    }

    /// A full-length random PQ signature next to the valid classical one.
    #[test]
    fn a_random_full_length_pq_signature_never_verifies(post_quantum in proptest::collection::vec(any::<u8>(), PQ_SIGNATURE_LEN)) {
        let f = fixture();
        let signature = DualSignature::from_parts(f.signature.classical(), &post_quantum).unwrap();
        prop_assert!(dual_verify(&f.public, &f.public_pq, None, &f.domain, FIELDS, &signature).is_err());
    }

    /// Every single-bit change of either valid signature is refused.
    #[test]
    fn every_bit_flip_of_a_valid_signature_is_refused(
        in_pq in any::<bool>(),
        position in any::<proptest::sample::Index>(),
        bit in 0_u8..8,
    ) {
        let f = fixture();
        let mut classical = f.signature.classical().to_vec();
        let mut post_quantum = f.signature.post_quantum().to_vec();
        let field = if in_pq { &mut post_quantum } else { &mut classical };
        let at = position.index(field.len());
        field[at] ^= 1 << bit;
        let signature = DualSignature::from_parts(&classical, &post_quantum).unwrap();
        prop_assert!(dual_verify(&f.public, &f.public_pq, None, &f.domain, FIELDS, &signature).is_err());
    }

    /// Any domain bytes: never a panic, and only the signed domain verifies.
    #[test]
    fn a_random_domain_never_panics_and_never_verifies(domain in proptest::collection::vec(any::<u8>(), 0..300)) {
        let f = fixture();
        prop_assume!(domain != f.domain);
        prop_assert!(dual_verify(&f.public, &f.public_pq, None, &domain, FIELDS, &f.signature).is_err());
    }
}
