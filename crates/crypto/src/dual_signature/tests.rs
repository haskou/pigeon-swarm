// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0012 PQ-13 criteria 3 and 4: both signatures are required, and each
//! way past that is refused (missing, malformed, wrong context, swapped, wrong
//! pinned key). Real `XEdDSA` (libsignal) and ML-DSA-65 (`ml-dsa`), no doubles.

use super::*;
use crate::seed::Seed;

/// Two record domains, read from the vector file (the registered domain
/// strings are defined by the record card, not in this crate).
fn domains() -> (Vec<u8>, Vec<u8>) {
    let file = include_str!("../../tests/vectors/ml_dsa_65/openssl_frozen.txt");
    let mut found = file
        .lines()
        .filter_map(|line| line.strip_prefix("sig."))
        .map(|rest| rest.split(" = ").next().expect("key").as_bytes().to_vec());
    (found.next().expect("first"), found.next().expect("second"))
}

struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
    public: IdentityPublicKey,
    public_pq: IdentityPqPublicKey,
}

fn account(seed: &[u8; 64]) -> Account {
    let seed = Seed::from_provisioning(seed).expect("canonical");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq");
    let public = identity.public_key().expect("public");
    let public_pq = identity_pq.public_key().expect("public pq");
    Account {
        identity,
        identity_pq,
        public,
        public_pq,
    }
}

fn alice() -> Account {
    account(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
}

fn mallory() -> Account {
    account(b"mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm")
}

fn sign(account: &Account, domain: &[u8], fields: &[u8]) -> DualSignature {
    dual_sign(&account.identity, &account.identity_pq, domain, fields).expect("sign")
}

fn verify(
    account: &Account,
    domain: &[u8],
    fields: &[u8],
    signature: &DualSignature,
) -> Result<(), CryptoError> {
    dual_verify(
        &account.public,
        &account.public_pq,
        None,
        domain,
        fields,
        signature,
    )
}

#[test]
fn a_dual_signature_verifies_with_both_keys() {
    let (domain, _) = domains();
    let alice = alice();
    let signature = sign(&alice, &domain, b"fields");
    assert_eq!(verify(&alice, &domain, b"fields", &signature), Ok(()));
    let reread = DualSignature::from_parts(signature.classical(), signature.post_quantum())
        .expect("lengths");
    assert_eq!(reread, signature);
    assert_eq!(
        dual_verify(
            &alice.public,
            &alice.public_pq,
            Some(&alice.public_pq),
            &domain,
            b"fields",
            &reread
        ),
        Ok(()),
        "the pinned key itself is accepted"
    );
}

#[test]
fn a_missing_or_truncated_second_signature_cannot_even_be_represented() {
    let (domain, _) = domains();
    let signature = sign(&alice(), &domain, b"fields");
    for post_quantum in [&[][..], &signature.post_quantum()[..PQ_SIGNATURE_LEN - 1]] {
        assert!(DualSignature::from_parts(signature.classical(), post_quantum).is_err());
    }
    assert!(DualSignature::from_parts(&[], signature.post_quantum()).is_err());
}

#[test]
fn a_malformed_second_signature_is_refused() {
    let (domain, _) = domains();
    let alice = alice();
    let signature = sign(&alice, &domain, b"fields");
    for filler in [0x00, 0xff] {
        let malformed =
            DualSignature::from_parts(signature.classical(), &[filler; PQ_SIGNATURE_LEN])
                .expect("lengths");
        assert_eq!(
            verify(&alice, &domain, b"fields", &malformed),
            Err(CryptoError::InvalidSignature)
        );
    }
    let mut flipped = signature.post_quantum().to_vec();
    flipped[0] ^= 0x01;
    let flipped = DualSignature::from_parts(signature.classical(), &flipped).expect("lengths");
    assert_eq!(
        verify(&alice, &domain, b"fields", &flipped),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn either_signature_alone_is_not_enough() {
    let (domain, _) = domains();
    let alice = alice();
    let good = sign(&alice, &domain, b"fields");
    let other = sign(&alice, &domain, b"other fields");
    // Valid PQ signature, classical one of another record: refused, and the reverse.
    let mixed = DualSignature::from_parts(other.classical(), good.post_quantum()).expect("lengths");
    assert_eq!(
        verify(&alice, &domain, b"fields", &mixed),
        Err(CryptoError::InvalidSignature)
    );
    let mixed = DualSignature::from_parts(good.classical(), other.post_quantum()).expect("lengths");
    assert_eq!(
        verify(&alice, &domain, b"fields", &mixed),
        Err(CryptoError::InvalidSignature)
    );
}

/// How many ML-DSA-65 verifications `run` made on this thread.
fn post_quantum_verifications(run: impl FnOnce()) -> usize {
    let before = identity_pq::tests::VERIFY_CALLS.with(std::cell::Cell::get);
    run();
    identity_pq::tests::VERIFY_CALLS.with(std::cell::Cell::get) - before
}

#[test]
fn the_post_quantum_signature_is_checked_only_after_the_classical_one_passed() {
    let (domain, _) = domains();
    let alice = alice();
    let good = sign(&alice, &domain, b"fields");
    let other = sign(&alice, &domain, b"other fields");
    let bad_classical =
        DualSignature::from_parts(other.classical(), good.post_quantum()).expect("lengths");
    let bad_post_quantum =
        DualSignature::from_parts(good.classical(), other.post_quantum()).expect("lengths");
    let mut result = Ok(());
    assert_eq!(
        post_quantum_verifications(|| result = verify(&alice, &domain, b"fields", &bad_classical)),
        0,
        "ML-DSA-65 ran on a record whose classical signature failed"
    );
    assert_eq!(result, Err(CryptoError::InvalidSignature));
    // Controls: both checks run when the classical one passes, whatever the PQ result.
    assert_eq!(
        post_quantum_verifications(
            || result = verify(&alice, &domain, b"fields", &bad_post_quantum)
        ),
        1
    );
    assert_eq!(result, Err(CryptoError::InvalidSignature));
    assert_eq!(
        post_quantum_verifications(|| result = verify(&alice, &domain, b"fields", &good)),
        1
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn a_wrong_context_is_refused() {
    let (domain, other_domain) = domains();
    let alice = alice();
    let signature = sign(&alice, &domain, b"fields");
    assert_eq!(
        verify(&alice, &other_domain, b"fields", &signature),
        Err(CryptoError::InvalidSignature)
    );
    // The same bytes moved between domain and fields are another message too.
    let (head, tail) = domain.split_at(domain.len() - 1);
    let moved_fields = [tail, b"fields".as_slice()].concat();
    assert_eq!(
        verify(&alice, head, &moved_fields, &signature),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn the_two_signature_fields_swapped_are_refused_by_their_lengths() {
    let (domain, _) = domains();
    let signature = sign(&alice(), &domain, b"fields");
    assert!(DualSignature::from_parts(signature.post_quantum(), signature.classical()).is_err());
}

#[test]
fn another_accounts_signatures_are_refused_under_this_accounts_keys() {
    let (domain, _) = domains();
    let alice = alice();
    let foreign = sign(&mallory(), &domain, b"fields");
    assert_eq!(
        verify(&alice, &domain, b"fields", &foreign),
        Err(CryptoError::InvalidSignature)
    );
}

/// What `dual_verify` cannot know by itself (its doc): Alice's valid classical
/// signature next to Mallory's PQ key and signature verifies when the caller
/// hands in Mallory's key, because the classical signature covers only
/// `domain || fields`. So the PQ key must come from the signed fields (the
/// `IdentityDoc` carries it) or from the pin; with Alice's pinned key the
/// same input is refused.
#[test]
fn a_pq_key_taken_from_outside_the_signed_fields_proves_nothing() {
    let (domain, _) = domains();
    let alice = alice();
    let mallory = mallory();
    let genuine = sign(&alice, &domain, b"fields");
    let foreign = sign(&mallory, &domain, b"fields");
    let hybrid =
        DualSignature::from_parts(genuine.classical(), foreign.post_quantum()).expect("lengths");
    assert_eq!(
        dual_verify(
            &alice.public,
            &mallory.public_pq,
            None,
            &domain,
            b"fields",
            &hybrid
        ),
        Ok(()),
        "the caller supplied Mallory's key: nothing binds it to Alice"
    );
    assert_eq!(
        dual_verify(
            &alice.public,
            &mallory.public_pq,
            Some(&alice.public_pq),
            &domain,
            b"fields",
            &hybrid
        ),
        Err(CryptoError::PinnedKeyChanged)
    );
    assert_eq!(
        dual_verify(
            &alice.public,
            &alice.public_pq,
            None,
            &domain,
            b"fields",
            &hybrid
        ),
        Err(CryptoError::InvalidSignature),
        "with Alice's own key the foreign PQ signature fails"
    );
}

/// PQ-13 criterion 4: a pinned PQ key is never replaced.
#[test]
fn a_different_pq_key_for_a_pinned_account_is_refused_before_any_signature_work() {
    let (domain, _) = domains();
    let alice = alice();
    let mallory = mallory();
    let signature = sign(&alice, &domain, b"fields");
    assert_eq!(
        dual_verify(
            &alice.public,
            &mallory.public_pq,
            Some(&alice.public_pq),
            &domain,
            b"fields",
            &signature
        ),
        Err(CryptoError::PinnedKeyChanged)
    );
    // Even a malformed domain reports the pin first: the key decides.
    assert_eq!(
        dual_verify(
            &alice.public,
            &mallory.public_pq,
            Some(&alice.public_pq),
            b"",
            b"",
            &signature
        ),
        Err(CryptoError::PinnedKeyChanged)
    );
}

#[test]
fn malformed_domains_are_refused_on_both_sides() {
    let alice = alice();
    let (domain, _) = domains();
    let signature = sign(&alice, &domain, b"fields");
    let long = vec![b'a'; 256];
    for bad in [
        &b""[..],
        &long[..],
        b"with space",
        b"tab\t",
        b"nul\0",
        "naïve".as_bytes(),
    ] {
        assert_eq!(
            dual_sign(&alice.identity, &alice.identity_pq, bad, b"f").err(),
            Some(CryptoError::InvalidDomain),
            "{bad:?}"
        );
        assert_eq!(
            verify(&alice, bad, b"fields", &signature),
            Err(CryptoError::InvalidDomain)
        );
    }
}

#[test]
fn the_same_seed_gives_the_same_pq_key_and_two_seeds_differ() {
    assert_eq!(alice().public_pq, alice().public_pq);
    assert_ne!(alice().public_pq, mallory().public_pq);
}

/// PS-020 criterion 7: the printout names the two lengths and carries no
/// signature byte, not even in hex.
#[test]
fn debug_shows_only_the_two_lengths() {
    let (domain, _) = domains();
    let signature = sign(&alice(), &domain, b"fields");
    let printed = format!("{signature:?}");
    assert_eq!(
        printed,
        "DualSignature { classical_len: 64, post_quantum_len: 3309 }"
    );
    let classical_hex = signature.classical()[..8]
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    assert!(!printed.contains(&classical_hex));
}

/// Security-lead finding on PS-020 (LOW): libsignal alone accepts `s + L` for
/// a valid `s`. The frozen `IdentityDoc` vector, with `s + L` in its classical
/// signature: libsignal verifies it, `dual_verify` refuses it.
#[test]
fn a_classical_signature_with_the_group_order_added_is_refused() {
    use pigeon_proto::identity_records::{IdentityDoc, IdentityRecordFields, Signed};

    let vectors = include_str!("../../tests/vectors/identity_records.txt");
    let encoded = vectors
        .lines()
        .find_map(|line| line.strip_prefix("identity_doc.encoded = "))
        .expect("vector");
    let bytes: Vec<u8> = (0..encoded.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).expect("hex"))
        .collect();
    let record = Signed::<IdentityDoc>::decode(&bytes).expect("decodes");
    let message = record.fields.signed_message().expect("valid");
    let fields = message.strip_prefix(IdentityDoc::DOMAIN).expect("domain");
    let signer = account(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01");

    let honest = DualSignature::from_parts(
        record.signature.classical(),
        record.signature.post_quantum(),
    )
    .expect("lengths");
    assert_eq!(
        verify(&signer, IdentityDoc::DOMAIN, fields, &honest),
        Ok(())
    );

    let malleated = crate::keys::test_support::with_group_order_added(record.signature.classical());
    assert!(
        crate::keys::test_support::libsignal_accepts(
            &signer.public.serialize(),
            &message,
            &malleated
        ),
        "control: libsignal alone accepts s + L"
    );
    let mangled =
        DualSignature::from_parts(&malleated, record.signature.post_quantum()).expect("lengths");
    assert_eq!(
        verify(&signer, IdentityDoc::DOMAIN, fields, &mangled),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn the_counter_sees_one_check_of_each_kind_for_a_good_signature() {
    let (domain, _) = domains();
    let alice = alice();
    let good = sign(&alice, &domain, b"fields");
    verification_count::take();
    assert_eq!(verify(&alice, &domain, b"fields", &good), Ok(()));
    assert_eq!(
        verification_count::take(),
        verification_count::ONE_DUAL_VERIFY
    );
    assert_eq!(
        verification_count::take(),
        verification_count::NONE,
        "reading resets"
    );
}

#[test]
fn the_counter_sees_only_the_classical_check_when_it_fails() {
    let (domain, _) = domains();
    let alice = alice();
    let good = sign(&alice, &domain, b"fields");
    let other = sign(&alice, &domain, b"other fields");
    let bad_classical =
        DualSignature::from_parts(other.classical(), good.post_quantum()).expect("lengths");
    verification_count::take();
    assert_eq!(
        verify(&alice, &domain, b"fields", &bad_classical),
        Err(CryptoError::InvalidSignature)
    );
    assert_eq!(
        verification_count::take(),
        verification_count::Counts {
            classical: 1,
            post_quantum: 0
        }
    );
}

#[test]
fn the_counter_sees_no_check_for_a_refusal_before_any_signature_work() {
    let (domain, _) = domains();
    let alice = alice();
    let mallory = mallory();
    let good = sign(&alice, &domain, b"fields");
    verification_count::take();
    assert_eq!(
        dual_verify(
            &alice.public,
            &alice.public_pq,
            Some(&mallory.public_pq),
            &domain,
            b"fields",
            &good
        ),
        Err(CryptoError::PinnedKeyChanged)
    );
    assert_eq!(
        verify(&alice, b"", b"fields", &good),
        Err(CryptoError::InvalidDomain)
    );
    assert_eq!(verification_count::take(), verification_count::NONE);
}

#[test]
fn the_counter_is_per_thread() {
    let (domain, _) = domains();
    let alice = alice();
    let good = sign(&alice, &domain, b"fields");
    verification_count::take();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(verify(&alice, &domain, b"fields", &good), Ok(()));
            assert_eq!(
                verification_count::take(),
                verification_count::ONE_DUAL_VERIFY
            );
        });
    });
    assert_eq!(
        verification_count::take(),
        verification_count::NONE,
        "another thread's checks are not counted here"
    );
}

/// ADR 0012 section 2.8 (SL-HOLD-PS971 F1): `dual_sign` takes only the two
/// keys of one seed. A PQ key of another seed is refused in both directions
/// with no signature made, and the pair of one seed still signs.
#[test]
fn dual_sign_refuses_a_pq_key_of_another_seed() {
    let (domain, _) = domains();
    let alice = alice();
    let mallory = mallory();
    assert_eq!(
        dual_sign(&alice.identity, &mallory.identity_pq, &domain, b"fields").err(),
        Some(CryptoError::UnpairedIdentityKeys)
    );
    assert_eq!(
        dual_sign(&mallory.identity, &alice.identity_pq, &domain, b"fields").err(),
        Some(CryptoError::UnpairedIdentityKeys)
    );
    let signature = dual_sign(&alice.identity, &alice.identity_pq, &domain, b"fields")
        .expect("the pair of one seed");
    assert_eq!(verify(&alice, &domain, b"fields", &signature), Ok(()));
}

/// The pairing is checked first (SL-HOLD-PS1060 H5): an unpaired pair with a
/// malformed domain reports the pairing, not the domain.
#[test]
fn dual_sign_refuses_an_unpaired_pair_before_the_domain_check() {
    let alice = alice();
    let mallory = mallory();
    assert_eq!(
        dual_sign(&alice.identity, &mallory.identity_pq, b"", b"fields").err(),
        Some(CryptoError::UnpairedIdentityKeys)
    );
    assert_eq!(
        dual_sign(&alice.identity, &alice.identity_pq, b"", b"fields").err(),
        Some(CryptoError::InvalidDomain)
    );
}

/// The test-only body signs an unpaired pair: the classical signature is the
/// identity key's and the ML-DSA-65 one the foreign key's.
#[test]
fn dual_sign_unpaired_signs_with_a_pq_key_of_another_seed() {
    let (domain, _) = domains();
    let alice = alice();
    let mallory = mallory();
    let signature = dual_sign_unpaired(&alice.identity, &mallory.identity_pq, &domain, b"fields")
        .expect("signed");
    assert_eq!(
        dual_verify(
            &alice.public,
            &mallory.public_pq,
            None,
            &domain,
            b"fields",
            &signature
        ),
        Ok(())
    );
    assert_eq!(
        verify(&alice, &domain, b"fields", &signature),
        Err(CryptoError::InvalidSignature)
    );
}
