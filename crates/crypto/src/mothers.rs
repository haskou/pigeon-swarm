// SPDX-License-Identifier: AGPL-3.0-only
//! Test mothers: the fixed test seeds that the tests of every crate share, a
//! fresh device key, records with one signature bit flipped, the port doubles of
//! [`doubles`] and the two halves of a [`software_chip`], with real derivations, so the seeds
//! and the doubles stay out of product code. Compiled only with the `test-support` feature
//! (`PAC_MARKERS` of `tools/dev/product-artifact-check.sh`); every public function is
//! non-generic and `#[inline(never)]` (path `7mothers`); the seed bytes are private constants.
//!
//! Invariants: no fake cryptography (every [`Seed`] comes through
//! [`Seed::from_provisioning`], its keys from [`Seed::identity`] and
//! [`Seed::identity_pq`]); no new constructor and no environment read; no ban
//! of any `clippy.toml` is bypassed; the five seeds give five accounts (A, B
//! and C are the ADR 0001 section 2.4 vectors); an account's keys come only
//! from [`RecordSigner::new`] over one seed. Notes: ADR 0001 section 2.7.4,
//! `mothers.rs`.

pub mod doubles;
pub mod software_chip;

use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use crate::error::{RecordError, SeedError};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_pq::{IdentityPqKey, IdentityPqPublicKey};
use crate::identity_records::device_list::DeviceSet;
use crate::identity_records::profile::ProfileContent;
use crate::identity_records::{AccountKeys, RecordSigner};
use crate::seed::Seed;
use pigeon_proto::{
    directory::{DEVICE_BUNDLE_DOMAIN, DeviceBundle},
    identity_records::{
        ACCOUNT_ID_BYTES, DeviceList, IdentityDoc, NetworkId, Profile, RecordSignature, Signed,
    },
};

/// ADR 0001 section 2.4 vector 1 seed. A test string, not an account.
const SEED_A: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// ADR 0001 section 2.4 vector 2 seed.
const SEED_B: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
/// ADR 0001 section 2.4 vector 3 seed (all `0`).
const SEED_C: &[u8; 64] = b"0000000000000000000000000000000000000000000000000000000000000000";
/// Test account D: a plain fixed provisioning string, not an ADR vector (no
/// known-answer value is pinned to it). The seed of the `DAVE_SEED` of the
/// `pigeon-sdk` conflict tests.
const SEED_D: &[u8; 64] = b"davedavedavedavedavedavedavedavedavedavedavedavedavedavedave0123";
/// Test account E: a plain fixed provisioning string, not an ADR vector (the
/// `ERIN_SEED` of the `pigeon-sdk` conflict tests).
const SEED_E: &[u8; 64] = b"erinerinerinerinerinerinerinerinerinerinerinerinerinerinerin0123";

/// The provisioning payload of test account A, for the product entries that
/// take seed bytes (a profile open, a recovery).
#[must_use]
#[inline(never)]
pub const fn provisioning_a() -> &'static [u8; 64] {
    SEED_A
}

/// The provisioning payload of test account B.
#[must_use]
#[inline(never)]
pub const fn provisioning_b() -> &'static [u8; 64] {
    SEED_B
}

/// The provisioning payload of test account C.
#[must_use]
#[inline(never)]
pub const fn provisioning_c() -> &'static [u8; 64] {
    SEED_C
}

/// The provisioning payload of test account D (not an ADR vector).
#[must_use]
#[inline(never)]
pub const fn provisioning_d() -> &'static [u8; 64] {
    SEED_D
}

/// The provisioning payload of test account E (not an ADR vector).
#[must_use]
#[inline(never)]
pub const fn provisioning_e() -> &'static [u8; 64] {
    SEED_E
}

/// The seed of test account A, parsed by the product parser.
///
/// # Errors
/// None for this constant; the result is the parser's.
#[inline(never)]
pub fn seed_a() -> Result<Seed, SeedError> {
    Seed::from_provisioning(SEED_A)
}

/// The seed of test account B, parsed by the product parser.
///
/// # Errors
/// None for this constant; the result is the parser's.
#[inline(never)]
pub fn seed_b() -> Result<Seed, SeedError> {
    Seed::from_provisioning(SEED_B)
}

/// The seed of test account C, parsed by the product parser.
///
/// # Errors
/// None for this constant; the result is the parser's.
#[inline(never)]
pub fn seed_c() -> Result<Seed, SeedError> {
    Seed::from_provisioning(SEED_C)
}

/// The seed of test account D, parsed by the product parser.
///
/// # Errors
/// None for this constant; the result is the parser's.
#[inline(never)]
pub fn seed_d() -> Result<Seed, SeedError> {
    Seed::from_provisioning(SEED_D)
}

/// The seed of test account E, parsed by the product parser.
///
/// # Errors
/// None for this constant; the result is the parser's.
#[inline(never)]
pub fn seed_e() -> Result<Seed, SeedError> {
    Seed::from_provisioning(SEED_E)
}

/// The two public keys and the `AccountId` of test account A, from the
/// product signer over the two keys of [`seed_a`].
///
/// # Errors
/// None for this constant: [`Account::of`] panics on a failed derivation, so the
/// `Result` only keeps the signature of the callers.
#[inline(never)]
pub fn account_keys_a() -> Result<AccountKeys, RecordError> {
    Ok(account_keys_of(SEED_A))
}

/// The keys and the `AccountId` of test account B (see [`account_keys_a`]).
///
/// # Errors
/// None for this constant: [`Account::of`] panics on a failed derivation, so the
/// `Result` only keeps the signature of the callers.
#[inline(never)]
pub fn account_keys_b() -> Result<AccountKeys, RecordError> {
    Ok(account_keys_of(SEED_B))
}

/// The keys and the `AccountId` of test account C (see [`account_keys_a`]).
///
/// # Errors
/// None for this constant: [`Account::of`] panics on a failed derivation, so the
/// `Result` only keeps the signature of the callers.
#[inline(never)]
pub fn account_keys_c() -> Result<AccountKeys, RecordError> {
    Ok(account_keys_of(SEED_C))
}

/// The keys and the `AccountId` of test account D (see [`account_keys_a`]).
///
/// # Errors
/// None for this constant: [`Account::of`] panics on a failed derivation, so the
/// `Result` only keeps the signature of the callers.
#[inline(never)]
pub fn account_keys_d() -> Result<AccountKeys, RecordError> {
    Ok(account_keys_of(SEED_D))
}

/// The keys and the `AccountId` of test account E (see [`account_keys_a`]).
///
/// # Errors
/// None for this constant: [`Account::of`] panics on a failed derivation, so the
/// `Result` only keeps the signature of the callers.
#[inline(never)]
pub fn account_keys_e() -> Result<AccountKeys, RecordError> {
    Ok(account_keys_of(SEED_E))
}

/// A fresh device-auth public key from the product generator, random on every
/// call, so two calls name two devices; the private half is wiped here (a test
/// that signs keeps its own `DeviceAuthKey`).
///
/// # Panics
/// If the generator or the public derivation fails; neither happens for a key
/// of the product generator.
#[must_use]
#[inline(never)]
pub fn device_auth_public_key() -> DeviceAuthPublicKey {
    let key = built(DeviceAuthKey::generate_for_tests(), "device key");
    built(key.public_key(), "public half of a device key")
}

/// `bundle` with its signature made again by `key` over its fields as they
/// stand: how a test makes a bundle that differs from a signed one in some field
/// and still carries a valid signature, so only that field can fail it. It signs
/// the message of a device bundle and nothing else, so no typed product call
/// has to sign a deliberately changed bundle.
///
/// # Panics
/// If `key` cannot sign; it does not fail for a key of the product generator.
#[must_use]
#[inline(never)]
pub fn re_signed_device_bundle(mut bundle: DeviceBundle, key: &DeviceAuthKey) -> DeviceBundle {
    bundle.signature = *built(
        key.sign(DEVICE_BUNDLE_DOMAIN, &bundle.signed_fields()),
        "bundle signature",
    )
    .as_bytes();
    bundle
}

/// A test account: the two identity private keys of one seed, to sign records
/// and bindings as the account would.
///
/// Built only by [`Account::of`] from a provisioning payload through the product
/// parser and the product derivations. It has no `Debug`, `Display` or
/// serialization: it holds private keys.
pub struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
    identity_public: IdentityPublicKey,
    identity_pq_public: IdentityPqPublicKey,
    keys: AccountKeys,
}

impl Account {
    /// The account of the provisioning payload `provisioning` (use
    /// [`provisioning_a`] to [`provisioning_e`]).
    ///
    /// # Panics
    /// If the payload is not canonical or a derivation fails; neither happens
    /// for the five mother payloads. A test account that cannot be built is a
    /// test failure, so this constructor does not return a `Result`.
    #[must_use]
    #[inline(never)]
    pub fn of(provisioning: &[u8; 64]) -> Self {
        let seed = built(
            Seed::from_provisioning(provisioning),
            "canonical mother payload",
        );
        let identity = built(seed.identity(), "identity key of a mother seed");
        let identity_pq = built(seed.identity_pq(), "PQ identity key of a mother seed");
        let keys = built(
            RecordSigner::new(&identity, &identity_pq),
            "signer over the two keys of one seed",
        )
        .keys()
        .clone();
        Self {
            keys,
            identity_public: built(identity.public_key(), "public key of a mother seed"),
            identity_pq_public: built(identity_pq.public_key(), "PQ public key of a mother seed"),
            identity,
            identity_pq,
        }
    }

    /// The classic identity private key of the account.
    #[must_use]
    #[inline(never)]
    pub fn identity(&self) -> &IdentityPrivateKey {
        &self.identity
    }

    /// The post-quantum identity key of the account.
    #[must_use]
    #[inline(never)]
    pub fn identity_pq(&self) -> &IdentityPqKey {
        &self.identity_pq
    }

    /// The classic identity public key of the account.
    #[must_use]
    #[inline(never)]
    pub fn identity_public_key(&self) -> &IdentityPublicKey {
        &self.identity_public
    }

    /// The post-quantum identity public key of the account.
    #[must_use]
    #[inline(never)]
    pub fn identity_pq_public_key(&self) -> &IdentityPqPublicKey {
        &self.identity_pq_public
    }

    /// The public keys and the `AccountId` of the account, as
    /// [`RecordSigner::keys`] gives them to the account itself.
    #[must_use]
    #[inline(never)]
    pub fn keys(&self) -> &AccountKeys {
        &self.keys
    }

    /// The 32 bytes of the account's `AccountId`.
    #[must_use]
    #[inline(never)]
    pub fn account_id_bytes(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.keys.account_id().as_bytes()
    }

    /// A signed `IdentityDoc` of `version` listing the networks named
    /// `networks` (each name is the raw bytes of a `NetworkId`). It carries no
    /// extras of an earlier document (the signer's `replaces` is `None`).
    ///
    /// # Panics
    /// If a name is not a valid `NetworkId` or the signer refuses the list; a
    /// test document that cannot be built is a test failure.
    #[must_use]
    #[inline(never)]
    pub fn doc(&self, version: u64, networks: &[&str]) -> Vec<u8> {
        let network_ids = networks
            .iter()
            .map(|name| built(NetworkId::new(name.as_bytes().to_vec()), "network id"))
            .collect();
        built(
            self.signer().identity_doc(version, network_ids, None),
            "identity doc of a mother account",
        )
    }

    /// A signed `Profile` of `version` whose display name is `name` and whose
    /// other fields are the defaults; it replaces no earlier profile.
    ///
    /// # Panics
    /// If the signer refuses the content; a test record that cannot be built is
    /// a test failure.
    #[must_use]
    #[inline(never)]
    pub fn profile(&self, version: u64, name: &str) -> Vec<u8> {
        let content = ProfileContent {
            display_name: name.to_owned(),
            ..ProfileContent::default()
        };
        built(
            self.signer().profile(version, content, None),
            "profile of a mother account",
        )
    }

    /// A signed `DeviceList` of `version` over `devices`, with no earlier list
    /// replaced.
    ///
    /// # Panics
    /// If the signer refuses the set (a set that holds a pin is refused); a test
    /// record that cannot be built is a test failure.
    #[must_use]
    #[inline(never)]
    pub fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        built(
            self.signer().device_list(version, devices, &[]),
            "device list of a mother account",
        )
    }

    /// The product signer over the two keys of this account; its
    /// [`RecordSigner::keys`] are [`Account::keys`].
    ///
    /// # Panics
    /// Never for an account built by [`Account::of`]: the two keys come from
    /// one seed.
    #[must_use]
    #[inline(never)]
    pub fn signer(&self) -> RecordSigner<'_> {
        built(
            RecordSigner::new(&self.identity, &self.identity_pq),
            "signer over the two keys of one seed",
        )
    }
}

/// The half of a dual record signature that a test damages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureHalf {
    /// The `XEdDSA` signature.
    Classical,
    /// The ML-DSA-87 signature.
    PostQuantum,
}

/// `bytes` with the lowest bit of the byte at `index` flipped.
///
/// # Panics
/// When `bytes` has no byte at `index`.
#[must_use]
#[inline(never)]
pub fn flipped_byte(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    flipped[index] ^= 0x01;
    flipped
}

/// `signature` with the first bit of `half` flipped. Both halves keep their
/// lengths and the `XEdDSA` scalar `s` is untouched, so a record that carries
/// it stays canonical and reaches the signature check, which refuses it.
#[must_use]
#[inline(never)]
pub fn flipped_signature(signature: &RecordSignature, half: SignatureHalf) -> RecordSignature {
    let mut classical = *signature.classical();
    let mut post_quantum = Box::new(*signature.post_quantum());
    match half {
        SignatureHalf::Classical => classical[0] ^= 1,
        SignatureHalf::PostQuantum => post_quantum[0] ^= 1,
    }
    RecordSignature::new(classical, post_quantum)
}

/// The signed `DeviceList` `record` with the first bit of `half` flipped
/// ([`flipped_signature`]); the fields are the same bytes.
///
/// # Panics
/// If `record` is not a canonical signed `DeviceList`; a test fixture that
/// cannot be damaged is a test failure.
#[must_use]
#[inline(never)]
pub fn flipped_device_list(record: &[u8], half: SignatureHalf) -> Vec<u8> {
    let signed = built(Signed::<DeviceList>::decode(record), "decoded device list");
    let damaged = Signed {
        signature: flipped_signature(&signed.signature, half),
        fields: signed.fields,
    };
    built(damaged.encode(), "encoded device list")
}

/// The signed `IdentityDoc` `record` with the first bit of `half` flipped
/// ([`flipped_signature`]); the fields are the same bytes.
///
/// # Panics
/// If `record` is not a canonical signed `IdentityDoc`; a test fixture that
/// cannot be damaged is a test failure.
#[must_use]
#[inline(never)]
pub fn flipped_identity_doc(record: &[u8], half: SignatureHalf) -> Vec<u8> {
    let signed = built(
        Signed::<IdentityDoc>::decode(record),
        "decoded identity doc",
    );
    let damaged = Signed {
        signature: flipped_signature(&signed.signature, half),
        fields: signed.fields,
    };
    built(damaged.encode(), "encoded identity doc")
}

/// The signed `Profile` `record` with the first bit of `half` flipped
/// ([`flipped_signature`]); the fields are the same bytes.
///
/// # Panics
/// If `record` is not a canonical signed `Profile`; a test fixture that cannot
/// be damaged is a test failure.
#[must_use]
#[inline(never)]
pub fn flipped_profile(record: &[u8], half: SignatureHalf) -> Vec<u8> {
    let signed = built(Signed::<Profile>::decode(record), "decoded profile");
    let damaged = Signed {
        signature: flipped_signature(&signed.signature, half),
        fields: signed.fields,
    };
    built(damaged.encode(), "encoded profile")
}

/// `result`, or a panic that names `what` and carries no error text: a mother
/// account that cannot be built fails the test, and the cause could hold key
/// material.
fn built<T, E>(result: Result<T, E>, what: &str) -> T {
    let Ok(value) = result else {
        panic!("cannot build {what}");
    };
    value
}

/// The keys of [`Account::of`] over `provisioning`: the one derivation of the
/// rule seed to keys to `AccountId`, shared with the accounts the tests sign as.
fn account_keys_of(provisioning: &[u8; 64]) -> AccountKeys {
    Account::of(provisioning).keys().clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{AccountId, IdentityPqKeyHash};
    use crate::device::DeviceId;
    use crate::identity_records::device_list::VerifiedDeviceList;
    use crate::identity_records::identity_doc::VerifiedIdentityDoc;
    use crate::identity_records::profile::VerifiedProfile;

    /// The classic identity public keys of the three seeds, from the known-answer
    /// table of ADR 0001 section 2.4 (also pinned in `tests/it/identity_vectors.rs`).
    const KAT_A: &str = "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662";
    const KAT_B: &str = "05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d";
    const KAT_C: &str = "0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a";

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
    }

    fn seeds() -> [(Seed, &'static [u8; 64], &'static str); 3] {
        [
            (seed_a().unwrap(), provisioning_a(), KAT_A),
            (seed_b().unwrap(), provisioning_b(), KAT_B),
            (seed_c().unwrap(), provisioning_c(), KAT_C),
        ]
    }

    #[test]
    fn each_seed_derives_its_adr_identity_key() {
        for (seed, provisioning, kat) in seeds() {
            let classic = seed.identity().unwrap().public_key().unwrap();
            assert_eq!(hex(&classic.serialize()), kat);
            let again = Seed::from_provisioning(provisioning).unwrap();
            assert_eq!(
                again.identity().unwrap().public_key().unwrap().serialize(),
                classic.serialize(),
                "the payload and the seed name one account"
            );
        }
    }

    /// All five mothers, with their account keys (D and E have no KAT).
    fn all_seeds() -> [(Seed, &'static [u8; 64], AccountKeys); 5] {
        [
            (
                seed_a().unwrap(),
                provisioning_a(),
                account_keys_a().unwrap(),
            ),
            (
                seed_b().unwrap(),
                provisioning_b(),
                account_keys_b().unwrap(),
            ),
            (
                seed_c().unwrap(),
                provisioning_c(),
                account_keys_c().unwrap(),
            ),
            (
                seed_d().unwrap(),
                provisioning_d(),
                account_keys_d().unwrap(),
            ),
            (
                seed_e().unwrap(),
                provisioning_e(),
                account_keys_e().unwrap(),
            ),
        ]
    }

    #[test]
    fn the_five_accounts_differ_in_both_identity_keys_and_in_their_account_ids() {
        let keys: Vec<_> = all_seeds()
            .iter()
            .map(|(seed, provisioning, account_keys)| {
                let classic = seed.identity().unwrap().public_key().unwrap();
                let pq = seed.identity_pq().unwrap().public_key().unwrap();
                assert_eq!(account_keys.identity_public_key(), &classic, "classic key");
                assert_eq!(account_keys.identity_pq_public_key(), &pq, "PQ key");
                assert_eq!(
                    account_keys.account_id(),
                    &AccountId::of(&classic, &IdentityPqKeyHash::of(&pq)),
                    "the account of the seed's two keys"
                );
                (
                    provisioning.to_vec(),
                    classic.serialize().to_vec(),
                    pq.as_bytes().to_vec(),
                    *account_keys.account_id(),
                )
            })
            .collect();
        for (first, a) in keys.iter().enumerate() {
            for b in &keys[first + 1..] {
                assert_ne!(a.0, b.0, "payloads");
                assert_ne!(a.1, b.1, "classic keys");
                assert_ne!(a.2, b.2, "PQ keys");
                assert_ne!(a.3, b.3, "accounts");
            }
        }
    }

    #[test]
    fn an_account_holds_the_keys_of_its_seed_and_signs_under_them() {
        for (seed, provisioning, account_keys) in all_seeds() {
            let account = Account::of(provisioning);
            let classic = seed.identity().unwrap().public_key().unwrap();
            let pq = seed.identity_pq().unwrap().public_key().unwrap();
            assert_eq!(account.identity().public_key().unwrap(), classic);
            assert_eq!(account.identity_pq().public_key().unwrap(), pq);
            assert_eq!(account.identity_public_key(), &classic);
            assert_eq!(account.identity_pq_public_key(), &pq);
            assert_eq!(account.keys().account_id(), account_keys.account_id());
            let signer = account.signer();
            assert_eq!(signer.keys().identity_public_key(), &classic);
            assert_eq!(signer.keys().identity_pq_public_key(), &pq);
            assert_eq!(signer.keys().account_id(), account_keys.account_id());
        }
    }

    #[test]
    fn the_account_id_bytes_are_those_of_the_account_id_of_its_keys() {
        for (_, provisioning, account_keys) in all_seeds() {
            assert_eq!(
                Account::of(provisioning).account_id_bytes(),
                *account_keys.account_id().as_bytes()
            );
        }
    }

    #[test]
    fn a_doc_verifies_under_the_account_and_lists_its_networks_sorted_once() {
        for (_, provisioning, account_keys) in all_seeds() {
            let account = Account::of(provisioning);
            let bytes = account.doc(3, &["public", "alpha", "public"]);
            let doc = VerifiedIdentityDoc::verify(&bytes, account_keys.account_id(), None, None)
                .expect("a doc of a mother verifies");
            let names: Vec<&[u8]> = doc.network_ids().iter().map(NetworkId::as_bytes).collect();
            assert_eq!(names, [b"alpha".as_slice(), b"public".as_slice()]);
            assert_eq!(doc.keys().account_id(), account_keys.account_id());
            let empty = account.doc(4, &[]);
            let again =
                VerifiedIdentityDoc::verify(&empty, account_keys.account_id(), None, Some(3))
                    .expect("a newer doc of no network verifies");
            assert_eq!(again.network_ids(), []);
        }
    }

    #[test]
    #[should_panic(expected = "cannot build network id")]
    fn a_doc_with_an_empty_network_name_is_refused() {
        let _ = Account::of(provisioning_a()).doc(1, &[""]);
    }

    #[test]
    fn a_profile_verifies_under_the_account_with_its_name_and_version() {
        for (_, provisioning, account_keys) in all_seeds() {
            let bytes = Account::of(provisioning).profile(2, "Holder");
            let profile = VerifiedProfile::verify(&bytes, &account_keys, Some(1))
                .expect("a profile of a mother verifies");
            assert_eq!(profile.account_id(), account_keys.account_id());
            assert_eq!(profile.version(), 2);
            assert_eq!(profile.content().display_name, "Holder");
        }
    }

    #[test]
    fn a_device_list_verifies_under_the_account_and_lists_its_devices() {
        let public = device_auth_public_key();
        let id = DeviceId::new(1).unwrap();
        let mut set = DeviceSet::new();
        set.add(id, public).unwrap();
        for (_, provisioning, account_keys) in all_seeds() {
            let bytes = Account::of(provisioning).device_list(5, &set);
            let list = VerifiedDeviceList::verify(&bytes, &account_keys, None)
                .expect("a device list of a mother verifies");
            assert_eq!(list.account_id(), account_keys.account_id());
            assert_eq!(list.version(), 5);
            assert_eq!(list.devices().active(), [(id, public)]);
        }
    }

    #[test]
    fn a_flipped_byte_differs_only_in_the_lowest_bit_at_its_index() {
        let bytes = [0x00, 0x01, 0xFF];

        assert_eq!(flipped_byte(&bytes, 0), [0x01, 0x01, 0xFF]);
        assert_eq!(flipped_byte(&bytes, 1), [0x00, 0x00, 0xFF]);
        assert_eq!(flipped_byte(&bytes, 2), [0x00, 0x01, 0xFE]);
    }

    #[test]
    fn a_flipped_signature_differs_only_in_the_first_bit_of_its_half() {
        let account = Account::of(provisioning_a());
        let signed = Signed::<DeviceList>::decode(&account.device_list(1, &DeviceSet::new()))
            .expect("decodes");
        let original = &signed.signature;

        let classical = flipped_signature(original, SignatureHalf::Classical);
        let mut expected_classical = *original.classical();
        expected_classical[0] ^= 1;
        assert_eq!(classical.classical(), &expected_classical);
        assert_eq!(classical.post_quantum(), original.post_quantum());

        let post_quantum = flipped_signature(original, SignatureHalf::PostQuantum);
        let mut expected_post_quantum = *original.post_quantum();
        expected_post_quantum[0] ^= 1;
        assert_eq!(post_quantum.classical(), original.classical());
        assert_eq!(post_quantum.post_quantum(), &expected_post_quantum);
    }

    /// The damaged records keep their fields, carry the flipped signature and
    /// fail the product verifier on the signature, for each half.
    #[test]
    fn a_record_with_a_flipped_half_keeps_its_fields_and_fails_its_signature_check() {
        let account = Account::of(provisioning_b());
        let keys = account.keys();
        let list = account.device_list(2, &DeviceSet::new());
        let doc = account.doc(2, &["public"]);
        let signed_list = Signed::<DeviceList>::decode(&list).expect("decodes");
        let signed_doc = Signed::<IdentityDoc>::decode(&doc).expect("decodes");
        let profile = account.profile(2, "Holder");
        let signed_profile = Signed::<Profile>::decode(&profile).expect("decodes");
        for half in [SignatureHalf::Classical, SignatureHalf::PostQuantum] {
            let damaged_list = flipped_device_list(&list, half);
            assert_eq!(
                Signed::<DeviceList>::decode(&damaged_list).expect("canonical"),
                Signed {
                    fields: signed_list.fields.clone(),
                    signature: flipped_signature(&signed_list.signature, half),
                },
                "{half:?}"
            );
            assert_eq!(
                VerifiedDeviceList::verify(&damaged_list, keys, None).err(),
                Some(RecordError::InvalidSignature),
                "{half:?}"
            );

            let damaged_doc = flipped_identity_doc(&doc, half);
            assert_eq!(
                Signed::<IdentityDoc>::decode(&damaged_doc).expect("canonical"),
                Signed {
                    fields: signed_doc.fields.clone(),
                    signature: flipped_signature(&signed_doc.signature, half),
                },
                "{half:?}"
            );
            assert_eq!(
                VerifiedIdentityDoc::verify(&damaged_doc, keys.account_id(), None, None).err(),
                Some(RecordError::InvalidSignature),
                "{half:?}"
            );

            let damaged_profile = flipped_profile(&profile, half);
            assert_eq!(
                Signed::<Profile>::decode(&damaged_profile).expect("canonical"),
                Signed {
                    fields: signed_profile.fields.clone(),
                    signature: flipped_signature(&signed_profile.signature, half),
                },
                "{half:?}"
            );
            assert_eq!(
                VerifiedProfile::verify(&damaged_profile, keys, None).err(),
                Some(RecordError::InvalidSignature),
                "{half:?}"
            );
        }
    }

    #[test]
    fn a_device_auth_public_key_is_canonical_and_new_on_every_call() {
        let first = device_auth_public_key();
        assert_ne!(
            first,
            device_auth_public_key(),
            "two calls name two devices"
        );
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(&first.serialize()),
            Ok(first)
        );
    }

    #[test]
    fn a_re_signed_device_bundle_verifies_under_the_key_that_signed_it_and_no_other() {
        use crate::device_auth::DeviceAuthSignature;
        use pigeon_proto::directory::{KyberPrekey, SignedPrekey, limits::KYBER_PREKEY_BYTES};

        let key = DeviceAuthKey::generate_for_tests().expect("device key");
        let public = key.public_key().expect("public key");
        let unsigned = DeviceBundle {
            account_id: [1; ACCOUNT_ID_BYTES],
            device_id: 1,
            version: 7,
            registration_id: 9,
            identity_public_key: [2; 33],
            device_auth_public_key: public.serialize(),
            signed_prekey: SignedPrekey {
                id: 3,
                public_key: [4; 33],
                signature: [5; 64],
            },
            kyber_prekey: KyberPrekey {
                id: 6,
                public_key: Box::new([7; KYBER_PREKEY_BYTES]),
                signature: [8; 64],
            },
            signature: [0; 64],
        };

        let signed = re_signed_device_bundle(unsigned.clone(), &key);

        let signature = DeviceAuthSignature::from_bytes(&signed.signature).expect("signature");
        assert_eq!(
            public.verify(DEVICE_BUNDLE_DOMAIN, &signed.signed_fields(), &signature),
            Ok(()),
            "the signature covers the bundle as it stands"
        );
        assert_eq!(
            device_auth_public_key().verify(
                DEVICE_BUNDLE_DOMAIN,
                &signed.signed_fields(),
                &signature
            ),
            Err(crate::error::CryptoError::InvalidSignature),
            "no other key verifies it"
        );
        assert_eq!(
            DeviceBundle {
                signature: [0; 64],
                ..signed
            },
            unsigned,
            "only the signature changed"
        );
    }

    #[test]
    #[should_panic(expected = "cannot build canonical mother payload")]
    fn an_account_of_a_non_canonical_payload_is_refused() {
        let _ = Account::of(&[b'!'; 64]);
    }
}
