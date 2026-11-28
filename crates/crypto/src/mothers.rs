// SPDX-License-Identifier: AGPL-3.0-only
//! Test mothers: the fixed test seeds that the tests of every crate share, with
//! real derivations.
//!
//! Why: the tests of `pigeon-crypto`, `pigeon-node`, `pigeon-sdk` and the other
//! crates each spelled their own copy of the ADR 0001 section 2.4 vector seeds.
//! One source keeps the accounts of a test the same across crates and keeps the
//! seeds out of the product code.
//!
//! Compiled only with the `test-support` feature, which a product build never
//! enables: `tools/dev/product-artifact-check.sh` lists this module in
//! `PAC_MARKERS` and fails a product build whose artifacts carry its symbols.
//! Every public function and method is non-generic and `#[inline(never)]`, so its
//! mangled path (`7mothers`) survives in every artifact that contains it; the
//! seed bytes are private constants, which emit no symbol of their own. The
//! payload functions are `const`, so a test crate can name a seed in a `const`
//! of its own; the function is still compiled into the library, so the marker
//! still finds it.
//!
//! # Invariants
//!
//! - No fake cryptography: every [`Seed`] comes through the product parser
//!   [`Seed::from_provisioning`] (exact length, canonical alphabet), and its
//!   keys come from the product derivations [`Seed::identity`] and
//!   [`Seed::identity_pq`].
//! - No new constructor: nothing here takes key bytes, a random generator or a
//!   cost parameter, and nothing here reads the environment.
//! - No ban is bypassed: no function here calls a path that the `clippy.toml`
//!   of any member disallows (methods or types), so a test of another crate
//!   cannot reach a banned signer, verifier or session step through a mother.
//! - The five seeds give five different accounts (the unit tests below). A, B
//!   and C are the ADR 0001 section 2.4 vectors; D and E are plain fixed
//!   strings with no known-answer value, for tests that need more accounts.
//! - An account's keys come only from [`RecordSigner::new`] over the two keys of
//!   one seed, so the `AccountId` of a mother is the product's (spec section
//!   3.13.7), never a hex literal or a pairing of keys from two seeds.

use crate::error::{RecordError, SeedError};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_pq::{IdentityPqKey, IdentityPqPublicKey};
use crate::identity_records::{AccountKeys, RecordSigner};
use crate::seed::Seed;

/// ADR 0001 section 2.4 vector 1 seed. A test string, not an account.
const SEED_A: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// ADR 0001 section 2.4 vector 2 seed.
const SEED_B: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
/// ADR 0001 section 2.4 vector 3 seed (all `0`).
const SEED_C: &[u8; 64] = b"0000000000000000000000000000000000000000000000000000000000000000";
/// Test account D: a plain fixed provisioning string, not an ADR vector (no
/// known-answer value is pinned to it). The seed of the `DAVE_SEED` of the
/// `pigeon-sdk` conflict tests, so those can move here with no value change.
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
/// [`RecordError::Internal`] if a derivation fails; none for this constant.
#[inline(never)]
pub fn account_keys_a() -> Result<AccountKeys, RecordError> {
    account_keys_of(SEED_A)
}

/// The keys and the `AccountId` of test account B (see [`account_keys_a`]).
///
/// # Errors
/// [`RecordError::Internal`] if a derivation fails; none for this constant.
#[inline(never)]
pub fn account_keys_b() -> Result<AccountKeys, RecordError> {
    account_keys_of(SEED_B)
}

/// The keys and the `AccountId` of test account C (see [`account_keys_a`]).
///
/// # Errors
/// [`RecordError::Internal`] if a derivation fails; none for this constant.
#[inline(never)]
pub fn account_keys_c() -> Result<AccountKeys, RecordError> {
    account_keys_of(SEED_C)
}

/// The keys and the `AccountId` of test account D (see [`account_keys_a`]).
///
/// # Errors
/// [`RecordError::Internal`] if a derivation fails; none for this constant.
#[inline(never)]
pub fn account_keys_d() -> Result<AccountKeys, RecordError> {
    account_keys_of(SEED_D)
}

/// The keys and the `AccountId` of test account E (see [`account_keys_a`]).
///
/// # Errors
/// [`RecordError::Internal`] if a derivation fails; none for this constant.
#[inline(never)]
pub fn account_keys_e() -> Result<AccountKeys, RecordError> {
    account_keys_of(SEED_E)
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

/// `result`, or a panic that names `what` and carries no error text: a mother
/// account that cannot be built fails the test, and the cause could hold key
/// material.
fn built<T, E>(result: Result<T, E>, what: &str) -> T {
    let Ok(value) = result else {
        panic!("cannot build {what}");
    };
    value
}

/// `RecordSigner::new(&seed.identity()?, &seed.identity_pq()?).keys()` of the
/// seed `provisioning`.
fn account_keys_of(provisioning: &[u8; 64]) -> Result<AccountKeys, RecordError> {
    let seed = Seed::from_provisioning(provisioning).map_err(|_| RecordError::Internal)?;
    let identity = seed.identity().map_err(|_| RecordError::Internal)?;
    let identity_pq = seed.identity_pq().map_err(|_| RecordError::Internal)?;
    Ok(RecordSigner::new(&identity, &identity_pq)?.keys().clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{AccountId, IdentityPqKeyHash};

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
    #[should_panic(expected = "cannot build canonical mother payload")]
    fn an_account_of_a_non_canonical_payload_is_refused() {
        let _ = Account::of(&[b'!'; 64]);
    }
}
