// SPDX-License-Identifier: AGPL-3.0-only
//! Verify and reconfirm of a contact (flow F09, spec section 3.2): a real profile
//! on a `SQLCipher` file, accounts and records really signed, the safety number
//! of the real libsignal fingerprint. The trust state is read and written
//! through the store, as a mark of an identity change would write it.

use std::{cell::RefCell, fmt::Write as _};

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    registration_id::RegistrationId,
};
use pigeon_store::correspondents::trust::PqKeyBytes;

use super::*;

const OWNER_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
const CAROL_SEED: &[u8; 64] = b"carolcarolcarolcarolcarolcarolcarolcarolcarolcarolcarolcarol0123";
const PASSWORD: &str = "trust test password";

thread_local! {
    /// What runs between the read and the write of a trust change; empty unless
    /// a test sets it.
    static BEFORE_TRUST_WRITE: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
}

/// Runs the hook of this test, if it set one (taken out while it runs).
pub(super) fn run_before_trust_write_hook() {
    let Some(mut hook) = BEFORE_TRUST_WRITE.take() else {
        return;
    };
    hook();
}

/// Clears the hook when dropped, so a test that sets one leaves none behind even
/// when it panics.
#[must_use = "the hook is cleared as soon as the guard is dropped"]
struct BeforeTrustWriteHook;

impl Drop for BeforeTrustWriteHook {
    fn drop(&mut self) {
        BEFORE_TRUST_WRITE.set(None);
    }
}

fn set_before_trust_write(hook: impl FnMut() + 'static) -> BeforeTrustWriteHook {
    BEFORE_TRUST_WRITE.set(Some(Box::new(hook)));
    BeforeTrustWriteHook
}

/// The profile of the account of [`OWNER_SEED`] and the device that runs it.
struct Scene {
    directory: tempfile::TempDir,
    profile: Profile,
    owner: DeviceAccount,
}

impl Scene {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let profile = Profile::open_or_create(&path, PASSWORD.as_bytes(), OWNER_SEED).unwrap();
        let owner = DeviceAccount::from_seed_bytes(OWNER_SEED, RegistrationId::generate()).unwrap();
        Self {
            directory,
            profile,
            owner,
        }
    }

    /// Another handle on the file of the profile, as another process would be.
    fn other_handle(&self) -> Profile {
        let path = self.directory.path().join("profile.db");
        Profile::sharing_the_file(|| {
            Profile::open_or_create(&path, PASSWORD.as_bytes(), OWNER_SEED)
        })
        .unwrap()
    }

    /// The account of `seed` as a contact of the profile, from records it
    /// really signed.
    fn contact(&self, seed: &[u8; 64]) -> Peer {
        let peer = Peer::new(seed);
        self.profile
            .accept_contact(&peer.id, &peer.doc(1), &peer.list(1, &peer.first_devices()))
            .unwrap();
        peer
    }

    /// Writes the trust state `(verified, conflict, acknowledged)` of `peer`
    /// over the one stored, as a mark or an earlier command would have.
    fn set_state(
        &self,
        peer: &Peer,
        verified: bool,
        conflict: Option<&PqKeyBytes>,
        acknowledged: Option<&PqKeyBytes>,
    ) {
        self.profile
            .set_trust_state_for_tests(&peer.id, verified, conflict, acknowledged);
    }

    /// The bytes stored under the trust record name of `peer`.
    fn stored(&self, peer: &Peer) -> Option<Vec<u8>> {
        self.profile
            .database
            .get(&trust_name(&peer.id))
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }

    fn verify(&self, peer: &Peer, typed: &str) -> Result<(), TrustError> {
        self.profile.verify_contact(&self.owner, &peer.id, typed)
    }

    fn reconfirm(&self, peer: &Peer, typed: &str) -> Result<(), TrustError> {
        self.profile.reconfirm_contact(&self.owner, &peer.id, typed)
    }

    /// The number the contact shows on its own side.
    fn number_of(&self, peer: &Peer) -> SafetyNumber {
        let own = self.owner.identity().unwrap().public_key().unwrap();
        SafetyNumber::between(
            &peer.account.identity().unwrap().public_key().unwrap(),
            &own,
        )
        .unwrap()
    }

    fn trust(&self, peer: &Peer) -> ContactTrust {
        self.profile.contact_trust(&peer.id).unwrap()
    }
}

impl Profile {
    /// Test only: stores the trust state `(verified, conflict, acknowledged)` of
    /// `peer` over the one stored, as a mark of an identity change or an earlier
    /// command would have.
    pub(crate) fn set_trust_state_for_tests(
        &self,
        peer: &AccountId,
        verified: bool,
        conflict: Option<&PqKeyBytes>,
        acknowledged: Option<&PqKeyBytes>,
    ) {
        let current = trust::load(&self.database, peer).unwrap();
        let new = TrustRecord::new(verified, conflict, acknowledged).unwrap();
        trust::replace(&self.database, peer, current.as_ref(), &new).unwrap();
    }
}

fn trust_name(account: &AccountId) -> String {
    let digits = account
        .as_bytes()
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        });
    format!("trust.v1.{digits}")
}

/// A contact of the tests: an account with its first device.
struct Peer {
    account: Account,
    device_key: DeviceAuthKey,
    id: AccountId,
}

impl Peer {
    fn new(seed: &[u8; 64]) -> Self {
        let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
        Self {
            id: account.account_id().unwrap(),
            account,
            device_key: DeviceAuthKey::generate_for_tests().unwrap(),
        }
    }

    fn signed<T>(&self, sign: impl FnOnce(&RecordSigner<'_>) -> T) -> T {
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        sign(&RecordSigner::new(&identity, &identity_pq).unwrap())
    }

    fn doc(&self, version: u64) -> Vec<u8> {
        self.signed(|signer| {
            signer
                .identity_doc(version, network_ids(&[b"public".to_vec()]).unwrap())
                .unwrap()
        })
    }

    fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signed(|signer| crate::test_signing::device_list(signer, version, devices).unwrap())
    }

    fn first_devices(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(
                self.account.device_id(),
                self.device_key.public_key().unwrap(),
            )
            .unwrap();
        devices
    }
}

/// The ML-DSA-65 key of the account of `seed`: the key another identity of a
/// contact would carry.
fn pq_key_of(seed: &[u8; 64]) -> PqKeyBytes {
    *Account::from_seed_bytes(seed, RegistrationId::generate())
        .unwrap()
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes()
}

#[test]
fn verify_accepts_the_spaced_form_and_the_bare_digits() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let bob = scene.contact(BOB_SEED);

    scene
        .verify(&alice, &scene.number_of(&alice).to_string())
        .unwrap();
    scene.verify(&bob, scene.number_of(&bob).digits()).unwrap();

    assert!(scene.trust(&alice).verified());
    assert!(scene.trust(&bob).verified());
    assert!(!scene.trust(&alice).changed());
}

#[test]
fn a_wrong_digit_records_nothing_and_its_error_holds_no_digit() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let mut digits = scene.number_of(&alice).digits().to_owned();
    let last = digits.pop().unwrap();
    digits.push(if last == '0' { '1' } else { '0' });

    let refused = scene.verify(&alice, &digits).unwrap_err();

    assert_eq!(refused, TrustError::NumberMismatch);
    assert_eq!(scene.stored(&alice), None);
    assert_eq!(scene.trust(&alice), ContactTrust::default());
    let printed = format!("{refused} {refused:?}");
    assert!(!printed.chars().any(|character| character.is_ascii_digit()));
}

#[test]
fn verify_refuses_a_tab_a_no_break_space_a_fullwidth_digit_and_59_or_61_digits() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let digits = scene.number_of(&alice).digits().to_owned();
    let (head, tail) = digits.split_at(30);
    let mut fullwidth = digits.clone();
    fullwidth.pop();
    fullwidth.push('\u{ff10}');
    let refused = [
        format!("{head}\t{tail}"),
        format!("{head}\u{a0}{tail}"),
        fullwidth,
        digits[..59].to_owned(),
        format!("{digits}0"),
        String::new(),
        " ".repeat(120),
    ];

    for typed in &refused {
        assert_eq!(scene.verify(&alice, typed), Err(TrustError::NumberMismatch));
    }

    assert_eq!(scene.stored(&alice), None);
}

#[test]
fn an_absent_record_reads_unverified() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let stranger = Peer::new(BOB_SEED);

    assert_eq!(scene.trust(&alice), ContactTrust::default());
    assert!(!scene.trust(&alice).verified());
    assert!(!scene.trust(&alice).changed());
    assert_eq!(
        scene.profile.contact_trust(&stranger.id),
        Ok(ContactTrust::default())
    );
}

#[test]
fn a_malformed_trust_record_is_a_typed_error_and_never_unverified() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let damaged = [1_u8, 1, 0, 0, 0];
    scene
        .profile
        .database
        .put(&trust_name(&alice.id), &damaged)
        .unwrap();
    let malformed = SdkError::Store(StoreError::TrustMalformed);

    assert_eq!(
        scene.profile.contact_trust(&alice.id),
        Err(malformed.clone())
    );
    let number = scene.number_of(&alice).to_string();
    assert_eq!(
        scene.verify(&alice, &number),
        Err(TrustError::Sdk(malformed.clone()))
    );
    assert_eq!(
        scene.reconfirm(&alice, &number),
        Err(TrustError::Sdk(malformed))
    );
    assert_eq!(scene.stored(&alice), Some(damaged.to_vec()));
}

#[test]
fn reconfirm_with_a_wrong_number_writes_nothing_and_stays_changed() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    scene.set_state(&alice, true, Some(&pq_key_of(BOB_SEED)), None);
    let before = scene.stored(&alice);
    let wrong = scene.number_of(&scene.contact(CAROL_SEED)).to_string();

    assert_eq!(
        scene.reconfirm(&alice, &wrong),
        Err(TrustError::NumberMismatch)
    );

    assert_eq!(scene.stored(&alice), before);
    assert!(scene.trust(&alice).changed());
    assert!(scene.trust(&alice).verified());
}

#[test]
fn reconfirm_clears_changed_keeps_verified_and_acknowledges_the_key() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let changed_key = pq_key_of(BOB_SEED);
    scene.set_state(&alice, true, Some(&changed_key), None);
    assert_eq!(
        scene.trust(&alice),
        ContactTrust {
            verified: true,
            changed: true
        }
    );

    scene
        .reconfirm(&alice, &scene.number_of(&alice).to_string())
        .unwrap();

    assert_eq!(
        scene.trust(&alice),
        ContactTrust {
            verified: true,
            changed: false
        }
    );
    let stored = trust::load(&scene.profile.database, &alice.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.conflict(), None);
    assert_eq!(stored.acknowledged(), Some(&changed_key));
}

#[test]
fn reconfirm_of_an_unverified_changed_contact_verifies_it() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    scene.set_state(&alice, false, Some(&pq_key_of(BOB_SEED)), None);

    scene
        .reconfirm(&alice, scene.number_of(&alice).digits())
        .unwrap();

    assert_eq!(
        scene.trust(&alice),
        ContactTrust {
            verified: true,
            changed: false
        }
    );
}

#[test]
fn a_mark_between_the_read_and_the_write_of_reconfirm_is_a_retry_and_keeps_changed() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let first_key = pq_key_of(BOB_SEED);
    let second_key = pq_key_of(CAROL_SEED);
    scene.set_state(&alice, true, Some(&first_key), None);
    let other = scene.other_handle();
    let account = alice.id;
    let _hook = set_before_trust_write(move || {
        // The other handle marks another conflicting key after this one read.
        other.set_trust_state_for_tests(&account, true, Some(&second_key), None);
    });

    let outcome = scene.reconfirm(&alice, &scene.number_of(&alice).to_string());

    assert_eq!(outcome, Err(TrustError::Retry));
    let stored = trust::load(&scene.profile.database, &alice.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.conflict(), Some(&second_key));
    assert_eq!(stored.acknowledged(), None);
    assert!(scene.trust(&alice).changed());
}

#[test]
fn a_mark_between_the_read_and_the_write_of_verify_is_a_retry() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let key = pq_key_of(BOB_SEED);
    let other = scene.other_handle();
    let account = alice.id;
    let _hook = set_before_trust_write(move || {
        other.set_trust_state_for_tests(&account, false, Some(&key), None);
    });

    let outcome = scene.verify(&alice, &scene.number_of(&alice).to_string());

    assert_eq!(outcome, Err(TrustError::Retry));
    assert_eq!(
        scene.trust(&alice),
        ContactTrust {
            verified: false,
            changed: true
        }
    );
}

#[test]
fn the_number_is_unchanged_by_a_revocation_a_newer_list_and_a_newer_doc_of_the_same_keys() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let before = scene.number_of(&alice).digits().to_owned();
    let second = DeviceAuthKey::generate_for_tests().unwrap();
    let mut devices = alice.first_devices();
    devices
        .add(
            pigeon_crypto::device::DeviceId::new(2).unwrap(),
            second.public_key().unwrap(),
        )
        .unwrap();
    devices.revoke(&second.public_key().unwrap()).unwrap();

    scene
        .profile
        .accept_contact(&alice.id, &alice.doc(2), &alice.list(2, &devices))
        .unwrap();

    let contact = scene.profile.contact(&alice.id).unwrap().unwrap();
    let own = scene.owner.identity().unwrap().public_key().unwrap();
    let after =
        SafetyNumber::between(&own, contact.identity_doc().keys().identity_public_key()).unwrap();
    assert_eq!(after.digits(), before);
    scene.verify(&alice, &before).unwrap();
    assert!(scene.trust(&alice).verified());
}

#[test]
fn a_new_account_of_the_same_person_starts_unverified() {
    let scene = Scene::new();
    let old_account = scene.contact(ALICE_SEED);
    scene
        .verify(&old_account, &scene.number_of(&old_account).to_string())
        .unwrap();

    let new_account = scene.contact(CAROL_SEED);

    assert!(scene.trust(&old_account).verified());
    assert_eq!(scene.trust(&new_account), ContactTrust::default());
    assert_eq!(scene.stored(&new_account), None);
}

#[test]
fn verify_of_a_changed_contact_is_refused_and_points_to_reconfirm() {
    let scene = Scene::new();
    let verified = scene.contact(ALICE_SEED);
    let unverified = scene.contact(BOB_SEED);
    scene.set_state(&verified, true, Some(&pq_key_of(CAROL_SEED)), None);
    scene.set_state(&unverified, false, Some(&pq_key_of(CAROL_SEED)), None);
    let before = (scene.stored(&verified), scene.stored(&unverified));

    for peer in [&verified, &unverified] {
        let outcome = scene.verify(peer, &scene.number_of(peer).to_string());
        assert_eq!(outcome, Err(TrustError::ReconfirmRequired));
        assert!(scene.trust(peer).changed());
    }

    assert_eq!(before, (scene.stored(&verified), scene.stored(&unverified)));
}

#[test]
fn reconfirm_of_a_contact_that_is_not_changed_is_refused() {
    let scene = Scene::new();
    let fresh = scene.contact(ALICE_SEED);
    let verified = scene.contact(BOB_SEED);
    scene
        .verify(&verified, &scene.number_of(&verified).to_string())
        .unwrap();

    for peer in [&fresh, &verified] {
        let outcome = scene.reconfirm(peer, &scene.number_of(peer).to_string());
        assert_eq!(outcome, Err(TrustError::NotChanged));
    }

    assert_eq!(scene.stored(&fresh), None);
    assert!(scene.trust(&verified).verified());
}

#[test]
fn verify_and_reconfirm_of_an_account_without_a_contact_are_refused() {
    let scene = Scene::new();
    let stranger = Peer::new(ALICE_SEED);
    let number = scene.number_of(&stranger).to_string();

    assert_eq!(
        scene.verify(&stranger, &number),
        Err(TrustError::NotAContact)
    );
    assert_eq!(
        scene.reconfirm(&stranger, &number),
        Err(TrustError::NotAContact)
    );
    assert_eq!(scene.stored(&stranger), None);
}

#[test]
fn verifying_a_reconfirmed_contact_again_keeps_the_acknowledged_key() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let key = pq_key_of(BOB_SEED);
    scene.set_state(&alice, true, None, Some(&key));
    let before = scene.stored(&alice);

    scene
        .verify(&alice, &scene.number_of(&alice).to_string())
        .unwrap();

    assert_eq!(scene.stored(&alice), before);
}

/// A contact card naming `peer`'s account and one node: only its claim is read.
fn card_of(peer: &Peer) -> ContactCard {
    ContactCard::new(
        &peer.id,
        &[
            "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA"
                .to_owned(),
        ],
    )
    .unwrap()
}

/// The bytes stored under the contact record name of `peer`.
fn stored_contact(scene: &Scene, peer: &Peer) -> Option<Vec<u8>> {
    let name = trust_name(&peer.id).replacen("trust.v1.", "contact.v1.", 1);
    scene
        .profile
        .database
        .get(&name)
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

#[test]
fn the_held_contact_of_a_card_is_its_account_and_verify_through_it_marks_that_contact_only() {
    let scene = Scene::new();
    let alice = scene.contact(mothers::provisioning_a());
    let bob = scene.contact(mothers::provisioning_b());

    let found = scene.profile.held_contact_account(&card_of(&bob)).unwrap();

    assert_eq!(found, Some(bob.id));
    scene
        .profile
        .verify_contact(
            &scene.owner,
            &found.unwrap(),
            &scene.number_of(&bob).to_string(),
        )
        .unwrap();
    assert!(scene.trust(&bob).verified());
    assert_eq!(scene.trust(&alice), ContactTrust::default());
    assert_eq!(scene.stored(&alice), None);
}

#[test]
fn a_card_of_an_account_the_profile_does_not_hold_finds_nothing_and_writes_nothing() {
    let scene = Scene::new();
    let alice = scene.contact(mothers::provisioning_a());
    let stranger = Peer::new(mothers::provisioning_c());
    let snapshot = |scene: &Scene| {
        [&alice, &stranger].map(|peer| (scene.stored(peer), stored_contact(scene, peer)))
    };
    let before = snapshot(&scene);

    let found = scene
        .profile
        .held_contact_account(&card_of(&stranger))
        .unwrap();

    assert_eq!(found, None);
    assert_eq!(snapshot(&scene), before);
    assert!(before[0].1.is_some(), "the held contact is stored");
}
