// SPDX-License-Identifier: AGPL-3.0-only
//! Verify and reconfirm of a contact (flow F09, spec section 3.2): a real profile
//! on a `SQLCipher` file, accounts and records really signed, the safety number
//! of the real libsignal fingerprint. The trust state is read and written
//! through the store, as a mark of an identity change would write it.

use crate::identifiers::RegistrationId as SdkRegistrationId;
use std::fmt::Write as _;

use pigeon_core::{contacts::trust::TrustState, registration::network_ids};
use pigeon_crypto::work_count;
use pigeon_crypto::{
    device_auth::DeviceAuthKey, identity_records::RecordSigner, mothers,
    registration_id::RegistrationId, safety_number::SafetyNumber,
};
use pigeon_store::correspondents::trust::{PqKeyBytes, encode_state};

use crate::hook_slot::{self, Armed, Hook, HookSlot};
use crate::test_profile_net::Peer;

use super::*;
use crate::test_support::seed::pq_key_of;
use pigeon_store::error::ContactError;

use crate::error::StoreCause;

const OWNER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_d();
const ALICE_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const CAROL_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_e();
const PASSWORD: &str = "trust test password";

thread_local! {
    /// What runs between the read and the write of a trust change; empty unless
    /// a test sets it.
    static BEFORE_TRUST_WRITE: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Runs the hook of this test, if it set one, and drops it: the gap fires once.
pub(super) fn run_before_trust_write_hook() {
    hook_slot::run_once(&BEFORE_TRUST_WRITE, |mut hook| hook());
}

fn set_before_trust_write(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_TRUST_WRITE, Box::new(hook))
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
        let owner = DeviceAccount::from_seed_bytes(
            OWNER_SEED,
            SdkRegistrationId::from_crypto(RegistrationId::generate()),
        )
        .unwrap();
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
            .accept_contact_crypto(
                &peer.account_id(),
                &peer.identity_doc(),
                &peer.device_list(1, &peer.first_devices()),
            )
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
        self.profile.set_trust_state_for_tests(
            &peer.account_id(),
            verified,
            conflict,
            acknowledged,
        );
    }

    /// The bytes stored under the trust record name of `peer`.
    fn stored(&self, peer: &Peer) -> Option<Vec<u8>> {
        self.profile
            .database
            .get(&trust_name(&peer.account_id()))
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }

    fn verify(&self, peer: &Peer, typed: &str) -> Result<(), TrustError> {
        self.profile
            .verify_contact_crypto(&self.owner, &peer.account_id(), typed)
    }

    fn reconfirm(&self, peer: &Peer, typed: &str) -> Result<(), TrustError> {
        self.profile
            .reconfirm_contact_crypto(&self.owner, &peer.account_id(), typed)
    }

    /// The number the contact shows on its own side, from both accounts' keys.
    fn number_of(&self, peer: &Peer) -> SafetyNumber {
        let own = self.owner.account().keys().unwrap();
        SafetyNumber::between(peer.account.keys().unwrap(), own).unwrap()
    }

    fn trust(&self, peer: &Peer) -> ContactTrust {
        self.profile
            .contact_trust_crypto(&peer.account_id())
            .unwrap()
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
        let new = TrustState::new(verified, conflict, acknowledged).unwrap();
        self.database
            .put(&trust_name(peer), &encode_state(&new))
            .unwrap();
    }

    /// Test only: replaces the trust record of `peer` by bytes the store never
    /// writes, as damage on disk would.
    pub(crate) fn damage_trust_record_for_tests(&self, peer: &AccountId) {
        self.database
            .put(&trust_name(peer), &DAMAGED_TRUST_RECORD)
            .unwrap();
    }
}

/// A trust record that is not canonical: a format byte and a state the encoder
/// never writes.
const DAMAGED_TRUST_RECORD: [u8; 5] = [1, 1, 0, 0, 0];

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

/// The `IdentityDoc` of `peer` at `version`.
fn doc_at(peer: &Peer, version: u64) -> Vec<u8> {
    peer.signed(|signer| {
        signer
            .identity_doc(version, network_ids(&[b"public".to_vec()]).unwrap(), None)
            .unwrap()
    })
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
        scene.profile.contact_trust_crypto(&stranger.account_id()),
        Ok(ContactTrust::default())
    );
}

#[test]
fn a_malformed_trust_record_is_a_typed_error_and_never_unverified() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let damaged = DAMAGED_TRUST_RECORD;
    scene
        .profile
        .damage_trust_record_for_tests(&alice.account_id());
    let malformed = SdkError::Store(StoreCause(StoreError::Contact(
        ContactError::TrustMalformed,
    )));

    assert_eq!(
        scene.profile.contact_trust_crypto(&alice.account_id()),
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
fn a_mark_between_the_read_and_the_write_of_reconfirm_is_a_retry_and_keeps_changed() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let first_key = pq_key_of(BOB_SEED);
    let second_key = pq_key_of(CAROL_SEED);
    scene.set_state(&alice, true, Some(&first_key), None);
    let other = scene.other_handle();
    let account = alice.account_id();
    let _hook = set_before_trust_write(move || {
        // The other handle marks another conflicting key after this one read.
        other.set_trust_state_for_tests(&account, true, Some(&second_key), None);
    });

    let outcome = scene.reconfirm(&alice, &scene.number_of(&alice).to_string());

    assert_eq!(outcome, Err(TrustError::Retry));
    let read = trust::load(&scene.profile.database, &alice.account_id()).unwrap();
    let stored = read.state().unwrap();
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
    let account = alice.account_id();
    let _hook = set_before_trust_write(move || {
        other.set_trust_state_for_tests(&account, false, Some(&key), None);
    });

    let outcome = scene.verify(&alice, &scene.number_of(&alice).to_string());

    assert_eq!(outcome, Err(TrustError::Retry));
    assert_eq!(
        scene.trust(&alice),
        ContactTrust {
            verified: false,
            changed: true,
            send_warns: true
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
        .accept_contact_crypto(
            &alice.account_id(),
            &doc_at(&alice, 2),
            &alice.device_list(2, &devices),
        )
        .unwrap();

    let contact = scene
        .profile
        .contact_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    let own = scene.owner.account().keys().unwrap();
    let after = SafetyNumber::between(own, contact.identity_doc_crypto().keys()).unwrap();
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
    ContactCard::new_crypto(
        &peer.account_id(),
        &[
            "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA"
                .to_owned(),
        ],
    )
    .unwrap()
}

/// The bytes stored under the contact record name of `peer`.
fn stored_contact(scene: &Scene, peer: &Peer) -> Option<Vec<u8>> {
    let name = trust_name(&peer.account_id()).replacen("trust.v1.", "contact.v1.", 1);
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

    let found = scene
        .profile
        .held_contact_account_crypto(&card_of(&bob))
        .unwrap();

    assert_eq!(found, Some(bob.account_id()));
    scene
        .profile
        .verify_contact_crypto(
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
        .held_contact_account_crypto(&card_of(&stranger))
        .unwrap();

    assert_eq!(found, None);
    assert_eq!(snapshot(&scene), before);
    assert!(before[0].1.is_some(), "the held contact is stored");
}

#[test]
fn a_claim_of_a_held_account_gives_that_account_and_an_unknown_claim_gives_none() {
    let scene = Scene::new();
    scene.contact(ALICE_SEED);
    let bob = scene.contact(BOB_SEED);
    let stranger = Peer::new(CAROL_SEED);
    let claimed = |peer: &Peer| {
        scene
            .profile
            .held_account_of_claim(peer.account_id().as_bytes())
            .unwrap()
    };

    assert_eq!(
        claimed(&bob),
        Some(SdkAccountId::from_crypto(bob.account_id()))
    );
    assert_eq!(claimed(&stranger), None);
}

#[test]
fn the_sdk_names_of_the_contact_entries_read_and_write_what_the_lower_ones_do() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let stranger = Peer::new(CAROL_SEED);
    let sdk_alice = crate::identifiers::AccountId::from_crypto(alice.account_id());
    let sdk_stranger = crate::identifiers::AccountId::from_crypto(stranger.account_id());
    let number = scene.number_of(&alice).to_string();

    assert!(scene.profile.contact(&sdk_alice).unwrap().is_some());
    assert!(scene.profile.contact(&sdk_stranger).unwrap().is_none());
    assert_eq!(
        scene.profile.contact_trust(&sdk_alice).unwrap(),
        ContactTrust::default()
    );
    assert_eq!(
        scene
            .profile
            .held_contact_account(&card_of(&alice))
            .unwrap(),
        Some(sdk_alice)
    );
    assert_eq!(
        scene
            .profile
            .held_contact_account(&card_of(&stranger))
            .unwrap(),
        None
    );

    scene
        .profile
        .verify_contact(&scene.owner, &sdk_alice, &number)
        .unwrap();

    assert!(scene.profile.contact_trust(&sdk_alice).unwrap().verified());
    assert!(scene.trust(&alice).verified());
    assert_eq!(
        scene
            .profile
            .reconfirm_contact(&scene.owner, &sdk_alice, &number),
        Err(TrustError::NotChanged)
    );
    assert_eq!(
        scene
            .profile
            .verify_contact(&scene.owner, &sdk_stranger, &number),
        Err(TrustError::NotAContact)
    );
}

fn sdk_id(peer: &Peer) -> SdkAccountId {
    SdkAccountId::from_crypto(peer.account_id())
}

#[test]
fn the_number_of_a_held_contact_is_the_one_both_sides_compute_and_the_one_verify_takes() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);

    let shown = scene
        .profile
        .contact_safety_number(&scene.owner, &sdk_id(&alice))
        .unwrap();

    assert_eq!(shown.digits(), scene.number_of(&alice).digits());
    assert_eq!(shown.to_string(), scene.number_of(&alice).to_string());
    scene.verify(&alice, &shown.to_string()).unwrap();
    assert!(scene.trust(&alice).verified());
}

#[test]
fn reading_the_number_hashes_one_number_and_writes_nothing() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let own = scene.owner.account().keys().unwrap();
    work_count::reset();
    SafetyNumber::between(own, alice.account.keys().unwrap()).unwrap();
    let one_number = work_count::take().hashed_bytes;
    assert!(one_number > 0, "the counter sees a number");
    // Loading the contact verifies its records again, which hashes too.
    scene.profile.contact_crypto(&alice.account_id()).unwrap();
    let loading = work_count::take().hashed_bytes;

    scene
        .profile
        .contact_safety_number(&scene.owner, &sdk_id(&alice))
        .unwrap();

    assert_eq!(work_count::take().hashed_bytes, loading + one_number);
    assert_eq!(scene.stored(&alice), None);
    assert_eq!(scene.trust(&alice), ContactTrust::default());
}

#[test]
fn a_peer_with_no_held_contact_has_no_number() {
    let scene = Scene::new();
    scene.contact(ALICE_SEED);
    let stranger = Peer::new(BOB_SEED);

    let refused = scene
        .profile
        .contact_safety_number(&scene.owner, &sdk_id(&stranger));

    assert_eq!(refused.unwrap_err(), TrustError::NotAContact);
}

#[test]
fn two_contacts_with_the_same_classical_key_and_other_post_quantum_keys_show_other_strings() {
    use pigeon_crypto::identity_records::identity_doc::account_of_doc;

    let scene = Scene::new();
    let honest = scene.contact(ALICE_SEED);
    // The account of the classical key of `honest` with the post-quantum key of another seed,
    // self-consistent under its own account (the mode (b) of the conflicting signer).
    let identity = honest.account.identity().unwrap();
    let foreign_pq = Peer::new(BOB_SEED).account.identity_pq().unwrap();
    let shared_doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &identity,
        &foreign_pq,
        1,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap();
    let shared_id = account_of_doc(&shared_doc).unwrap();
    let shared_list = RecordSigner::shared_classical_key_device_list_for_tests(
        &identity,
        &foreign_pq,
        1,
        &honest.first_devices(),
    )
    .unwrap();
    let shared = scene
        .profile
        .accept_contact_crypto(&shared_id, &shared_doc, &shared_list)
        .expect("shared");
    assert_ne!(honest.account_id(), shared_id, "another account");
    assert_eq!(
        honest.account.keys().unwrap().identity_public_key(),
        shared.identity_doc_crypto().keys().identity_public_key(),
        "the same classical key"
    );

    let number_of = |id: AccountId| {
        scene
            .profile
            .contact_safety_number(&scene.owner, &SdkAccountId::from_crypto(id))
            .unwrap()
    };

    assert_ne!(
        number_of(honest.account_id()).digits(),
        number_of(shared_id).digits()
    );
}

#[test]
fn a_send_warns_exactly_when_the_core_send_gate_says_warn() {
    let scene = Scene::new();
    let alice = scene.contact(ALICE_SEED);
    let key = pq_key_of(BOB_SEED);
    let warns = |scene: &Scene| scene.trust(&alice).send_warns();

    assert!(!warns(&scene), "no record");
    scene.set_state(&alice, true, None, None);
    assert!(!warns(&scene), "verified, not changed");
    scene.set_state(&alice, false, Some(&key), None);
    assert!(warns(&scene), "changed, never verified");
    scene.set_state(&alice, true, Some(&key), None);
    assert!(
        !warns(&scene),
        "verified and changed is blocked, not warned"
    );
    assert_eq!(
        scene.profile.send_gate(&alice.account_id()),
        Err(SdkError::VerifiedIdentityChanged)
    );
}
