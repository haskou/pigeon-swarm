// SPDX-License-Identifier: AGPL-3.0-only
//! The grant a sibling device sends is kept on a bound record, with the holder
//! from the held own list (spec section 4.5.5, "own-device" paragraph; card
//! PS-1310, holder SL-HOLD-PS810 item 3, tests R1, R2 and R4 to R7). Real
//! profiles of one account, real libsignal sessions, real signed lists and real
//! grants; the only double is the directory connection. The steps 1 to 4 are
//! shown on the open (what it holds), the steps 5 and 6 on the keep that the
//! receiver makes (`messenger/receiver/tests/own_grant_keep.rs` shows the
//! receiver's side of step 5).

use crate::mailbox_vault::MailboxVault as _;
use crate::profile::environment::DraftEnvironment;
use pigeon_core::{
    outbound::{OutboundConversation, SendingDevice},
    payload::{OutgoingOwnGrant, OutgoingPayload},
};
use pigeon_crypto::{
    log_forms::Watched, mailbox_write_key::MailboxWriteKey, mothers, write_grant::WriteGrant,
};
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::received_grants;

use super::{
    confirmation::serve_list,
    grants::{held_grant, held_grant_confirmation::identifiers_of, with_mailbox},
    own_support::*,
    revoked_support::*,
    *,
};
use crate::{
    peer::fetch_verified_bundle,
    profile::{
        devices::grants::gate::{BeforeKeep, Held, HeldOwnGrant, set_before_own_grant_keep},
        tests::log_capture::Capture,
    },
};

/// The mailbox of every grant of these tests: the one of `received_grant` in
/// `grants.rs`, uniform as that fixture is. The log check watches its first and
/// last twelve bytes in every form, so a print of a part of it is found too.
const GRANT_MAILBOX: [u8; 32] = [7; 32];

/// A grant of the mailbox [`GRANT_MAILBOX`] in the network `name` at `version`,
/// with a fresh write key.
fn grant_in(name: &[u8], version: u64) -> WriteGrant {
    WriteGrant::new(
        NetworkId::new(name.to_vec()).unwrap(),
        MailboxId::new(GRANT_MAILBOX),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        version,
    )
}

/// `from` seals a first or later message for the device of `to` that carries a
/// batch of exactly `entries`, however the entries name their sender: what a
/// sibling that breaks the rule of the keep would send. The send path of the
/// product writes one honest entry only.
async fn batch_send(from: &Party, to: &mut Party, entries: &[OutgoingOwnGrant<'_>]) -> Vec<u8> {
    let keys = from.account.keys().unwrap();
    let holder = from
        .profile
        .own_holder(to.account.device_id())
        .unwrap()
        .unwrap();
    let fetched = fetch_verified_bundle(&mut to.served, &from.account_id(), keys, &holder)
        .await
        .unwrap();
    let mut conversation = OutboundConversation::start_to_device(
        &from.account,
        &holder,
        &fetched.bundle,
        fetched.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap();
    let records = from
        .profile
        .published_records(&from.account_id())
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    let sending = SendingDevice::new(
        from.profile.device().auth_key(),
        records.device_list(),
        identity_doc,
        device_list,
    )
    .unwrap();
    conversation
        .seal_from_device(
            &OutgoingPayload::own_grant_batch(entries),
            SizeClass::MailboxPut,
            &sending,
        )
        .unwrap()
}

/// The entry that names `from` honestly.
fn honest<'grant>(from: &Party, grant: &'grant WriteGrant) -> OutgoingOwnGrant<'grant> {
    OutgoingOwnGrant::new(&from.account_id(), &key_of(from), grant)
}

/// `to` opens `blob` with a fresh inbox the way the receiver does: the text and
/// what the open held.
fn opens_holding(to: &Party, blob: &[u8]) -> (Received, Option<Held>) {
    to.profile
        .inbox(clock())
        .open_from(&to.account, blob, BlobSource::Mailbox)
        .unwrap()
}

/// The sibling's grant an open held; the test fails when it held none or a
/// correspondent's.
fn held_own(held: Option<Held>) -> HeldOwnGrant {
    match held {
        Some(Held::Own(held)) => held,
        Some(Held::Correspondent(_)) => panic!("a correspondent's grant was held"),
        None => panic!("no grant was held"),
    }
}

/// The version of the grant `to` keeps from the device of `from` in `public`.
fn kept(to: &Party, from: &Party) -> Option<u64> {
    held_grant(to, &from.remote(), b"public")
}

/// Two siblings, where `two` has a mailbox in `public` and `one` sent it the
/// first message that carries the grant of its mailbox, which `two` opened:
/// the grant is held, not yet kept.
struct Opened {
    siblings: Siblings,
    held: HeldOwnGrant,
}

async fn two_holds_the_grant_of_one() -> Opened {
    let mut siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    let blob = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();
    let (received, held) = opens_holding(&siblings.two, &blob);
    assert!(matches!(received, Received::Control));
    Opened {
        held: held_own(held),
        siblings,
    }
}

// R1

#[tokio::test]
async fn a_sibling_grant_on_a_bound_record_is_kept_and_the_record_stays_0x01() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    assert_eq!(kept(two, one), None, "the open alone stores nothing");
    two.profile.mark_own_list_served_for_a_test();

    two.profile.keep_own_grant(held);

    assert_eq!(kept(two, one), Some(1));
    assert_eq!(two.row_for(one).unwrap()[0], BOUND_NOT_CONFIRMED);
    assert_no_own_contact_or_trust(two);
}

#[tokio::test]
async fn a_message_of_the_sibling_on_an_established_record_holds_its_grant_too() {
    let Opened { mut siblings, held } = two_holds_the_grant_of_one().await;
    drop(held);
    // After the first reply, no message carries the first-message wrapper.
    let reply = sibling_send(&siblings.two, &mut siblings.one)
        .await
        .unwrap();
    open(&siblings.one, &reply).unwrap();
    let blob = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();
    assert!(!starts_session(&blob), "a message on the stored record");

    let (received, held) = opens_holding(&siblings.two, &blob);

    assert!(matches!(received, Received::Control));
    two_keeps(&siblings.two, held_own(held));
    assert_eq!(kept(&siblings.two, &siblings.one), Some(1));
}

/// `two` keeps `held` after a list served in this open.
fn two_keeps(two: &Party, held: HeldOwnGrant) {
    two.profile.mark_own_list_served_for_a_test();
    two.profile.keep_own_grant(held);
}

// R2

/// `batch` is what `one` sends to `two`; `two` opens it: the message is a
/// control message whatever the batch holds, and the open holds no grant.
async fn assert_dropped(mut siblings: Siblings, batch: &[OutgoingOwnGrant<'_>]) {
    let blob = batch_send(&siblings.one, &mut siblings.two, batch).await;

    let (received, held) = opens_holding(&siblings.two, &blob);

    assert!(matches!(received, Received::Control), "the message stands");
    assert!(held.is_none(), "no grant is held");
    assert_eq!(kept(&siblings.two, &siblings.one), None);
    assert_eq!(held_grant_count(&siblings.two), 0);
}

/// How many grants `owner` holds, from any sender.
fn held_grant_count(owner: &Party) -> usize {
    received_grants::held(&owner.profile.database)
        .unwrap()
        .len()
}

#[tokio::test]
async fn a_batch_of_two_entries_is_dropped_whole() {
    let siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    // The honest entry comes first (the writer orders by key hash), so a reader
    // that took the first entry would keep it.
    let sender_hash = key_of(&siblings.one).device_address_hash();
    let later = loop {
        let candidate = stranger_key();
        if candidate.device_address_hash() > sender_hash {
            break candidate;
        }
    };
    let (first, second) = (grant_in(b"public", 1), grant_in(b"public", 1));
    let entries = [
        honest(&siblings.one, &first),
        OutgoingOwnGrant::new(&siblings.one.account_id(), &later, &second),
    ];

    assert_dropped(siblings, &entries).await;
}

#[tokio::test]
async fn an_entry_that_names_another_account_is_dropped() {
    let siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    let grant = grant_in(b"public", 1);
    let other = mothers::account_keys_b().unwrap();
    let entry = OutgoingOwnGrant::new(other.account_id(), &key_of(&siblings.one), &grant);

    assert_dropped(siblings, &[entry]).await;
}

#[tokio::test]
async fn an_entry_that_names_another_device_key_of_the_account_is_dropped() {
    let siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    let grant = grant_in(b"public", 1);
    let entry = OutgoingOwnGrant::new(&siblings.one.account_id(), &stranger_key(), &grant);

    assert_dropped(siblings, &[entry]).await;
}

#[tokio::test]
async fn a_network_the_own_identity_doc_does_not_list_is_dropped() {
    let siblings = siblings().await;
    // The receiver has a mailbox there, so only the listing can refuse it.
    with_mailbox(&siblings.two, b"other");
    let grant = grant_in(b"other", 1);

    let entry = honest(&siblings.one, &grant);
    assert_dropped(siblings, &[entry]).await;
}

#[tokio::test]
async fn a_network_the_receiver_has_no_mailbox_in_is_dropped() {
    let siblings = siblings().await;
    let grant = grant_in(b"public", 1);

    let entry = honest(&siblings.one, &grant);
    assert_dropped(siblings, &[entry]).await;
}

// R4

/// Another handle of the file of `party` runs `act` the next time a keep reaches
/// its transaction (the test hook of the grant gate, `gate.rs`), as a revocation
/// that commits between the decision to keep and the store; the hook lives as
/// long as the returned guard.
fn through_another_handle_before_the_keep(
    party: &Party,
    act: impl FnOnce(&Profile, &Account) + 'static,
) -> BeforeKeep {
    let (path, seed) = (
        party.directory.path().join("profile.db"),
        party.seed.clone(),
    );
    let device_id = party.account.device_id();
    let other_handle = Profile::sharing_the_file(|| {
        Profile::open_or_create_as_device_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            device_id,
            &DraftEnvironment::for_open(),
        )
    })
    .unwrap();
    let account = other_handle.account(&seed).unwrap();
    let mut act = Some(act);
    set_before_own_grant_keep(move || {
        if let Some(act) = act.take() {
            act(&other_handle, &account);
        }
    })
}

#[tokio::test]
async fn a_standby_committed_between_the_decision_and_the_store_keeps_no_grant() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    let (doc, list) = (two.identity_doc.clone(), standby_list(one, 3));
    let _hook = through_another_handle_before_the_keep(two, move |other, account| {
        other
            .keep_published_records(&account.account_id().unwrap(), &doc, &list)
            .unwrap();
    });

    two_keeps(two, held);

    assert_eq!(kept(two, one), None);
}

#[tokio::test]
async fn a_revocation_learned_between_the_decision_and_the_store_keeps_no_grant() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    let list = list_of(two, 3, &revoking(both(one, two), 1, &key_of(one)));
    // The kept list still lists the key as active; only the observed set knows.
    let _hook = through_another_handle_before_the_keep(two, move |other, account| {
        other
            .observe_received_own_list(
                &account.account_id().unwrap(),
                account.keys().unwrap(),
                &list,
            )
            .unwrap();
    });

    two_keeps(two, held);

    assert_eq!(kept(two, one), None);
}

#[tokio::test]
async fn a_revocation_kept_between_the_decision_and_the_store_keeps_no_grant() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    let (doc, list) = (
        two.identity_doc.clone(),
        list_of(two, 3, &revoking(both(one, two), 1, &key_of(one))),
    );
    let _hook = through_another_handle_before_the_keep(two, move |other, account| {
        other
            .keep_published_records(&account.account_id().unwrap(), &doc, &list)
            .unwrap();
    });

    two_keeps(two, held);

    assert_eq!(kept(two, one), None);
}

// R5

#[tokio::test]
async fn the_same_grant_in_a_second_message_is_stored_once() {
    let mut siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    let grant = grant_in(b"public", 1);
    let first = batch_send(
        &siblings.one,
        &mut siblings.two,
        &[honest(&siblings.one, &grant)],
    )
    .await;
    let first = held_own(opens_holding(&siblings.two, &first).1);
    two_keeps(&siblings.two, first);
    let second = batch_send(
        &siblings.one,
        &mut siblings.two,
        &[honest(&siblings.one, &grant)],
    )
    .await;
    let second = held_own(opens_holding(&siblings.two, &second).1);
    let before = snapshot(&siblings.two);

    two_keeps(&siblings.two, second);

    assert_eq!(snapshot(&siblings.two), before, "nothing was written");
    assert_eq!(kept(&siblings.two, &siblings.one), Some(1));
    assert_eq!(held_grant_count(&siblings.two), 1);
}

#[tokio::test]
async fn a_grant_of_a_lower_registration_version_is_ignored() {
    let mut siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    let grant_at = |version| {
        WriteGrant::new(
            NetworkId::new(b"public".to_vec()).unwrap(),
            MailboxId::new([7; 32]),
            &key,
            version,
        )
    };
    let (newer, older) = (grant_at(2), grant_at(1));
    let blob = batch_send(
        &siblings.one,
        &mut siblings.two,
        &[honest(&siblings.one, &newer)],
    )
    .await;
    two_keeps(
        &siblings.two,
        held_own(opens_holding(&siblings.two, &blob).1),
    );
    let blob = batch_send(
        &siblings.one,
        &mut siblings.two,
        &[honest(&siblings.one, &older)],
    )
    .await;
    let held = held_own(opens_holding(&siblings.two, &blob).1);

    two_keeps(&siblings.two, held);

    assert_eq!(kept(&siblings.two, &siblings.one), Some(2));
}

// R6

#[tokio::test]
async fn a_sibling_that_had_not_learned_the_revocation_learns_it_from_the_grant_message() {
    let mut siblings = siblings().await;
    let Siblings { one, two } = &mut siblings;
    with_mailbox(one, b"public");
    // Both devices list a third device C; `one` (B) holds a grant of C.
    let third = stranger_key();
    let mut devices = both(one, two);
    devices.add(DeviceId::new(3).unwrap(), third).unwrap();
    let with_third = list_of(one, 3, &devices);
    keep(one, &with_third);
    keep(two, &with_third);
    serve_list(one, with_third).await;
    plant_grant(one, &one.account_id(), &third);
    // `two` (A) revoked C and sends its first message, which attaches its list.
    keep_revoking(two, 4, &revoking(devices, 3, &third), &third);
    let blob = sibling_send(two, one).await.unwrap();
    let kept_before = held_list_bytes_of_own(one);

    let (received, held) = opens_holding(one, &blob);

    assert!(matches!(received, Received::Control));
    assert!(
        !holds_grant(one, &one.account_id(), &third),
        "C's grant went"
    );
    assert_eq!(
        held_list_bytes_of_own(one),
        kept_before,
        "B's list is as it was"
    );
    two_keeps(one, held_own(held));
    assert_eq!(kept(one, two), Some(1), "A's grant is kept");
}

/// The bytes of the kept own list of `party`.
fn held_list_bytes_of_own(party: &Party) -> Vec<u8> {
    party
        .profile
        .published_records(&party.account_id())
        .unwrap()
        .unwrap()
        .device_list_bytes()
        .to_vec()
}

// R7

#[tokio::test]
async fn a_sender_the_kept_list_revokes_is_never_kept() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    keep_revoking(
        two,
        3,
        &revoking(both(one, two), 1, &key_of(one)),
        &key_of(one),
    );

    two_keeps(two, held);

    assert_eq!(kept(two, one), None);
}

#[tokio::test]
async fn a_sender_only_the_observed_set_revokes_is_never_kept() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    learn_own(
        two,
        &list_of(two, 3, &revoking(both(one, two), 1, &key_of(one))),
    );

    two_keeps(two, held);

    assert_eq!(kept(two, one), None);
}

#[tokio::test]
async fn a_standby_sender_is_never_kept() {
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    let Siblings { one, two } = &siblings;
    keep(two, &standby_list(one, 3));

    two_keeps(two, held);

    assert_eq!(kept(two, one), None);
}

// R9

#[tokio::test]
async fn the_hold_and_the_keep_log_nothing_and_name_no_mailbox() {
    let capture = Capture::install();
    let Opened { siblings, held } = two_holds_the_grant_of_one().await;
    two_keeps(&siblings.two, held);
    assert_eq!(kept(&siblings.two, &siblings.one), Some(1));
    for dropped in 0..2 {
        let siblings = siblings_with_a_receiver_mailbox().await;
        let grant = grant_in(b"public", 1);
        let other = mothers::account_keys_b().unwrap();
        let entry = if dropped == 0 {
            OutgoingOwnGrant::new(other.account_id(), &key_of(&siblings.one), &grant)
        } else {
            OutgoingOwnGrant::new(&siblings.one.account_id(), &stranger_key(), &grant)
        };
        assert_dropped(siblings, &[entry]).await;
    }

    // `MailboxId` prints four bytes by design (not a leak); the whole value of
    // the grant's mailbox, of the receiver's own mailbox and the identifiers of
    // both siblings never appear, in any form.
    let own_mailbox = siblings
        .two
        .profile
        .load(&NetworkId::new(b"public".to_vec()).unwrap())
        .unwrap()
        .unwrap()
        .mailbox_id();
    let watched = [
        Watched::bytes("mailbox of the grant", &GRANT_MAILBOX),
        Watched::bytes("own mailbox", own_mailbox.as_bytes()),
        identifiers_of("sibling one", &siblings.one),
        identifiers_of("sibling two", &siblings.two),
    ];
    capture.assert_prints_none_of(&watched);
    for entry in capture.entries() {
        assert!(
            !entry.target.contains("grants::gate"),
            "{}: {}",
            entry.target,
            entry.text
        );
    }
}

/// Two siblings where `two` has a mailbox in `public`.
async fn siblings_with_a_receiver_mailbox() -> Siblings {
    let siblings = siblings().await;
    with_mailbox(&siblings.two, b"public");
    siblings
}
