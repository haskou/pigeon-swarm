// SPDX-License-Identifier: AGPL-3.0-only
//! Scenes of the own account (point 6 for an owner device, ADR 0011 section
//! 2.6): two real profiles that are two devices of one account, a baseline and
//! a kept list on each, and real signed lists. Both parties sign with the one
//! account's keys; each keeps its own `IdentityDoc`, as two devices do.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::size_class::SizeClass as SdkSizeClass;
use pigeon_core::{
    inbox::{OpenOutcome, ReceivingDevice},
    outbound::{OutboundConversation, SendingDevice},
    payload::OutgoingPayload,
};
use pigeon_crypto::session::{Session, peer::SessionPeer, stored::StoredSessions};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::observation::intended::ListIntent,
    mailbox_write_key::MailboxWriteKey, mothers, write_grant::WriteGrant,
};
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::{
    correspondents::trust,
    received_grants::{self, SenderDeviceAddress},
    seen_base_keys::SeenBaseKeyTable,
    sessions::{SessionRows, SessionTable},
};

use super::{
    confirmation::{alices_list, serve_list},
    grants::received_grant,
    revoked_support::{key_of, plant},
    *,
};
use crate::{
    identity::AccountCreation, own_list::RevocationWitness, peer::fetch_verified_bundle,
    profile::directory::address::sender_address,
};

/// Two devices of one account: `one` is device 1, `two` is device 2.
pub(super) struct Siblings {
    pub(super) one: Party,
    pub(super) two: Party,
}

/// The two devices, each with a baseline of its own account (the first list
/// kept by account creation), and the list of version 2 that lists both kept by
/// each and served by the directory of each.
pub(super) async fn siblings() -> Siblings {
    let mut siblings = unlisted_siblings().await;
    let joint = list_of(&siblings.one, 2, &both(&siblings.one, &siblings.two));
    keep(&siblings.one, &joint);
    keep(&siblings.two, &joint);
    serve_list(&mut siblings.one, joint.clone()).await;
    serve_list(&mut siblings.two, joint).await;
    siblings
}

/// The two devices as [`siblings`] makes them, before any list that names both:
/// each kept list names its own device only.
pub(super) async fn unlisted_siblings() -> Siblings {
    let one = party_as_device("sibling", 3, 1).await;
    let two = party_as_device("sibling", 3, 2).await;
    for party in [&one, &two] {
        party
            .profile
            .keep_created_records(
                &party.account_id(),
                &party.identity_doc,
                &party.device_list,
                &AccountCreation::for_tests(),
            )
            .unwrap();
    }
    Siblings { one, two }
}

/// The two devices with no baseline on either (an unconfirmed recovery): the kept
/// list is the one source of the own lists, and no observation runs. The list of
/// version 2 that names both is kept and served by each.
pub(super) async fn unanchored_siblings() -> Siblings {
    let mut one = party_as_device("recovered", 3, 1).await;
    let mut two = party_as_device("recovered", 3, 2).await;
    let joint = list_of(&one, 2, &both(&one, &two));
    keep(&one, &joint);
    keep(&two, &joint);
    serve_list(&mut one, joint.clone()).await;
    serve_list(&mut two, joint).await;
    Siblings { one, two }
}

/// The devices of the account with the keys of both parties active.
pub(super) fn both(one: &Party, two: &Party) -> DeviceSet {
    let mut devices = DeviceSet::new();
    for party in [one, two] {
        devices
            .add(party.account.device_id(), key_of(party))
            .unwrap();
    }
    devices
}

/// A list of the account at `version`, signed with the account's keys.
pub(super) fn list_of(party: &Party, version: u64, devices: &DeviceSet) -> Vec<u8> {
    alices_list(party, version, devices)
}

/// `devices` with `key` revoked under `device_id` (a key the set did not hold is
/// added as revoked).
pub(super) fn revoking(
    mut devices: DeviceSet,
    device_id: u8,
    key: &DeviceAuthPublicKey,
) -> DeviceSet {
    if devices.status(key).is_none() {
        devices
            .add(DeviceId::new(device_id).unwrap(), *key)
            .unwrap();
    }
    devices.revoke(key).unwrap();
    devices
}

/// A key no party holds.
pub(super) fn stranger_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

/// `party` keeps `list` as a list its own device signed (a plain keep).
pub(super) fn keep(party: &Party, list: &[u8]) {
    party
        .profile
        .keep_published_records(&party.account_id(), &party.identity_doc, list)
        .unwrap();
}

/// `party` keeps `devices` at `version` as the revocation of `key` the user
/// confirmed: the keep that carries the revocation witness.
pub(super) fn keep_revoking(
    party: &Party,
    version: u64,
    devices: &DeviceSet,
    key: &DeviceAuthPublicKey,
) {
    let identity = party.account.identity().unwrap();
    let identity_pq = party.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let intended = signing::device_list_with_intent(
        &signer,
        version,
        devices,
        &ListIntent {
            listed: None,
            revoked: std::slice::from_ref(key),
        },
    )
    .unwrap();
    party
        .profile
        .keep_revoking_records(
            &party.account_id(),
            &party.identity_doc,
            intended,
            &RevocationWitness::for_test(Some(*key)),
        )
        .unwrap();
}

/// `party` receives `list` on a path of ADR 0027 section 2.2 (a fetch, an
/// attached list): the observation step runs, and the kept list is untouched.
pub(super) fn learn_own(party: &Party, list: &[u8]) {
    party
        .profile
        .observe_received_own_list(&party.account_id(), party.account.keys().unwrap(), list)
        .unwrap();
}

/// An own contact row, as a build that read the own list as a contact's would
/// have left it: the account accepted as its own contact with `list`.
pub(super) fn plant_own_contact(owner: &Party, list: &[u8]) {
    owner
        .profile
        .accept_contact_crypto(&owner.account_id(), &owner.identity_doc, list)
        .unwrap();
    assert!(
        owner
            .profile
            .contact_crypto(&owner.account_id())
            .unwrap()
            .is_some()
    );
}

/// Nothing is stored for the own account as a correspondent: no contact row and
/// no trust record.
pub(super) fn assert_no_own_contact_or_trust(owner: &Party) {
    let own = owner.account_id();
    assert!(
        owner.profile.contact_crypto(&own).unwrap().is_none(),
        "no contact row for the own account"
    );
    assert!(
        !trust::load(&owner.profile.database, &own)
            .unwrap()
            .is_stored(),
        "no trust record for the own account"
    );
}

/// A grant of the own mailbox of a sibling device: a fresh write key, the
/// network `public`, registration version 1. A real grant, no stand-in.
pub(super) fn own_mailbox_grant() -> WriteGrant {
    WriteGrant::new(
        public(),
        MailboxId::new([7; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
        crate::grant_node::node_for_tests(1),
    )
}

/// `from` seals the grant of its own mailbox for the device of `to`, which
/// `to.served` serves: the one send of a device to a sibling (the one-entry grant
/// batch of `seal_grant_for_sibling`).
pub(super) async fn sibling_send(from: &Party, to: &mut Party) -> Result<Vec<u8>, SdkError> {
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_grant_for_sibling(
            &handle,
            &mut to.served,
            SdkDeviceId::from_crypto(to.account.device_id()),
            &own_mailbox_grant(),
            SdkSizeClass::MailboxPut,
            clock(),
        )
        .await
}

/// `sibling` seals a first message for `to`, which `to.served` serves.
pub(super) async fn first_message_to(sibling: &Party, to: &mut Party) -> Vec<u8> {
    sibling_send(sibling, to).await.unwrap()
}

/// A conversation of `from` that starts a new session with the device of `to`, which
/// `to.served` serves: the first message of what a sibling that breaks a rule would send.
pub(super) async fn fresh_conversation(from: &Party, to: &mut Party) -> OutboundConversation {
    let keys = from.account.keys().unwrap();
    let holder = from
        .profile
        .own_holder(to.account.device_id())
        .unwrap()
        .unwrap();
    let fetched = fetch_verified_bundle(&mut to.served, &from.account_id(), keys, &holder)
        .await
        .unwrap();
    OutboundConversation::start_to_device(
        &from.account,
        &holder,
        &fetched.bundle,
        fetched.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap()
}

/// The conversation of `from` on the session it holds with the device of `to`.
pub(super) fn stored_conversation(from: &Party, to: &Party) -> OutboundConversation {
    let keys = from.account.keys().unwrap();
    let holder = from
        .profile
        .own_holder(to.account.device_id())
        .unwrap()
        .unwrap();
    let session = Session::import_stored(
        &SessionTable::new(&from.profile.database),
        &from.account.identity().unwrap(),
        keys,
        from.account.device_id(),
        from.account.registration_id(),
        &SessionPeer::new(keys, &holder).unwrap(),
        clock(),
    )
    .unwrap()
    .expect("a session row");
    OutboundConversation::resume(&from.account, session).unwrap()
}

/// `from` seals `payload` on `conversation` with its own records and device key,
/// without writing the session: whatever the payload holds, however the product send
/// would never build it.
pub(super) fn seal_payload(
    from: &Party,
    conversation: &mut OutboundConversation,
    payload: &OutgoingPayload<'_>,
) -> Vec<u8> {
    let records = from
        .profile
        .published_records_crypto(&from.account_id())
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    let sending = SendingDevice::new(
        from.profile.device_key_for_test(),
        records.device_list_crypto(),
        identity_doc,
        device_list,
    )
    .unwrap();
    conversation
        .seal_from_device(payload, SizeClass::MailboxPut, &sending)
        .unwrap()
}

/// `receiver` opens the first message `blob` of its sibling `sender` through
/// `pigeon-core` and commits it, and returns what the open held: the sdk drops
/// the batch of a sibling message until the keep rule reads it, so a test that
/// reads the entry goes through the core outcome.
pub(super) fn open_in_core(receiver: &Party, sender: &Party, blob: &[u8]) -> OpenOutcome {
    let account = &receiver.account;
    let inbox = receiver.profile.inbox(clock()).build_inbox().unwrap();
    let identity = account.identity().unwrap();
    let keys = account.keys().unwrap();
    let table = SessionTable::new(&receiver.profile.database);
    let held = StoredSessions::new(
        &identity,
        keys,
        receiver.profile.device_id,
        receiver.profile.signer().registration_id(),
        &table,
        clock(),
    );
    let seen = SeenBaseKeyTable::new(&receiver.profile.database);
    let device_key = receiver.profile.signer().public_key().unwrap();
    let pending = inbox
        .begin_first_message(
            &ReceivingDevice::new(&identity, keys, device_key),
            blob,
            None,
            &held,
            &seen,
        )
        .unwrap();
    let holder = receiver
        .profile
        .own_holder(sender.account.device_id())
        .unwrap()
        .unwrap();
    let bound = pending
        .bind(&SessionPeer::new(keys, &holder).unwrap())
        .unwrap();
    receiver
        .profile
        .transact(|transaction| {
            bound
                .commit(&mut SessionRows::new(transaction))
                .map_err(SdkError::from)
        })
        .unwrap()
}

/// `blob` with the claim of `mothers` account B: the own classical key under
/// the `pq_key_hash` of another account.
pub(super) fn with_a_foreign_claim(blob: &[u8]) -> Vec<u8> {
    let mut envelope = Envelope::decode(blob).unwrap();
    let foreign = mothers::account_keys_b().unwrap();
    envelope.sender_claim = ClaimedPqKeyHash::from_bytes(*foreign.pq_key_hash().as_bytes());
    envelope.encode()
}

/// The sender address of the device with `key` of `account`.
pub(super) fn grant_address(account: &AccountId, key: &DeviceAuthPublicKey) -> SenderDeviceAddress {
    sender_address(account, key)
}

/// `owner` holds a grant of the device with `key` of `account` in `public`.
pub(super) fn plant_grant(owner: &Party, account: &AccountId, key: &DeviceAuthPublicKey) {
    plant_grant_in(&owner.profile, account, key);
}

/// [`plant_grant`] for a profile that is of no [`Party`].
pub(super) fn plant_grant_in(profile: &Profile, account: &AccountId, key: &DeviceAuthPublicKey) {
    profile
        .vault
        .store_received_grant(
            &profile.database,
            &grant_address(account, key),
            &received_grant(b"public"),
        )
        .unwrap();
}

/// Whether `owner` holds a grant of the device with `key` of `account` in
/// `public`.
pub(super) fn holds_grant(owner: &Party, account: &AccountId, key: &DeviceAuthPublicKey) -> bool {
    holds_grant_in(&owner.profile, account, key)
}

/// [`holds_grant`] for a profile that is of no [`Party`].
pub(super) fn holds_grant_in(
    profile: &Profile,
    account: &AccountId,
    key: &DeviceAuthPublicKey,
) -> bool {
    received_grants::held_version(&profile.database, &grant_address(account, key), &public())
        .unwrap()
        .is_some()
}

/// The row `owner` holds for the device of `sibling`, planted back under its
/// name (what an older build or a restored file leaves behind).
pub(super) fn plant_row_back(owner: &Party, sibling: &Party, row: &[u8]) -> String {
    let name = super::revoked_support::row_name_of(sibling);
    plant(owner, &name, row);
    name
}

/// The ids of the one-time prekeys `party` still holds: unchanged by a message
/// that spent none.
pub(super) fn held_ids(party: &Party) -> Vec<u32> {
    party.profile.held_one_time_prekey_ids().unwrap()
}
