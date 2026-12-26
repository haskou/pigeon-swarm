// SPDX-License-Identifier: AGPL-3.0-only
//! Step four of device linking on the existing device, against the real
//! `pigeon-node` binary over TCP on the loopback address (ADR 0025 section 2.8.4,
//! rules A1 and A9). The seed, the records, the profile (Argon2id at the test
//! cost of ADR 0002 section 2.3, as the module runs outside the `argon2-heavy`
//! group), the temporary identity, the libsignal sessions and the node's checks
//! are the real ones. The new device is played by the test with the
//! `pigeon-crypto` functions its own card wraps.
//!
//! The overflow `Put` of A9 is not covered here: its message format is in ADR 0025
//! section 2.8.6.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;
use crate::support::bundle_wire::BundleDirectory;
use crate::support::ids::sdk_account;
use crate::support::ids::sdk_temporary_id;
use crate::support::ids::{sdk_device, sdk_registration};
use pigeon_proto::directory::RecordKind as WireRecordKind;
use pigeon_sdk::AccountId;

use std::{sync::Arc, time::SystemTime};

use pigeon_core::{
    account::Account,
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    frame, padding,
};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
        fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList},
        linking_bundle::{
            temporary::{TemporaryIdentity, sign_linking_bundle},
            verified::LINKING_DEVICE_ID,
        },
    },
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    secret_payload::SecretPayload,
    session::{
        linking::responder::{BoundProvisioning, UnboundProvisioning},
        peer::SessionPeer,
        send_ready::R3Outcome,
    },
    write_grant::{GrantNode, ReceivedWriteGrant, WriteGrant},
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_sdk::{
    DeviceAccount, InboxOutcome, LinkingCode, Profile, PublishRequest, RecordKind,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    linking::{OwnLinking, OwnProfilePart, ProvisioningReceipt, ReplyEvent, SendError, StepFour},
    port::{DirectoryConnector, DirectoryNode, LinkingConnector, LinkingNode},
};
use pigeon_store::received_grants::SenderDeviceAddress;
use support::displayed_seed::confirm_new_identity;
use support::faulty::{FaultPlan, Faulty, Op, Rule};
use support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "linking existing device test password";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// The existing device: the first device of an account, created and published
/// the way F01 does, then reopened from its profile file. The profile holds the
/// exact records it published, which is what step four starts from.
struct Existing {
    account: Account,
    /// The same account as the handle the SDK operations take.
    handle: DeviceAccount,
    account_id: AccountId,
    identity_doc: Vec<u8>,
    verified_list: VerifiedDeviceList,
    doc: pigeon_sdk::VerifiedIdentityDoc,
    kept_list: pigeon_sdk::VerifiedOwnList,
    profile: Profile,
    _directory: tempfile::TempDir,
}

impl Existing {
    async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let seed = seed.canonical;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("existing.db");
        let mut identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 5,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_or_create_in(
            &path,
            PASSWORD.as_bytes(),
            seed.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let registration_id = RegistrationId::generate();
        let account = Account::from_seed_bytes(seed.as_bytes(), registration_id).unwrap();
        let handle =
            DeviceAccount::from_seed_bytes(seed.as_bytes(), sdk_registration(registration_id))
                .unwrap();
        let account_id = sdk_account(&account);
        let records = profile.published_records(&account_id).unwrap().unwrap();
        let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
        let verified_list =
            VerifiedDeviceList::verify(device_list, account.keys().unwrap(), None).unwrap();
        Self {
            account,
            handle,
            account_id,
            identity_doc: identity_doc.to_vec(),
            verified_list,
            doc: records.identity_doc().clone(),
            kept_list: records.kept_list().clone(),
            profile,
            _directory: directory,
        }
    }

    /// The write grants this device keeps, each with its sender.
    fn held_grants(&self) -> Vec<(SenderDeviceAddress, ReceivedWriteGrant)> {
        self.profile.received_grants_for_test().unwrap()
    }

    fn device_key(&self) -> &DeviceAuthKey {
        self.profile.device_key_for_test()
    }
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    )
}

/// The new device: its temporary identity, published at `address`.
struct NewDevice {
    identity: TemporaryIdentity,
    code: zeroize::Zeroizing<String>,
}

async fn new_device_publishing(address: &str) -> NewDevice {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, support::now_ms()).unwrap();
    let mut node = crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), address)
        .await
        .unwrap();
    node.publish_linking_bundle(&bundle).await.unwrap();
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            address,
            &sdk_temporary_id(&identity),
            *bundle.fingerprint().as_bytes(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    NewDevice { identity, code }
}

/// The node a grant names: a canonical node address (ip4, tcp and the peer id of a fresh key).
fn grant_node() -> GrantNode {
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let address: libp2p::Multiaddr = format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}")
        .parse()
        .unwrap();
    GrantNode::new(&address.to_vec()).unwrap()
}

fn write_grant(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    WriteGrant::new(
        NetworkId::new(network.to_vec()).unwrap(),
        MailboxId::new([network[0]; 32]),
        &key,
        1,
        grant_node(),
    )
}

/// Offers to the new device, confirms the code it shows and sends the
/// provisioning.
async fn send_provisioning(
    existing: &Existing,
    linking: &OwnLinking,
    new: &NewDevice,
) -> Result<ProvisioningReceipt, SendError> {
    let offer = linking
        .lock()
        .await
        .offer(&crate::support::connector(), &new.code)
        .await
        .unwrap();
    let shown = offer.check_code().to_display_text();
    let confirmed = offer.confirm_typed(&shown).unwrap();
    let authorization = existing.profile.authorize(PASSWORD.as_bytes()).unwrap();
    existing
        .profile
        .send_linking(confirmed, authorization)
        .await
}

/// The existing device sends the provisioning and the new device opens it.
async fn provisioned(
    address: &str,
    existing: &Existing,
    linking: &OwnLinking,
    new: &NewDevice,
) -> BoundProvisioning {
    send_provisioning(existing, linking, new).await.unwrap();
    let mut node = crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), address)
        .await
        .unwrap();
    let blobs = node.read_linking_intro(&new.identity).await.unwrap();
    let [blob] = blobs.as_slice() else {
        panic!("one blob expected, got {}", blobs.len());
    };
    let envelope = Envelope::decode(blob).unwrap();
    let unbound = UnboundProvisioning::open(
        &new.identity,
        &envelope.sender_identity,
        &envelope.sender_claim,
        existing.account.device_id(),
        &envelope.ciphertext,
        Arc::new(SystemClock),
    )
    .unwrap();
    let binding = frame::binding(unbound.untrusted_frame()).unwrap();
    let initiator = existing
        .verified_list
        .active_device(existing.account.device_id())
        .unwrap();
    let peer = SessionPeer::new(existing.account.keys().unwrap(), &initiator).unwrap();
    unbound.bind(&peer, &binding).unwrap()
}

/// The padded plaintext of a reply of kind "confirmed" (ADR 0025 section 2.8.4,
/// "The reply"), composed here field by field.
fn confirmed_reply(key: &DeviceAuthPublicKey, grants: &[WriteGrant]) -> SecretPayload {
    const REPLY_VERSION: u8 = 1;
    const KIND_CONFIRMED: u8 = 1;
    let mut reply = vec![REPLY_VERSION, KIND_CONFIRMED];
    reply.extend_from_slice(&key.serialize());
    reply.push(u8::try_from(grants.len()).unwrap());
    let length = reply.len() + grants.iter().map(WriteGrant::encoded_len).sum::<usize>();
    let size = padding::ratchet_padded_size(length).unwrap();
    let mut payload = SecretPayload::with_capacity(size).unwrap();
    payload
        .extend_from_slice(&padding::ratchet_header(length).unwrap())
        .unwrap();
    payload.extend_from_slice(&reply).unwrap();
    for grant in grants {
        grant.append_to(&mut payload).unwrap();
    }
    payload.pad_with_zeros_to(size).unwrap();
    payload
}

/// The blob of a reply of kind "confirmed" that the new device would put in the
/// mailbox of the existing device.
fn reply_blob(
    existing: &Existing,
    new: &NewDevice,
    bound: &mut BoundProvisioning,
    key: &DeviceAuthPublicKey,
    grants: &[WriteGrant],
) -> Vec<u8> {
    let payload = confirmed_reply(key, grants);
    let keys = existing.account.keys().unwrap();
    // The list the provisioning carries is the one the nodes serve here.
    let carried = frame::FrameLayout::locate(bound.frame())
        .unwrap()
        .device_list(bound.frame())
        .to_vec();
    let served = FetchedDeviceList::for_tests(keys.account_id(), carried.clone());
    let answers =
        FetchedAnswers::for_tests(keys.account_id(), vec![served], AskedNodes::Every).unwrap();
    let confirmation = match bound.decide_reply(&answers, &carried, keys).unwrap() {
        R3Outcome::Confirmed(confirmation) => confirmation,
        other => panic!("the carried list confirms the initiator: {other:?}"),
    };
    let ciphertext = bound.seal_confirmed_reply(confirmation, &payload).unwrap();
    Envelope {
        sender_identity: *new.identity.identity_public_key(),
        sender_claim: TEMPORARY_SENDER_CLAIM,
        sender_device: id(LINKING_DEVICE_ID),
        ciphertext,
    }
    .encode()
}

#[tokio::test]
async fn device_list_v_plus_1_lists_exactly_the_reply_key_and_is_published_before_the_new_bundle() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let existing = Existing::published_at(&address).await;
    let new = new_device_publishing(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(&address, &existing, &linking, &new).await;

    // A1: the reply arrives in the own mailbox; the hook routes it to the
    // linking handler and not to the normal inbox.
    let permanent_key = fresh_device_public_key();
    let granted = write_grant(NETWORK);
    let blob = reply_blob(
        &existing,
        &new,
        &mut bound,
        &permanent_key,
        std::slice::from_ref(&granted),
    );
    let mut inbox = existing.profile.inbox(Arc::clone(&clock) as Arc<dyn Clock>);
    let outcome = inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
    linking
        .lock()
        .await
        .pending()
        .unwrap()
        .confirm_account_number();

    // A9: the list is signed and published first; the grants are stored after.
    assert!(existing.held_grants().is_empty());
    let mut directory = directory_of(&address).await;
    let linked = linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &existing.profile,
            account: &existing.handle,
            identity_doc: &existing.doc,
            identity_doc_bytes: &existing.identity_doc,
            held_device_list: &held_list(&existing),
        })
        .await
        .unwrap()
        .expect("linked");
    assert_eq!(linked.device_id(), sdk_device(id(2)));
    assert_eq!(linked.list_version(), 2);

    let list = served_list(&mut directory, &existing).await;
    assert_eq!(list.version(), 2);
    assert_eq!(
        list.devices().active().len(),
        2,
        "the own key and the reply key and no other"
    );
    assert_eq!(
        list.devices().status(&permanent_key),
        Some(DeviceStatus::Active(id(2)))
    );
    assert_eq!(
        list.devices()
            .status(&existing.device_key().public_key().unwrap()),
        Some(DeviceStatus::Active(id(1)))
    );

    // The new device has not published its bundle yet: the list came first.
    let bundle = BundleDirectory::at(&address)
        .await
        .fetch_bundle(*existing.account_id.as_bytes(), 2)
        .await;
    assert!(
        bundle.is_err(),
        "the bundle of device 2 is published after the list"
    );

    let held = existing.held_grants();
    let [(sender, stored)] = held.as_slice() else {
        panic!("the one grant of the reply is stored after the publication");
    };
    assert_eq!(
        (sender.account_part().0, sender.key_hash_part().0),
        (
            *existing.account_id.as_bytes(),
            permanent_key.device_address_hash()
        )
    );
    assert_eq!(stored.network_id(), granted.network_id());
    assert!(
        linking.lock().await.pending().is_none(),
        "the pending state is wiped"
    );
}

#[tokio::test]
async fn a_blob_that_names_the_pending_identity_and_is_dropped_never_reaches_the_inbox() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let existing = Existing::published_at(&address).await;
    let new = new_device_publishing(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(&address, &existing, &linking, &new).await;
    let key = fresh_device_public_key();
    let mut blob = reply_blob(&existing, &new, &mut bound, &key, &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let mut inbox = existing.profile.inbox(Arc::clone(&clock) as Arc<dyn Clock>);
    let outcome = inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    assert!(matches!(
        outcome,
        InboxOutcome::Linking(ReplyEvent::Dropped)
    ));
    assert!(linking.lock().await.pending().is_some(), "the wait goes on");
}

/// The rules of a node that loses the answer to the first `DeviceList` publish
/// request (the node stores the list) and then loses the network: every later
/// `DeviceList` publish and every `DeviceList` fetch fails (the test sends
/// nothing else). It is the lost answer of ADR 0025 A9, with the list at the
/// node.
fn loses_the_answer_then_the_network() -> [Rule; 3] {
    let publish = Op::PublishRecord(WireRecordKind::DeviceList);
    let fetch = Op::FetchRecord(WireRecordKind::DeviceList);
    [
        Rule::on(publish).call(1).lose(),
        Rule::on(publish).from(2).fails(TransportError::TimedOut),
        Rule::on(fetch)
            .every()
            .after(publish)
            .fails(TransportError::TimedOut),
    ]
}

/// The `DeviceList` the node serves for the account, as the existing device
/// reads its own list: through the observation step (ADR 0027 section 2.2).
async fn served_list(
    directory: &mut DirectoryClient<impl DirectoryNode>,
    existing: &Existing,
) -> VerifiedDeviceList {
    let observed = directory
        .fetch_device_list(*existing.account_id.as_bytes())
        .await
        .unwrap()
        .observe(&existing.profile, &existing.account_id, existing.doc.keys())
        .unwrap();
    VerifiedDeviceList::verify(observed.bytes(), existing.account.keys().unwrap(), None).unwrap()
}

/// A first linking whose list the node takes, with the answer lost and the
/// network gone, so the outcome stays unknown (ADR 0025 A9): returns the key
/// that the failed linking offered, which the node lists as active.
async fn linking_whose_list_the_node_took_and_whose_answer_was_lost(
    address: &str,
    existing: &Existing,
    clock: &Arc<ManualClock>,
) -> DeviceAuthPublicKey {
    let new = new_device_publishing(address).await;
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(address, existing, &linking, &new).await;
    let first_key = fresh_device_public_key();
    let blob = reply_blob(
        existing,
        &new,
        &mut bound,
        &first_key,
        &[write_grant(NETWORK)],
    );
    let mut inbox = existing.profile.inbox(Arc::clone(clock) as Arc<dyn Clock>);
    inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    linking
        .lock()
        .await
        .pending()
        .unwrap()
        .confirm_account_number();
    let mut lossy = DirectoryClient::new(Faulty::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
        FaultPlan::new(loses_the_answer_then_the_network()),
    ));
    // The fresh list is fetched before the publication, so the loss starts
    // with the publish request.
    let ended = linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut lossy,
            profile: &existing.profile,
            account: &existing.handle,
            identity_doc: &existing.doc,
            identity_doc_bytes: &existing.identity_doc,
            held_device_list: &held_list(existing),
        })
        .await;
    assert!(matches!(
        ended,
        Err(pigeon_sdk::linking::StepFourError::OutcomeUnknown)
    ));
    assert!(existing.held_grants().is_empty());
    let mut directory = directory_of(address).await;
    let at_node = served_list(&mut directory, existing).await;
    assert_eq!(at_node.version(), 2, "the node took the list");
    assert_eq!(
        at_node.devices().status(&first_key),
        Some(DeviceStatus::Active(id(2))),
        "and it lists the key of a linking that failed"
    );

    first_key
}

#[tokio::test]
async fn a_lost_answer_where_the_node_stored_the_list_bars_the_next_linking_until_a_list_revokes_the_offered_key()
 {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let existing = Existing::published_at(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));

    let first_key =
        linking_whose_list_the_node_took_and_whose_answer_was_lost(&address, &existing, &clock)
            .await;
    let linking = existing.profile.linking().clone();
    let mut directory = directory_of(&address).await;

    // With the network back, the records of the profile are not handed out
    // while the offered key is unsettled.
    let new = new_device_publishing(&address).await;
    let refused = send_provisioning(&existing, &linking, &new).await;
    let Err(SendError::OwnProfileUnreadable {
        part: OwnProfilePart::Device,
        source: Some(source),
    }) = refused
    else {
        panic!("a second provisioning left the device: {:?}", refused.err());
    };
    assert!(matches!(*source, SdkError::OwnRecordInvalid(_)));

    // The gated reconcile signs the next list, above the list the node holds.
    let authorization = existing.profile.authorize(PASSWORD.as_bytes()).unwrap();
    let reconciled = existing
        .profile
        .reconcile_device_list(authorization, &mut directory, &[])
        .await
        .unwrap();
    assert!(reconciled.published);
    assert_eq!(reconciled.version, 3);
    let at_node = served_list(&mut directory, &existing).await;
    assert_eq!(at_node.version(), 3);
    assert_eq!(
        at_node.devices().status(&first_key),
        Some(DeviceStatus::Revoked(id(2))),
        "the key of the failed linking is revoked at the node"
    );

    link(&address, &existing, &new, &clock, &mut directory).await;
    let at_node = served_list(&mut directory, &existing).await;
    assert_eq!(at_node.version(), 4);
    assert_eq!(
        at_node.devices().status(&first_key),
        Some(DeviceStatus::Revoked(id(2))),
        "the next linking keeps the revocation"
    );
    assert_eq!(existing.held_grants().len(), 1);
}

/// Another device of the account revokes the key of the failed linking and the
/// node serves that list. The gated reconcile signs one list above it, the key
/// of the failed linking leaves the record of offered keys, and the next linking
/// works (ADR 0025 section 9.9, "The A9 failure rule").
#[tokio::test]
async fn a_key_another_device_revoked_is_settled_by_the_gated_reconcile_and_the_next_linking_works()
{
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let existing = Existing::published_at(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));
    let first_key =
        linking_whose_list_the_node_took_and_whose_answer_was_lost(&address, &existing, &clock)
            .await;
    let mut directory = directory_of(&address).await;
    let mut devices = served_list(&mut directory, &existing)
        .await
        .devices()
        .clone();
    devices.revoke(&first_key).unwrap();
    directory
        .publish_record(
            RecordKind::DeviceList,
            support::signed_device_list(&existing.account, 3, &devices),
            support::TestSender::new().permit(),
        )
        .await
        .unwrap();
    let kept = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .unwrap();
    assert!(
        !kept.is_settled(),
        "the key of the failed linking is recorded"
    );

    let authorization = existing.profile.authorize(PASSWORD.as_bytes()).unwrap();
    let reconciled = existing
        .profile
        .reconcile_device_list(authorization, &mut directory, &[])
        .await
        .unwrap();

    assert!(
        reconciled.published,
        "a list is signed though the node revokes the key"
    );
    assert_eq!(reconciled.version, 4);
    let kept = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .unwrap();
    assert!(kept.is_settled(), "the key left the record of offered keys");
    assert_eq!(kept.device_list().version(), 4);
    let new = new_device_publishing(&address).await;
    link(&address, &existing, &new, &clock, &mut directory).await;
    let at_node = served_list(&mut directory, &existing).await;
    assert_eq!(at_node.version(), 5);
    assert_eq!(
        at_node.devices().status(&first_key),
        Some(DeviceStatus::Revoked(id(2))),
        "the next linking keeps the revocation"
    );
}

/// The node's list puts the existing device on standby after the provisioning
/// was sent: step four reads the fresh list and ends with `OwnKeyStandby`,
/// before it signs, publishes or stores anything (ADR 0011 section 2.6, point 4).
#[tokio::test]
async fn a_list_that_puts_the_existing_device_on_standby_ends_step_four_before_anything_is_signed()
{
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let existing = Existing::published_at(&address).await;
    let new = new_device_publishing(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(&address, &existing, &linking, &new).await;
    let blob = reply_blob(
        &existing,
        &new,
        &mut bound,
        &fresh_device_public_key(),
        &[write_grant(NETWORK)],
    );
    let mut inbox = existing.profile.inbox(Arc::clone(&clock) as Arc<dyn Clock>);
    inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    linking
        .lock()
        .await
        .pending()
        .unwrap()
        .confirm_account_number();
    // Another device of the account lists a larger key at the id of this one.
    let own_key = existing.profile.device_public_key().unwrap();
    let rival = loop {
        let candidate = fresh_device_public_key();
        if candidate.serialize() > own_key.serialize() {
            break candidate;
        }
    };
    let mut rival_list = DeviceSet::new();
    rival_list.add(existing.account.device_id(), rival).unwrap();
    let mut directory = directory_of(&address).await;
    directory
        .publish_record(
            RecordKind::DeviceList,
            support::signed_device_list(&existing.account, 2, &rival_list),
            support::TestSender::new().permit(),
        )
        .await
        .unwrap();

    let ended = linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &existing.profile,
            account: &existing.handle,
            identity_doc: &existing.doc,
            identity_doc_bytes: &existing.identity_doc,
            held_device_list: &held_list(&existing),
        })
        .await;

    assert!(
        matches!(
            ended,
            Err(pigeon_sdk::linking::StepFourError::Sdk(
                pigeon_sdk::error::SdkError::OwnKeyStandby
            ))
        ),
        "step four did not end with the standby refusal"
    );
    let at_node = served_list(&mut directory, &existing).await;
    assert_eq!(at_node.version(), 2, "no list of this device was published");
    assert_eq!(
        at_node.devices().active_key(existing.account.device_id()),
        Some(rival)
    );
    let kept = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .unwrap();
    assert_eq!(kept.device_list().version(), 1, "nothing was kept");
    assert!(existing.held_grants().is_empty(), "no grant was stored");
}

/// Links `new` and checks that the node serves its key as active.
async fn link(
    address: &str,
    existing: &Existing,
    new: &NewDevice,
    clock: &Arc<ManualClock>,
    directory: &mut DirectoryClient<impl DirectoryNode>,
) {
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(address, existing, &linking, new).await;
    let key = fresh_device_public_key();
    let blob = reply_blob(existing, new, &mut bound, &key, &[write_grant(NETWORK)]);
    let mut inbox = existing.profile.inbox(Arc::clone(clock) as Arc<dyn Clock>);
    inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    linking
        .lock()
        .await
        .pending()
        .unwrap()
        .confirm_account_number();
    linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory,
            profile: &existing.profile,
            account: &existing.handle,
            identity_doc: &existing.doc,
            identity_doc_bytes: &existing.identity_doc,
            held_device_list: &held_list(existing),
        })
        .await
        .unwrap()
        .expect("linked");
    let at_node = served_list(directory, existing).await;
    assert_eq!(
        at_node.devices().status(&key),
        Some(DeviceStatus::Active(id(2)))
    );
}

/// The public half of a fresh device key no profile holds, drawn through the
/// test-only constructor.
fn fresh_device_public_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

/// The first list of the account as the form step four holds it.
fn held_list(existing: &Existing) -> pigeon_sdk::VerifiedOwnList {
    existing.kept_list.clone()
}
