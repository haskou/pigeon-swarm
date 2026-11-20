// SPDX-License-Identifier: AGPL-3.0-only
//! Step four of device linking on the existing device, against the real
//! `pigeon-node` binary over TCP on the loopback address (card PS-697; ADR 0025
//! section 2.8.4, rules A1 and A9). The seed, the records, the profile
//! (Argon2id at the test cost of ADR 0002 section 2.3, as the module runs outside
//! the `argon2-heavy` group), the temporary identity, the libsignal sessions and
//! the node's checks are the real ones. The new device is played
//! by the test with the `pigeon-crypto` functions its own card wraps.
//!
//! The overflow `Put` of A9 is not covered here: its message format is decided
//! by the ADR amendment PS-708 and built by PS-709.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::{sync::Arc, time::SystemTime};

use pigeon_core::{
    account::Account,
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    frame,
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{
            temporary::{TemporaryIdentity, sign_linking_bundle},
            verified::LINKING_DEVICE_ID,
        },
    },
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    session::{
        linking::responder::{BoundProvisioning, UnboundProvisioning},
        peer::SessionPeer,
    },
    write_grant::WriteGrant,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_sdk::{
    DeviceAccount, InboxOutcome, Libp2pConnector, LinkingCode, Profile, PublishRequest,
    directory::DirectoryClient,
    error::TransportError,
    linking::{
        CodeOrigin, GrantSender, OwnDevice, OwnLinking, ReplyBody, ReplyEvent, StepFour,
        write_reply,
    },
    linking_code::CheckCode,
    port::{DirectoryConnector, DirectoryNode, LinkingConnector, LinkingNode},
};
use support::displayed_seed::confirm_new_identity;
use support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "linking existing device test password";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// A node that takes the records of a new identity and serves linking.
fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
    ]);
    let address = node.address();
    (node, address)
}

/// The existing device: the first device of an account, created and published
/// the way F01 does, then reopened from its profile file. The profile holds the
/// exact records it published (PS-478), which is what step four starts from.
struct Existing {
    account: Account,
    /// The same account as the handle the SDK operations take.
    handle: DeviceAccount,
    account_id: AccountId,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    verified_list: VerifiedDeviceList,
    doc: VerifiedIdentityDoc,
    profile: Profile,
    _directory: tempfile::TempDir,
}

impl Existing {
    async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let seed = seed.canonical;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("existing.db");
        let identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), support::test_cost_environment())
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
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
        let handle = DeviceAccount::from_seed_bytes(seed.as_bytes(), registration_id).unwrap();
        let account_id = account.account_id().unwrap();
        let records = profile.published_records(&account_id).unwrap().unwrap();
        let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
        Self {
            account,
            handle,
            account_id,
            identity_doc: identity_doc.to_vec(),
            device_list: device_list.to_vec(),
            verified_list: records.device_list().clone(),
            doc: records.identity_doc().clone(),
            profile,
            _directory: directory,
        }
    }

    fn device_key(&self) -> &DeviceAuthKey {
        self.profile.device().auth_key()
    }

    fn own(&self) -> OwnDevice<'_> {
        OwnDevice {
            account: &self.handle,
            device_key: self.device_key(),
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            verified_device_list: &self.verified_list,
        }
    }
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// The new device: its temporary identity, published at `address`.
struct NewDevice {
    identity: TemporaryIdentity,
    code: zeroize::Zeroizing<String>,
}

async fn new_device_publishing(address: &str) -> NewDevice {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, now_ms()).unwrap();
    let mut node = Libp2pConnector.connect_linking(address).await.unwrap();
    node.publish_linking_bundle(&bundle).await.unwrap();
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            address,
            &identity.temporary_id(),
            bundle.fingerprint(),
            *nonce,
        )
        .unwrap()
        .to_text()
    });
    NewDevice { identity, code }
}

fn write_grant(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    WriteGrant::new(
        NetworkId::new(network.to_vec()).unwrap(),
        MailboxId::new([network[0]; 32]),
        &key,
        1,
    )
}

/// The existing device sends the provisioning and the new device opens it.
async fn provisioned(
    address: &str,
    existing: &Existing,
    linking: &OwnLinking,
    new: &NewDevice,
) -> BoundProvisioning {
    let offer = linking
        .lock()
        .await
        .offer(&Libp2pConnector, &new.code, CodeOrigin::Pasted)
        .await
        .unwrap();
    let shown = CheckCode::of_temporary_id(&new.identity.temporary_id()).to_display_text();
    let confirmed = offer.confirm_typed(&shown).unwrap();
    linking
        .lock()
        .await
        .send(
            confirmed,
            existing.profile.authorize(PASSWORD.as_bytes()).unwrap(),
            &existing.profile,
            &existing.own(),
            Vec::new(),
        )
        .await
        .unwrap();
    let mut node = Libp2pConnector.connect_linking(address).await.unwrap();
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
    let peer = SessionPeer::new(existing.doc.keys(), &initiator).unwrap();
    unbound.bind(&peer, &binding).unwrap()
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
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: key,
        grants,
    })
    .unwrap();
    let ciphertext = bound.seal_reply(&existing.verified_list, &payload).unwrap();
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
    let (_node, address) = node();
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
        .confirm_safety_number();

    // A9: the list is signed and published first; the grants are stored after.
    assert!(existing.profile.received_grants().unwrap().is_empty());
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
    assert_eq!(linked.device_id(), id(2));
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
    let bundle = directory
        .fetch_bundle(*existing.account_id.as_bytes(), 2)
        .await;
    assert!(
        bundle.is_err(),
        "the bundle of device 2 is published after the list"
    );

    let held = existing.profile.received_grants().unwrap();
    let [stored] = held.as_slice() else {
        panic!("the one grant of the reply is stored after the publication");
    };
    assert_eq!(
        stored.sender(),
        &GrantSender::of_device(&existing.account_id, &permanent_key)
    );
    assert_eq!(stored.network_id(), granted.network_id());
    assert!(
        linking.lock().await.pending().is_none(),
        "the pending state is wiped"
    );
}

#[tokio::test]
async fn a_blob_that_names_the_pending_identity_and_is_dropped_never_reaches_the_inbox() {
    let (_node, address) = node();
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

/// A connection to the real node that loses the answer to the first `DeviceList`
/// publish request (the node stores the list) and then loses the network: every
/// later request fails. It is the lost answer of ADR 0025 A9, with the list at
/// the node.
struct LosesTheAnswer<N: DirectoryNode> {
    inner: N,
    network_down: bool,
}

impl<N: DirectoryNode> DirectoryNode for LosesTheAnswer<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &pigeon_sdk::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        if self.network_down {
            return Err(TransportError::TimedOut);
        }
        let is_list_publish = matches!(
            request,
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        let answer = self.inner.request(request, via).await;
        if is_list_publish {
            self.network_down = true;
            return Err(TransportError::TimedOut);
        }
        answer
    }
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
    VerifiedDeviceList::verify(observed.bytes(), existing.doc.keys(), None).unwrap()
}

#[tokio::test]
async fn a_lost_answer_where_the_node_stored_the_list_is_ended_by_the_next_linking_revoking_the_offered_key()
 {
    let (_node, address) = node();
    let existing = Existing::published_at(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));

    // First linking: the node takes the list that offers `first_key`, the
    // answer is lost and the network is gone, so the outcome stays unknown.
    let new = new_device_publishing(&address).await;
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(&address, &existing, &linking, &new).await;
    let first_key = fresh_device_public_key();
    let blob = reply_blob(
        &existing,
        &new,
        &mut bound,
        &first_key,
        &[write_grant(NETWORK)],
    );
    let mut inbox = existing.profile.inbox(Arc::clone(&clock) as Arc<dyn Clock>);
    inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    linking
        .lock()
        .await
        .pending()
        .unwrap()
        .confirm_safety_number();
    let mut lossy = DirectoryClient::new(LosesTheAnswer {
        inner: Libp2pConnector.connect_directory(&address).await.unwrap(),
        network_down: false,
    });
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
            held_device_list: &held_list(&existing),
        })
        .await;
    assert!(matches!(
        ended,
        Err(pigeon_sdk::linking::StepFourError::OutcomeUnknown)
    ));
    assert!(existing.profile.received_grants().unwrap().is_empty());
    let mut directory = directory_of(&address).await;
    let at_node = served_list(&mut directory, &existing).await;
    assert_eq!(at_node.version(), 2, "the node took the list");
    assert_eq!(
        at_node.devices().status(&first_key),
        Some(DeviceStatus::Active(id(2))),
        "and it lists the key of a linking that failed"
    );

    // Second linking, with the network back.
    let new = new_device_publishing(&address).await;
    let linking = existing.profile.linking().clone();
    let mut bound = provisioned(&address, &existing, &linking, &new).await;
    let second_key = fresh_device_public_key();
    let blob = reply_blob(
        &existing,
        &new,
        &mut bound,
        &second_key,
        &[write_grant(NETWORK)],
    );
    let mut inbox = existing.profile.inbox(Arc::clone(&clock) as Arc<dyn Clock>);
    inbox.open_or_link(&existing.handle, &blob).await.unwrap();
    linking
        .lock()
        .await
        .pending()
        .unwrap()
        .confirm_safety_number();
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

    assert_eq!(linked.list_version(), 3, "above the list the node holds");
    let at_node = served_list(&mut directory, &existing).await;
    assert_eq!(at_node.version(), 3);
    assert_eq!(
        at_node.devices().status(&first_key),
        Some(DeviceStatus::Revoked(id(2))),
        "the key of the failed linking is revoked at the node"
    );
    assert_eq!(
        at_node.devices().status(&second_key),
        Some(DeviceStatus::Active(id(2)))
    );
    assert_eq!(existing.profile.received_grants().unwrap().len(), 1);
}

/// The public half of a fresh device key no profile holds, drawn through the
/// test-only constructor (PS-750).
fn fresh_device_public_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The first list of the account as the form step four holds it.
fn held_list(existing: &Existing) -> pigeon_sdk::VerifiedOwnList {
    pigeon_sdk::VerifiedOwnList::verify(existing.device_list.clone(), existing.doc.keys()).unwrap()
}
