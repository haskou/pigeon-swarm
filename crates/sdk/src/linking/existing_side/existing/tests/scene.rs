// SPDX-License-Identifier: AGPL-3.0-only
//! A real existing device mid-linking for the tests of the inbox hook and of
//! step four: a real seed and signed records, a real profile (`SQLCipher`,
//! Argon2id at its production cost), a real provisioning sent to a real new
//! device, and the one reply sealed on the real libsignal session. Only the
//! wire is scripted ([`ListNode`]).

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::verified_own_list::VerifiedOwnList as SdkVerifiedOwnList;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::{
    clock::Clock, device_auth::DeviceAuthPublicKey,
    identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    local_protection::MonotonicClock, secret_payload::SecretPayload,
    session::linking::responder::BoundProvisioning, write_grant::WriteGrant,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use crate::profile::UserAuthorization;
pub(crate) use crate::test_support::seed::permanent_key;
use crate::{
    directory::DirectoryClient,
    error::TransportError,
    linking::{
        CarriedGrant, OwnLinking, ReplyBody,
        existing_side::existing::{
            ExistingDevice, LinkedDevice, ProvisioningReceipt, ReplyEvent, StepFour, StepFourError,
        },
        test_support::{
            Existing, ManualMonotonic, NewDevice, SEED, ScriptedConnector, code_text, manual_clock,
            millis_now, node_address, reply_blob, seal_after_r3,
        },
        write_reply,
    },
    port::DirectoryNode,
    profile::Profile,
    test_support::read_limit::ReadLimit,
};

const NONCE: [u8; LINKING_NONCE_BYTES] = [8; LINKING_NONCE_BYTES];
pub(crate) use crate::linking::test_support::{PROFILE_FILE, PROFILE_PASSWORD as PASSWORD};

/// What the scripted directory does with the next `DeviceList` publish request.
#[derive(Clone, Copy)]
pub(crate) enum Publish {
    /// Stores the list and answers.
    Accept,
    /// Refuses with `STALE` and the given floor; stores nothing.
    Stale(u64),
    /// Refuses with `CONFLICT`; stores nothing. Like `Stale`, it also makes
    /// the node serve the next list of `serve_when_stale`, if any.
    Conflict,
    /// Refuses with another code than `STALE` and `CONFLICT`; stores nothing.
    Refuse(ErrorCode),
    /// The answer is lost: the request fails on the wire, with the list stored
    /// or not.
    Lost { stored: bool },
    /// The request never answers, with the list stored or not.
    Hang { stored: bool },
}

/// One request the scripted directory received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    /// A `FetchRecord` of the `DeviceList`.
    Fetch,
    /// A `PublishRecord` of this `DeviceList`.
    Publish(Vec<u8>),
}

struct ListState {
    list: Option<Vec<u8>>,
    doc: Option<Vec<u8>>,
    /// The `IdentityDoc`s published so far; `requests` counts the list alone.
    docs_published: Vec<Vec<u8>>,
    /// The answer to the next publish of an `IdentityDoc`, which then stores nothing.
    doc_refusal: Option<ErrorCode>,
    script: VecDeque<Publish>,
    requests: Vec<Request>,
    fetches: usize,
    fetches_allowed: usize,
    advance_on_stale: Option<(Arc<ManualMonotonic>, Duration)>,
    served_on_stale: VecDeque<Vec<u8>>,
    served_after_publish: VecDeque<Vec<u8>>,
}

impl ListState {
    /// Serves the next list of `serve_after_publish`, if one is left.
    fn serve_next_after_publish(&mut self) {
        if let Some(list) = self.served_after_publish.pop_front() {
            self.list = Some(list);
        }
    }
}

/// A directory connection that holds one `DeviceList`, answers the publish
/// requests from a script and remembers every request in order.
/// Stays a hand double: it keeps the list it is sent and serves it back, so a
/// publish changes what the next fetch gets; `Mesh` keeps no publish.
#[derive(Clone)]
pub(crate) struct ListNode(Arc<Mutex<ListState>>);

impl ListNode {
    pub(crate) fn serving(list: Vec<u8>) -> Self {
        Self(Arc::new(Mutex::new(ListState {
            list: Some(list),
            doc: None,
            docs_published: Vec::new(),
            doc_refusal: None,
            script: VecDeque::new(),
            requests: Vec::new(),
            fetches: 0,
            fetches_allowed: usize::MAX,
            advance_on_stale: None,
            served_on_stale: VecDeque::new(),
            served_after_publish: VecDeque::new(),
        })))
    }

    /// A node that holds no list of the account yet.
    pub(crate) fn without_a_list() -> Self {
        let node = Self::serving(Vec::new());
        node.state().list = None;
        node
    }

    /// Serves `doc` as the `IdentityDoc` of the account; a node holds none until then.
    pub(crate) fn serve_doc(&self, doc: Vec<u8>) {
        self.state().doc = Some(doc);
    }

    /// The `IdentityDoc`s published so far, in order.
    pub(crate) fn docs_published(&self) -> Vec<Vec<u8>> {
        self.state().docs_published.clone()
    }

    /// Refuses the next publish of an `IdentityDoc` with `code`.
    pub(crate) fn refuse_next_doc(&self, code: ErrorCode) {
        self.state().doc_refusal = Some(code);
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ListState> {
        self.0.lock().expect("directory state")
    }

    /// The next publish requests are answered in this order; once the script is
    /// empty a publish is accepted.
    pub(crate) fn script(&self, answers: &[Publish]) {
        self.state().script = answers.iter().copied().collect();
    }

    /// Every request received so far.
    pub(crate) fn requests(&self) -> Vec<Request> {
        self.state().requests.clone()
    }

    /// The lists published so far, in order.
    pub(crate) fn published(&self) -> Vec<Vec<u8>> {
        self.state()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::Publish(list) => Some(list.clone()),
                Request::Fetch => None,
            })
            .collect()
    }

    /// Replaces the list the node serves (a sibling device published meanwhile).
    pub(crate) fn serve(&self, list: Vec<u8>) {
        self.state().list = Some(list);
    }

    /// Lets `allowed` fetches through; every later one fails on the wire.
    pub(crate) fn fail_fetches_after(&self, allowed: usize) {
        self.state().fetches_allowed = allowed;
    }

    /// Lets every fetch through again (the network came back).
    pub(crate) fn allow_all_fetches(&self) {
        self.state().fetches_allowed = usize::MAX;
    }

    /// The list the node serves now.
    pub(crate) fn served(&self) -> Option<Vec<u8>> {
        self.state().list.clone()
    }

    /// A sibling device publishes meanwhile: each `STALE` or `CONFLICT` answer
    /// also makes the node serve the next of these lists, in order, as a real
    /// node that holds the version it reports does.
    pub(crate) fn serve_when_stale(&self, lists: Vec<Vec<u8>>) {
        self.state().served_on_stale = lists.into();
    }

    /// Another list is served once the next publish requests are over, however
    /// the node answered them (a sibling device published at the same time):
    /// each `Accept`, `Lost` or `Hang` answer is followed by the next of these
    /// lists, in order, which replaces the list the answer stored.
    pub(crate) fn serve_after_publish(&self, lists: Vec<Vec<u8>>) {
        self.state().served_after_publish = lists.into();
    }

    /// Moves `clock` forward by `by` each time a publish is refused as `STALE`
    /// (time passes while the node thinks).
    pub(crate) fn advance_when_stale(&self, clock: &Arc<ManualMonotonic>, by: Duration) {
        self.state().advance_on_stale = Some((Arc::clone(clock), by));
    }
}

impl DirectoryNode for ListNode {
    fn node_peer_id(&self) -> Vec<u8> {
        b"scripted list node".to_vec()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &crate::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        let hangs = {
            let mut state = self.state();
            match request {
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::DeviceList,
                    ..
                } => {
                    state.requests.push(Request::Fetch);
                    state.fetches += 1;
                    if state.fetches > state.fetches_allowed {
                        return Err(TransportError::TimedOut);
                    }
                    return Ok(state.list.clone().map_or_else(
                        || DirectoryResponse::error(ErrorCode::NotFound),
                        |record| DirectoryResponse::FetchRecord { record },
                    ));
                }
                DirectoryRequest::PublishRecord {
                    kind: RecordKind::DeviceList,
                    record,
                } => {
                    state.requests.push(Request::Publish(record.clone()));
                    let answer = state.script.pop_front().unwrap_or(Publish::Accept);
                    match answer {
                        Publish::Accept => {
                            state.list = Some(record);
                            state.serve_next_after_publish();
                            return Ok(DirectoryResponse::PublishRecord { version: 0 });
                        }
                        Publish::Stale(floor) => {
                            if let Some((clock, by)) = &state.advance_on_stale {
                                clock.advance(*by);
                            }
                            if let Some(list) = state.served_on_stale.pop_front() {
                                state.list = Some(list);
                            }
                            return Ok(DirectoryResponse::stale(floor));
                        }
                        Publish::Conflict => {
                            if let Some(list) = state.served_on_stale.pop_front() {
                                state.list = Some(list);
                            }
                            return Ok(DirectoryResponse::error(ErrorCode::Conflict));
                        }
                        Publish::Refuse(code) => return Ok(DirectoryResponse::error(code)),
                        Publish::Lost { stored } => {
                            if stored {
                                state.list = Some(record);
                            }
                            state.serve_next_after_publish();
                            return Err(TransportError::TimedOut);
                        }
                        Publish::Hang { stored } => {
                            if stored {
                                state.list = Some(record);
                            }
                            state.serve_next_after_publish();
                            true
                        }
                    }
                }
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::IdentityDoc,
                    ..
                } => {
                    return Ok(state.doc.clone().map_or_else(
                        || DirectoryResponse::error(ErrorCode::NotFound),
                        |record| DirectoryResponse::FetchRecord { record },
                    ));
                }
                DirectoryRequest::PublishRecord {
                    kind: RecordKind::IdentityDoc,
                    record,
                } => {
                    state.docs_published.push(record.clone());
                    if let Some(code) = state.doc_refusal.take() {
                        return Ok(DirectoryResponse::error(code));
                    }
                    state.doc = Some(record);
                    return Ok(DirectoryResponse::PublishRecord { version: 0 });
                }
                _ => return Ok(DirectoryResponse::error(ErrorCode::Invalid)),
            }
        };
        if hangs {
            std::future::pending::<()>().await;
        }
        Err(TransportError::TimedOut)
    }
}

/// An existing device that sent a provisioning to a new device that opened it,
/// on a real profile, with a scripted directory.
pub(crate) struct Scene {
    pub(crate) clock: Arc<ManualClock>,
    pub(crate) monotonic: Arc<ManualMonotonic>,
    pub(crate) existing: Existing,
    pub(crate) new: NewDevice,
    pub(crate) device: ExistingDevice,
    pub(crate) bound: BoundProvisioning,
    /// What `send` reported.
    pub(crate) receipt: ProvisioningReceipt,
    pub(crate) profile: Profile,
    pub(crate) directory: DirectoryClient<ListNode>,
    pub(crate) node: ListNode,
    profile_dir: tempfile::TempDir,
    /// Ends the test when a poll of a receiver never answers.
    limit: ReadLimit,
}

/// What keeps the profile of a [`Scene`] usable after it left the scene: the
/// folder that holds its files.
pub(crate) struct ProfileHold {
    _profile_dir: tempfile::TempDir,
    _limit: ReadLimit,
}

/// One linking from the offer to the provisioning the new device opened.
struct Linking {
    new: NewDevice,
    device: ExistingDevice,
    bound: BoundProvisioning,
    receipt: ProvisioningReceipt,
}

impl Linking {
    async fn begin(
        clock: &Arc<ManualClock>,
        monotonic: &Arc<ManualMonotonic>,
        existing: &Existing,
        profile: &Profile,
        grants: Vec<CarriedGrant>,
    ) -> Self {
        let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
        let (address, peer) = node_address();
        let code = code_text(&address, &new.bundle, NONCE);
        let connector = ScriptedConnector::serving(&peer, &new.bundle);
        let mut device = ExistingDevice::new(
            Arc::clone(clock) as Arc<dyn Clock>,
            Arc::clone(monotonic) as Arc<dyn MonotonicClock>,
        );
        let offer = device.offer(&connector, &code).await.expect("offer");
        let shown = offer.check_code().to_display_text();
        let confirmed = offer.confirm_typed(&shown).expect("confirmed");
        let receipt = device
            .send(
                confirmed,
                UserAuthorization::for_test(&existing.account),
                profile,
                &existing.own(),
                grants,
            )
            .await
            .expect("sent");
        let blobs = connector.put_blobs();
        let [blob] = blobs.as_slice() else {
            panic!("one provisioning must be put");
        };
        let bound = new.receive(existing, blob, Arc::clone(clock) as Arc<dyn Clock>);
        Self {
            new,
            device,
            bound,
            receipt,
        }
    }
}

impl Scene {
    /// A device that sent `grants` and holds the signed records of the first
    /// version of its account, in its profile and at the node.
    pub(crate) async fn linking(grants: Vec<CarriedGrant>) -> Self {
        Self::linking_listing(&[b"public".to_vec()], grants).await
    }

    /// As [`Scene::linking`], for an account whose `IdentityDoc` lists exactly
    /// `listed`.
    pub(crate) async fn linking_listing(listed: &[Vec<u8>], grants: Vec<CarriedGrant>) -> Self {
        let clock = manual_clock();
        let monotonic = Arc::new(ManualMonotonic::stopped());
        let mut existing = Existing::listing_networks(SEED, listed, clock.as_ref());
        let (directory_dir, profile) = existing.take_profile();
        let linking = Linking::begin(&clock, &monotonic, &existing, &profile, grants).await;
        profile
            .keep_published_records(
                &existing.account.account_id().expect("account id"),
                &existing.identity_doc,
                &existing.device_list,
            )
            .expect("first records kept");
        let node = ListNode::serving(existing.device_list.clone());
        Self {
            clock,
            monotonic,
            existing,
            new: linking.new,
            device: linking.device,
            bound: linking.bound,
            receipt: linking.receipt,
            profile,
            directory: DirectoryClient::new(node.clone()),
            node,
            profile_dir: directory_dir,
            limit: ReadLimit::default(),
        }
    }

    /// Moves the device that holds the pending linking into the profile as its
    /// one linking state, the way a real profile holds it, and returns the
    /// handle. `device` is left an unrelated fresh device. Use it for the tests
    /// of the readers of the mailbox (`Receiver`, `ProfileInbox`), which reach
    /// the state only through the profile's handle; the state-level tests keep
    /// using `device`.
    pub(crate) fn share_device(&mut self) -> OwnLinking {
        let spare = ExistingDevice::new(
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Arc::clone(&self.monotonic) as Arc<dyn MonotonicClock>,
        );
        let pending = std::mem::replace(&mut self.device, spare);
        self.profile.install_linking(OwnLinking::of_device(pending));
        self.profile.linking().clone()
    }

    /// Gives the profile up, with what must outlive it: its folder. A test that hands the profile to a messenger keeps the
    /// second value until the end.
    pub(crate) fn into_profile(self) -> (Profile, ProfileHold) {
        let Self {
            profile,
            profile_dir,
            limit,
            ..
        } = self;
        (
            profile,
            ProfileHold {
                _profile_dir: profile_dir,
                _limit: limit,
            },
        )
    }

    /// A second linking of the same account: a new existing-device state and a
    /// new device, on the same profile and at the same node. The previous
    /// linking is over (it failed, or its device was dropped).
    pub(crate) async fn link_again(&mut self, grants: Vec<CarriedGrant>) {
        let linking = Linking::begin(
            &self.clock,
            &self.monotonic,
            &self.existing,
            &self.profile,
            grants,
        )
        .await;
        self.new = linking.new;
        self.device = linking.device;
        self.bound = linking.bound;
        self.receipt = linking.receipt;
    }

    /// Opens the profile again from its file: the application was killed and
    /// started again, so nothing but the file remains.
    pub(crate) fn restart_profile(&mut self) {
        // The old handle is dropped by the assignment, after the new one is
        // open, so the new one is made without the single-open lock; the old state goes with it, as
        // it does in a killed process.
        let path = self.profile_dir.path().join(PROFILE_FILE);
        self.profile = Profile::sharing_the_file(|| {
            Profile::open_or_create(
                &path,
                PASSWORD.as_bytes(),
                crate::linking::test_support::SEED,
            )
        })
        .expect("profile reopened");
    }

    /// The blob of the one reply, sealed on the session of the provisioning.
    pub(crate) fn blob_of(&mut self, body: &ReplyBody<'_>) -> Vec<u8> {
        let payload = write_reply(body).expect("written");
        self.blob_of_payload(&payload)
    }

    /// As [`Scene::blob_of`] for a payload the test wrote.
    pub(crate) fn blob_of_payload(&mut self, payload: &SecretPayload) -> Vec<u8> {
        let ciphertext = seal_after_r3(&mut self.bound, &self.existing, payload);
        reply_blob(&self.new, ciphertext)
    }

    /// The blob of a reply of kind "confirmed".
    pub(crate) fn confirmed_blob(
        &mut self,
        key: &DeviceAuthPublicKey,
        grants: &[WriteGrant],
    ) -> Vec<u8> {
        self.blob_of(&ReplyBody::Confirmed {
            device_key: &SdkDeviceAuthPublicKey::from_crypto(*key),
            grants,
        })
    }

    /// Holds a valid reply and confirms the account number.
    pub(crate) fn held_and_confirmed(&mut self, key: &DeviceAuthPublicKey, grants: &[WriteGrant]) {
        let blob = self.confirmed_blob(key, grants);
        assert_eq!(self.device.handle_reply_blob(&blob), Ok(ReplyEvent::Held));
        self.device
            .pending()
            .expect("pending")
            .confirm_account_number();
    }

    /// Step four against the scripted directory.
    pub(crate) async fn apply(&mut self) -> Result<Option<LinkedDevice>, StepFourError> {
        let held = self.existing.held_list();
        self.apply_held(&held).await
    }

    /// Step four with `held` as the list this device holds.
    pub(crate) async fn apply_held(
        &mut self,
        held: &pigeon_core::own_list::VerifiedOwnList,
    ) -> Result<Option<LinkedDevice>, StepFourError> {
        self.device
            .apply_reply(StepFour {
                directory: &mut self.directory,
                profile: &self.profile,
                account: &self.existing.handle,
                identity_doc: &crate::identifiers::VerifiedIdentityDoc::from_crypto(
                    self.existing.doc.clone(),
                ),
                identity_doc_bytes: &self.existing.identity_doc,
                held_device_list: &SdkVerifiedOwnList::from_core(held.clone()),
            })
            .await
    }
}
