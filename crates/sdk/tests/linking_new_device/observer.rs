// SPDX-License-Identifier: AGPL-3.0-only
//! A code observer against the real wire (ADR 0025 threat T12 and residual R6;
//! spec section 3.2 step 3): someone who saw the code has the nonce, provisions
//! an account of its own alone, and N1 to N6 accept it. The number the new
//! device shows at step 3 is then the account number of the observer's account,
//! never the step-2 check code of the temporary account, so it does not match
//! the number the user's own device shows. Real nodes, real signed records,
//! real libsignal sessions; the observer and the user are two real
//! `ExistingDevice`s of two accounts.
//!
//! Two tests wrap the new device's connection to its node so that the user's
//! real `send` runs right before the node withdraws the invitation (N7): the
//! provisioning of the user then lands after the new device decided, which is
//! the late race of R6. The wrapper forwards every request unchanged; nothing is
//! faked.

use pigeon_sdk::linking::{ConfirmedOffer, RefusalOutcome};
use pigeon_sdk::linking_code::CheckCode;

use super::*;

/// The seed of the observer's account, which is not the user's.
const OBSERVER_SEED: &[u8; 64] =
    b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// The confirmed offer of an existing device over the real wire.
type Confirmed = ConfirmedOffer<<Libp2pConnector as LinkingConnector>::Node>;

/// What runs once, just before the node is asked to withdraw the invitation.
/// It is a plain closure that drives its own future on the test's runtime: the
/// `Profile` of an existing device is not `Sync`, so the future of a `send`
/// that borrows one cannot be a `Send` future of its own.
type Hook = Box<dyn FnOnce() + Send>;

/// The hook of one linking, shared by its connector and the nodes it opened.
type SharedHook = Arc<Mutex<Option<Hook>>>;

/// The connector of the new device in this module: the real one, plus the
/// [`Hook`] at the withdrawal of the invitation.
struct HookedConnector {
    hook: SharedHook,
}

/// A real connection to a node that runs the hook before `close_linking`.
struct HookedNode {
    inner: <Libp2pConnector as LinkingConnector>::Node,
    hook: SharedHook,
}

impl LinkingConnector for HookedConnector {
    type Node = HookedNode;

    async fn connect_linking(&self, address: &str) -> Result<HookedNode, TransportError> {
        Ok(HookedNode {
            inner: Libp2pConnector.connect_linking(address).await?,
            hook: Arc::clone(&self.hook),
        })
    }
}

impl LinkingNode for HookedNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        self.inner.publish_linking_bundle(bundle).await
    }

    async fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        self.inner.fetch_linking_bundle(account_id).await
    }

    async fn close_linking(&mut self, identity: &TemporaryIdentity) -> Result<(), TransportError> {
        let hook = self.hook.lock().unwrap().take();
        if let Some(hook) = hook {
            tokio::task::block_in_place(hook);
        }
        self.inner.close_linking(identity).await
    }

    async fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<IntroTicket, TransportError> {
        self.inner.reserve_linking_intro(bundle).await
    }

    async fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.inner.put_linking_intro(bundle, ticket, blob).await
    }

    async fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.inner.read_linking_intro(identity).await
    }

    async fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        self.inner.confirm_linking_intro(identity, names).await
    }
}

/// One account with an existing device that can provision: the user (whose
/// account the linking is for) or the observer (who has only the code).
struct Party {
    existing: Arc<Existing>,
    seed: &'static [u8; 64],
    holder: Arc<LinkingHolder>,
}

/// An existing device of the account `existing` made from `seed`, with a linking
/// state of its own.
fn party(existing: Arc<Existing>, seed: &'static [u8; 64]) -> Party {
    Party {
        existing,
        seed,
        holder: Arc::new(LinkingHolder::new(
            Arc::new(SystemClock),
            Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
        )),
    }
}

impl Party {
    /// The grant for `mailbox` that this party's provisioning carries.
    fn grant(&self, mailbox: &OwnMailbox) -> CarriedGrant {
        let sender = GrantSender::of_device(
            &self.existing.account.account_id().unwrap(),
            &self.existing.public_key(),
        );
        let grant = WriteGrant::new(
            network(),
            mailbox.mailbox_id(),
            mailbox.write_key(),
            mailbox.registration_version(),
        );
        CarriedGrant::new(sender, grant)
    }

    /// The account number of this party's account: what its device shows at
    /// step 3, computed here from the account id.
    fn account_number(&self) -> CheckCode {
        CheckCode::of(&self.existing.account.account_id().unwrap())
    }

    /// E1 to E8: reads the code, checks the bundle at the node and confirms the
    /// number it shows. Returns the offer and the step-2 check code it showed.
    async fn offer(&self, code: &str) -> (Confirmed, String) {
        let offer = self
            .holder
            .lock()
            .await
            .offer(&Libp2pConnector, code, CodeOrigin::Scanned)
            .await
            .expect("E1 to E7");
        let step_two = offer.check_code().to_display_text();
        (offer.confirm_displayed_match().expect("E8"), step_two)
    }

    /// E9: provisions the account with a grant for `mailbox`.
    async fn send(&self, confirmed: Confirmed, mailbox: &OwnMailbox) {
        self.try_send(confirmed, mailbox).await.expect("E9");
    }

    /// E9, with the error it ends in.
    async fn try_send(
        &self,
        confirmed: Confirmed,
        mailbox: &OwnMailbox,
    ) -> Result<(), LinkingError> {
        let (_directory, profile, authorization) = support::confirmed_profile_for_seed(self.seed);
        self.holder
            .lock()
            .await
            .send(
                confirmed,
                authorization,
                &profile,
                &self.existing.own(),
                vec![self.grant(mailbox)],
            )
            .await
            .map(|_receipt| ())
    }

    /// The number the pending linking of this party shows at step 3, or `None`
    /// when no linking is pending.
    async fn pending_account_number(&self) -> Option<CheckCode> {
        self.holder
            .lock()
            .await
            .pending()
            .map(|pending| pending.account_number())
    }

    /// The version of the account's `DeviceList` as the node at `address`
    /// serves it.
    async fn device_list_version(&self, address: &str) -> u64 {
        let bytes = DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
            .fetch_record(
                RecordKind::DeviceList,
                *self.existing.account.account_id().unwrap().as_bytes(),
            )
            .await
            .unwrap();
        VerifiedDeviceList::verify(&bytes, self.existing.verified_doc.keys(), None)
            .unwrap()
            .version()
    }
}

/// What `mailbox` holds on the node at `address`.
async fn blobs_in(address: &str, mailbox: &OwnMailbox) -> Vec<Vec<u8>> {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap()
}

/// A new device with a published invitation, the user and an observer who both
/// know its code. The user's mailbox is the world's; the observer has one of its
/// own on the same reply node.
struct Observation {
    world: World,
    user: Party,
    observer: Party,
    observer_mailbox: OwnMailbox,
    _observer_profile: TestProfile,
    linking: NewDeviceLinking<HookedConnector>,
    hook: SharedHook,
    code: zeroize::Zeroizing<String>,
}

impl Observation {
    async fn new() -> Self {
        // Every test device is on the loopback prefix, so the observer and the
        // user share a source prefix at the node. With the default divisor of 4 a
        // prefix holds 256 KiB of the 1 MiB queue, which one provisioning fills
        // (the R2 bound, `linking_invitation.rs`), and the user's provisioning
        // would be refused for that and not for the decision under test. A
        // divisor of 2 gives the prefix room for both.
        let world = World::with_node_flags(&["--intro-prefix-queue-divisor", "2"]).await;
        let hook = SharedHook::default();
        let linking = NewDeviceLinking::publish(
            HookedConnector {
                hook: Arc::clone(&hook),
            },
            &world.addresses[..1],
            Arc::new(SystemClock),
            Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
        )
        .await
        .expect("N0 against the real node");
        let code = linking.code().unwrap().to_text();
        let observer_existing = Arc::new(Existing::with_seed(OBSERVER_SEED));
        for address in &world.addresses {
            publish(
                address,
                RecordKind::IdentityDoc,
                observer_existing.identity_doc.clone(),
            )
            .await;
            publish(
                address,
                RecordKind::DeviceList,
                observer_existing.device_list.clone(),
            )
            .await;
        }
        let observer_profile = TestProfile::new();
        let observer_mailbox = registered_mailbox(&observer_profile, &world.addresses[1]).await;
        Self {
            user: party(Arc::clone(&world.existing), SEED_TEXT),
            observer: party(observer_existing, OBSERVER_SEED),
            observer_mailbox,
            _observer_profile: observer_profile,
            world,
            linking,
            hook,
            code,
        }
    }

    /// The observer provisions its own account, alone. Returns the step-2
    /// check code its device showed.
    async fn observer_provisions(&self) -> String {
        let (confirmed, step_two) = self.observer.offer(&self.code).await;
        self.observer.send(confirmed, &self.observer_mailbox).await;
        step_two
    }

    /// What the observer's mailbox holds on the reply node.
    async fn observer_replies(&self) -> Vec<Vec<u8>> {
        blobs_in(&self.world.addresses[1], &self.observer_mailbox).await
    }

    /// Arms the late race of R6: the user's real `send` of `confirmed` runs
    /// when the new device asks the node to withdraw the invitation (N7), that
    /// is after it judged the queue and decided.
    fn arm_the_users_send_at_the_withdrawal(&self, confirmed: Confirmed) {
        let (directory, profile, authorization) =
            support::confirmed_profile_for_seed(self.user.seed);
        let grant = self.user.grant(&self.world.mailbox);
        let holder = Arc::clone(&self.user.holder);
        let existing = Arc::clone(&self.user.existing);
        let runtime = tokio::runtime::Handle::current();
        let send: Hook = Box::new(move || {
            let _directory = directory;
            runtime.block_on(async {
                holder
                    .lock()
                    .await
                    .send(
                        confirmed,
                        authorization,
                        &profile,
                        &existing.own(),
                        vec![grant],
                    )
                    .await
                    .expect("the user's E9 lands before the node withdraws the invitation");
            });
        });
        *self.hook.lock().unwrap() = Some(send);
    }

    /// The late race: the user offered and confirmed, the observer provisions
    /// its own account, the new device decides on it, and the user's provisioning
    /// lands behind the decision. Returns the step-2 check code, the same on
    /// both devices (it is the temporary account's).
    async fn the_late_race() -> (Self, String) {
        let mut scene = Self::new().await;
        let (confirmed, step_two) = scene.user.offer(&scene.code).await;
        scene.arm_the_users_send_at_the_withdrawal(confirmed);
        scene.observer_provisions().await;
        assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
        assert!(
            scene.hook.lock().unwrap().is_none(),
            "the user's send ran at the withdrawal"
        );
        (scene, step_two)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number()
{
    let mut scene = Observation::new().await;
    let step_two = scene.observer_provisions().await;
    assert_eq!(
        scene.linking.poll().await,
        Ok(Watch::Accepted),
        "N1 to N6 accept an account that is alone and bound to its sender"
    );
    let shown = scene
        .linking
        .account_number()
        .expect("shown while accepted");
    assert_eq!(
        shown,
        scene.observer.account_number(),
        "step 3 shows the account number of the observer's account"
    );
    assert_ne!(
        shown,
        scene.user.account_number(),
        "it is not the account number of the user's account"
    );
    assert_ne!(
        shown.to_display_text(),
        step_two,
        "it is not the step-2 check code that both devices showed"
    );
    assert!(!shown.matches(&step_two));
}

#[tokio::test(flavor = "multi_thread")]
async fn after_an_observer_was_accepted_the_users_send_is_refused_and_leaves_no_pending_linking() {
    let mut scene = Observation::new().await;
    let (confirmed, _) = scene.user.offer(&scene.code).await;
    scene.observer_provisions().await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    let sent = scene.user.try_send(confirmed, &scene.world.mailbox).await;
    assert!(
        matches!(sent, Err(LinkingError::Transport(_))),
        "the invitation is withdrawn at the node (N7): the user's send ends in a transport error \
         (the late-race test is the control: the same send lands before the withdrawal)"
    );
    assert!(
        scene.user.pending_account_number().await.is_none(),
        "no linking is pending on the user's device, so it shows no number"
    );
    assert!(
        scene.linking.account_number() == Some(scene.observer.account_number()),
        "the new device shows the observer's number"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ() {
    let (scene, step_two) = Observation::the_late_race().await;
    let user_number = scene
        .user
        .pending_account_number()
        .await
        .expect("the user's send started a pending linking");
    let new_number = scene
        .linking
        .account_number()
        .expect("shown while accepted");
    assert_eq!(
        user_number,
        scene.user.account_number(),
        "the user's device shows its own account number"
    );
    assert_eq!(
        new_number,
        scene.observer.account_number(),
        "the new device shows the account number of the provisioning it accepted"
    );
    assert_ne!(user_number, new_number);
    assert!(
        !new_number.matches(&user_number.to_display_text()),
        "the comparison of step 3 fails"
    );
    assert_ne!(user_number.to_display_text(), step_two);
    assert_ne!(new_number.to_display_text(), step_two);
}

#[tokio::test(flavor = "multi_thread")]
async fn numbers_differ_after_an_observer_provisioning_sends_only_the_refusal_and_wipes() {
    let mut scene = Observation::new().await;
    scene.observer_provisions().await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    let nodes = scene.world.nodes();
    let (dials, directory_log) = Recording::new();
    let outcome = scene
        .linking
        .numbers_differ(&dials, &nodes)
        .await
        .expect("accepted");
    assert_eq!(outcome, RefusalOutcome::Sent);
    assert_eq!(
        dials.outbound_dials(),
        vec![nodes.reply_node.clone()],
        "the one outbound dial is the reply node the caller named"
    );
    assert_eq!(
        dials.own_connections(),
        0,
        "the device's own node is not dialled"
    );
    assert!(
        directory_log.lock().unwrap().is_empty(),
        "no directory node is fetched from"
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(scene.linking.accepted().is_none());
    assert!(scene.linking.account_number().is_none());

    let blobs = scene.observer_replies().await;
    let [blob] = blobs.as_slice() else {
        panic!("one reply expected, got {}", blobs.len());
    };
    let event = scene
        .observer
        .holder
        .lock()
        .await
        .handle_reply_blob(blob)
        .unwrap();
    assert!(
        matches!(event, ReplyEvent::Cancelled),
        "A5: the observer's pending linking ends on the refusal"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn after_the_numbers_differ_neither_account_lists_a_new_device() {
    let (mut scene, _) = Observation::the_late_race().await;
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .numbers_differ(&Libp2pConnector, &nodes)
        .await
        .expect("accepted");
    assert_eq!(outcome, RefusalOutcome::Sent);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    {
        let mut user = scene.user.holder.lock().await;
        assert!(user.pending().is_some(), "the user's device still waits");
        user.cancel_pending();
        assert!(user.pending().is_none());
    }
    for address in &scene.world.addresses {
        assert_eq!(scene.user.device_list_version(address).await, 1);
        assert_eq!(scene.observer.device_list_version(address).await, 1);
    }
    assert!(
        blobs_in(&nodes.reply_node, &scene.world.mailbox)
            .await
            .is_empty(),
        "the refusal went to the grant of the accepted provisioning, not to the user"
    );
    assert_eq!(scene.observer_replies().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_new_device_shows_no_account_number_once_the_reply_is_sent() {
    let mut scene = Scene::confirmed().await;
    let existing_account = scene.world.existing.account.account_id().unwrap();
    assert_eq!(
        scene.linking.account_number(),
        Some(CheckCode::of(&existing_account)),
        "shown until the reply is sent"
    );
    assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
    assert_eq!(scene.linking.state(), LinkingState::Waiting);
    assert!(scene.linking.account_number().is_none());
}
