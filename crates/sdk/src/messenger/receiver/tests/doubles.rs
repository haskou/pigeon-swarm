// SPDX-License-Identifier: AGPL-3.0-only
//! The stand-ins of the receiver tests: a node that keeps a mailbox queue and an
//! intro queue, serves the first page of each (64 blobs, as the real node does),
//! deletes only what a confirm names and records every confirm with the class
//! of the connection it came on; and a normal handler that follows a script per
//! blob.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::{
    collections::{HashMap, VecDeque},
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::{
    clock::Clock, mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_proof::BlobDigest,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests, limits::MAX_GET_BLOBS},
};
use zeroize::Zeroizing;

use crate::{
    error::TransportError,
    linking::InboxOutcome,
    mailbox_vault::MailboxVault as _,
    messenger::{Opens, ProfileOpens, Receiver, receiver::cursor::Digest},
    port::{IntroNode, IntroSigner, OwnIntroQueue, OwnMailboxNode, SendPermit},
    profile::{
        ReceiveError, Received, Replies,
        devices::{grants::gate::Held, own_observation::tests::Scene},
    },
};

/// The digest a node derives for `blob` (spec section 4.5.9). It is not the
/// function of the receiver: a test that used that one would agree with a
/// receiver that names the wrong bytes.
pub(super) fn digest_of(blob: &[u8]) -> Digest {
    *BlobDigest::of(blob).as_bytes()
}

/// The class of the connection a confirm came on (ADR 0021 section 2.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    /// Class U: the own mailbox.
    Own,
    /// Class N: the intro queue.
    Named,
}

/// One confirm the node was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Confirm {
    /// The class of the connection.
    pub(super) class: Class,
    /// The time the own mailbox signed; `None` for the intro queue, which signs
    /// a challenge.
    pub(super) time_ms: Option<u64>,
    /// The digests named, in the order the request carried them.
    pub(super) digests: Vec<Digest>,
}

#[derive(Default)]
struct NodeState {
    mailbox: Vec<Vec<u8>>,
    intro: Vec<Vec<u8>>,
    /// Serve more than one page (a node that is not the real one).
    serves_everything: bool,
    confirms: Vec<Confirm>,
    /// The answers of the next confirms, one each; `Ok` once they are used up.
    answers: VecDeque<Result<(), TransportError>>,
    /// A confirm of the own mailbox waits for ever (a node that does not answer).
    holds_confirms: bool,
    /// The read of the intro queue fails (a node that does not answer on the named connection).
    intro_unreadable: bool,
}

/// The node of a test, shared by its two connections and the test.
#[derive(Clone, Default)]
pub(super) struct Node(Arc<Mutex<NodeState>>);

impl Node {
    fn state(&self) -> MutexGuard<'_, NodeState> {
        self.0.lock().unwrap()
    }

    /// Appends `blob` to the queue of `source`.
    pub(super) fn put(&self, source: BlobSource, blob: Vec<u8>) {
        self.queue(source, |queue| queue.push(blob));
    }

    /// The node drops the oldest blob of `source` (expiry, or the confirm of
    /// another reader).
    pub(super) fn drop_oldest(&self, source: BlobSource) {
        self.queue(source, |queue| {
            queue.remove(0);
        });
    }

    /// The blobs `source` holds now.
    pub(super) fn held(&self, source: BlobSource) -> Vec<Vec<u8>> {
        self.queue(source, |queue| queue.clone())
    }

    /// The confirms the node was asked for, in order.
    pub(super) fn confirms(&self) -> Vec<Confirm> {
        self.state().confirms.clone()
    }

    /// The next confirm is answered with `answer` instead of being applied.
    pub(super) fn answer_next_confirm(&self, answer: Result<(), TransportError>) {
        self.state().answers.push_back(answer);
    }

    /// The confirms of the own mailbox wait for ever while `held` is set: nothing is applied.
    pub(super) fn hold_confirms(&self, held: bool) {
        self.state().holds_confirms = held;
    }

    /// The reads of the intro queue fail while `failing` is set.
    pub(super) fn fail_intro_reads(&self, failing: bool) {
        self.state().intro_unreadable = failing;
    }

    /// The node serves the whole queue, not the first 64 blobs.
    pub(super) fn serve_everything(&self) {
        self.state().serves_everything = true;
    }

    fn queue<T>(&self, source: BlobSource, use_queue: impl FnOnce(&mut Vec<Vec<u8>>) -> T) -> T {
        let mut state = self.state();
        match source {
            BlobSource::Mailbox => use_queue(&mut state.mailbox),
            BlobSource::IntroQueue => use_queue(&mut state.intro),
        }
    }

    fn read(&self, source: BlobSource) -> Vec<Vec<u8>> {
        let everything = self.state().serves_everything;
        self.queue(source, |queue| {
            let page = if everything {
                queue.len()
            } else {
                MAX_GET_BLOBS
            };
            queue.iter().take(page).cloned().collect()
        })
    }

    fn apply(&self, source: BlobSource, confirm: &Confirm) -> Result<(), TransportError> {
        let answer = {
            let mut state = self.state();
            state.confirms.push(confirm.clone());
            state.answers.pop_front().unwrap_or(Ok(()))
        };
        answer?;
        self.queue(source, |queue| {
            queue.retain(|blob| !confirm.digests.contains(&digest_of(blob)));
        });
        Ok(())
    }
}

/// The class U connection of a [`Node`].
pub(super) struct OwnConnection(pub(super) Node);

impl OwnMailboxNode for OwnConnection {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(self.0.read(BlobSource::Mailbox)))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let confirm = Confirm {
            class: Class::Own,
            time_ms: Some(confirm_ts_ms),
            digests: digests
                .as_slice()
                .iter()
                .map(|digest| *digest.as_bytes())
                .collect(),
        };
        let node = self.0.clone();
        async move {
            let held = node.state().holds_confirms;
            if held {
                std::future::pending::<()>().await;
            }
            node.apply(BlobSource::Mailbox, &confirm)
        }
    }
}

/// The class N connection of a [`Node`].
pub(super) struct NamedConnection(pub(super) Node);

impl IntroNode for NamedConnection {
    fn send_intro(
        &mut self,
        _device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), crate::error::IntroSendError>> + Send {
        ready(Err(crate::error::IntroSendError::TicketRefused))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        let unreadable = self.0.state().intro_unreadable;
        ready(if unreadable {
            Err(TransportError::TimedOut)
        } else {
            Ok(self.0.read(BlobSource::IntroQueue))
        })
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let confirm = Confirm {
            class: Class::Named,
            time_ms: None,
            digests: names
                .as_slice()
                .iter()
                .map(|name| *name.as_bytes())
                .collect(),
        };
        ready(self.0.apply(BlobSource::IntroQueue, &confirm))
    }
}

/// What the scripted handler does with a blob.
#[derive(Clone, Copy)]
pub(super) enum Step {
    /// Opens it: the text is the blob itself, no sender confirmed.
    Opens,
    /// Opens it as a control message.
    Control,
    /// Refuses it with the error this builds.
    Refuses(fn() -> ReceiveError),
}

#[derive(Default)]
struct Script {
    steps: HashMap<Vec<u8>, VecDeque<Step>>,
    seen: Vec<Vec<u8>>,
    /// The grant the handler hands out with the open of a blob, once.
    holds: HashMap<Vec<u8>, Held>,
    /// What the last open held, until taken.
    taken: Option<Held>,
}

/// A normal handler that follows a script per blob: each call takes the next
/// step of that blob, and a blob with no step left (or none) opens. It records
/// every blob it is given, so a test sees which blobs were opened again.
#[derive(Clone, Default)]
pub(super) struct ScriptedOpens(Arc<Mutex<Script>>);

impl ScriptedOpens {
    /// The steps `blob` goes through, one per time the handler is given it.
    pub(super) fn script(&self, blob: &[u8], steps: &[Step]) {
        self.0
            .lock()
            .unwrap()
            .steps
            .insert(blob.to_vec(), steps.iter().copied().collect());
    }

    /// The open of `blob` that succeeds holds `held` for the receiver, once.
    pub(super) fn holds(&self, blob: &[u8], held: Held) {
        self.0.lock().unwrap().holds.insert(blob.to_vec(), held);
    }

    /// How many times the handler was given `blob`.
    pub(super) fn times_given(&self, blob: &[u8]) -> usize {
        self.0
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(|seen| seen.as_slice() == blob)
            .count()
    }
}

impl Opens for ScriptedOpens {
    fn open(
        &mut self,
        _account: &Account,
        blob: &[u8],
        _source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        let mut script = self.0.lock().unwrap();
        script.seen.push(blob.to_vec());
        script.taken = None;
        let step = script
            .steps
            .get_mut(blob)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Step::Opens);
        let opened = match step {
            Step::Opens => Ok(Received::Unconfirmed(Zeroizing::new(blob.to_vec()))),
            Step::Control => Ok(Received::Control),
            Step::Refuses(error) => Err(error()),
        };
        if opened.is_ok() {
            script.taken = script.holds.remove(blob);
        }
        opened
    }

    fn take_replies(&mut self) -> Replies {
        Replies {
            held: self.0.lock().unwrap().taken.take(),
            ..Replies::default()
        }
    }
}

/// The text of an outcome that [`Step::Opens`] made.
pub(super) fn text_of(outcome: Option<InboxOutcome>) -> Vec<u8> {
    match outcome {
        Some(InboxOutcome::UnconfirmedMessage(text)) => text.to_vec(),
        _ => panic!("the poll returned no unconfirmed message"),
    }
}

/// A profile of a real account on disk, with its mailbox.
pub(super) struct Fixture {
    pub(super) scene: Scene,
    network: NetworkId,
}

impl Fixture {
    /// A profile that holds the baseline of its own records, with a mailbox in
    /// the public network.
    pub(super) fn new() -> Self {
        let scene = Scene::new();
        scene.baseline();
        Self::over(scene)
    }

    /// A profile with no baseline yet: [`Scene::remove_this_device`] makes one.
    pub(super) fn unbaselined() -> Self {
        Self::over(Scene::new())
    }

    fn over(scene: Scene) -> Self {
        let network = NetworkId::new(b"public".to_vec()).unwrap();
        scene
            .profile
            .create(&SdkNetworkId::from_proto(network.clone()), &SystemClock)
            .unwrap();
        Self { scene, network }
    }

    /// A receiver over `node`, whose blobs go to the real inbox of the profile.
    pub(super) fn receiver(&self, node: &Node) -> Receiver<'_, OwnConnection, NamedConnection> {
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let opens = Box::new(ProfileOpens::new(self.scene.profile.inbox(clock)));
        self.receiver_opening(node, opens)
    }

    /// A receiver over `node`, whose blobs go to `opens`. Opening a receiver
    /// again over the same profile is the restart of the application: nothing of
    /// the first one is remembered.
    pub(super) fn receiver_opening<'p>(
        &'p self,
        node: &Node,
        opens: Box<dyn Opens + 'p>,
    ) -> Receiver<'p, OwnConnection, NamedConnection> {
        let mailbox = self
            .scene
            .profile
            .load(&SdkNetworkId::from_proto(self.network.clone()))
            .unwrap()
            .unwrap();
        Receiver::from_parts(
            &self.scene.profile,
            Arc::new(self.scene.profile.device_account().unwrap()),
            OwnConnection(node.clone()),
            NamedConnection(node.clone()),
            opens,
            mailbox,
            self.scene.profile.linking().clone(),
        )
    }
}

/// The refill of a double that sends nothing: no node was reached.
pub(super) fn no_refill() -> crate::profile::pending_publication::Attempt {
    crate::profile::pending_publication::Attempt::nothing_sent()
}
