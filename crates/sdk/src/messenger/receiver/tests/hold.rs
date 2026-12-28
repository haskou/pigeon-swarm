// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver does with a message that waits at the node for the list of its sender
//! (`hold.rs`; ADR 0002 section 2.10, R7 receive side), at its own layer: when it opens the blob
//! again, how many lists a round asks for, what wakes it, what it logs, and what does not run
//! while a blob is held. The scripted handler refuses with `ContactListDue` as the real inbox
//! does; the directory is a double that answers when the test says so. What the real inbox stores
//! and names is tested with real sessions (`receive_hold.rs`).

use std::{
    future::{Future, pending, ready},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::{account::AccountId, clock::Timer as _, mothers};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

use super::{
    doubles::{Fixture, NamedConnection, Node, OwnConnection, ScriptedOpens, Step, text_of},
    duplicate::{holds, plant_expired},
};
use crate::{
    contacts::StoredContact,
    error::{SdkError, TransportError},
    messenger::{Receiver, receiver::Take},
    own_recheck::OwnListLearner,
    profile::{
        ContactListLearner, PrekeyStep, Profile, ReceiveError, ReceiverDirectory, UseOfNetwork,
        devices::grants::receive::PrekeyUpkeep, tests::log_capture::Capture,
    },
    test_profile_net::Peer,
};

/// The longest wait before the second fetch, at the default settings.
pub(super) const NEXT_TRY: Duration = Duration::from_secs(30);
/// The hold at the default settings.
const HOLD: Duration = Duration::from_mins(10);
const SECOND: Duration = Duration::from_secs(1);
pub(super) const DUE: Step = Step::Refuses(|| ReceiveError::ContactListDue);

#[derive(Default)]
pub(super) struct Asked {
    lists: Vec<AccountId>,
    pub(super) prekey_steps: usize,
    answers: bool,
    /// The fetch of the own list waits for ever.
    own_list_waits: bool,
    /// The contact whose list another path records during every fetch.
    recorded_meanwhile: Option<StoredContact>,
}

/// A class N connection whose node answers the fetch of a contact's list only when the test says
/// so, and that counts what it is asked.
#[derive(Clone, Default)]
pub(super) struct Contacts(Arc<Mutex<Asked>>);

impl Contacts {
    pub(super) fn asked(&self) -> MutexGuard<'_, Asked> {
        self.0.lock().unwrap()
    }

    fn lists(&self) -> usize {
        self.asked().lists.len()
    }

    pub(super) fn answer(&self) {
        self.asked().answers = true;
    }
}

impl OwnListLearner for Contacts {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        if self.asked().own_list_waits {
            Box::pin(pending())
        } else {
            Box::pin(ready(Ok(())))
        }
    }
}

impl ContactListLearner for Contacts {
    fn learn_contact_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        peer: &'call AccountId,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        let mut asked = self.asked();
        asked.lists.push(*peer);
        if let Some(other) = &asked.recorded_meanwhile {
            profile.note_lists_fetched_for_a_test(other);
        }
        Box::pin(ready(if asked.answers {
            Ok(())
        } else {
            Err(SdkError::Transport(silent()))
        }))
    }
}

impl PrekeyUpkeep for Contacts {
    fn keep_prekeys<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _used: &'call UseOfNetwork,
        _step: &'call mut PrekeyStep,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        self.asked().prekey_steps += 1;
        Box::pin(ready(()))
    }
}

impl ReceiverDirectory for Contacts {
    fn contacts(&mut self) -> Option<&mut dyn ContactListLearner> {
        Some(self)
    }

    fn prekeys(&mut self) -> Option<&mut dyn PrekeyUpkeep> {
        Some(self)
    }
}

/// The failure of a fetch that no node answered, told apart from a timeout.
fn silent() -> TransportError {
    TransportError::request(std::io::Error::other("the list was not served"))
}

fn is_silent(error: &SdkError) -> bool {
    error.to_string() == SdkError::Transport(silent()).to_string()
        && !matches!(error, SdkError::Transport(TransportError::TimedOut))
}

fn account(provisioning: &[u8; 64]) -> AccountId {
    *mothers::Account::of(provisioning).keys().account_id()
}

/// A profile, a node, the scripted handler and the directory of one receiver.
struct Setting {
    fixture: Fixture,
    node: Node,
    opens: ScriptedOpens,
    contacts: Contacts,
}

impl Setting {
    fn over(node: Node) -> Self {
        Self {
            fixture: Fixture::new(),
            node,
            opens: ScriptedOpens::default(),
            contacts: Contacts::default(),
        }
    }

    /// The user accepted `sender`: the list of nobody else is asked for.
    fn accept(&self, sender: &AccountId) {
        let profile = &self.fixture.scene.profile;
        profile.add_correspondent_crypto(sender).unwrap();
    }

    /// The mailbox holds a message of the accepted `sender` that goes through `steps`.
    fn message(&self, sender: AccountId, steps: &[Step]) -> Vec<u8> {
        self.accept(&sender);
        let blob = sender.as_bytes().to_vec();
        self.node.put(BlobSource::Mailbox, blob.clone());
        self.opens.script(&blob, steps);
        self.opens.due_for(&blob, sender);
        blob
    }

    fn receiver(&self) -> Receiver<'_, OwnConnection, NamedConnection> {
        self.fixture
            .receiver_opening(&self.node, Box::new(self.opens.clone()))
            .with_directory(Box::new(self.contacts.clone()))
    }

    fn advance(&self, time: Duration) {
        self.fixture.scene.clock.advance(time);
    }
}

fn bob() -> AccountId {
    account(mothers::provisioning_b())
}

fn three_contacts() -> [AccountId; 3] {
    [
        bob(),
        account(mothers::provisioning_c()),
        account(mothers::provisioning_d()),
    ]
}

#[tokio::test]
async fn a_held_message_is_not_opened_again_before_its_next_try() {
    let setting = Setting::over(Node::default());
    let blob = setting.message(bob(), &[DUE, DUE, Step::Opens]);
    let mut receiver = setting.receiver();

    for _ in 0..3 {
        assert!(receiver.poll().await.unwrap().is_none());
    }
    assert_eq!(setting.opens.times_given(&blob), 1, "one open for the try");
    assert_eq!(setting.contacts.lists(), 1);
    assert_eq!(
        setting.node.held(BlobSource::Mailbox),
        std::slice::from_ref(&blob)
    );

    setting.advance(NEXT_TRY);
    setting.contacts.answer();
    assert!(receiver.poll().await.unwrap().is_some(), "it opened");

    assert_eq!(setting.opens.times_given(&blob), 3);
    assert_eq!(setting.contacts.lists(), 2);
}

#[tokio::test]
async fn a_round_asks_a_silent_node_for_the_list_of_one_contact_only() {
    let setting = Setting::over(Node::default());
    for contact in three_contacts() {
        setting.message(contact, &[DUE; 4]);
    }
    let mut receiver = setting.receiver();

    for round in 1..=3 {
        assert!(receiver.poll().await.unwrap().is_none());
        assert_eq!(setting.contacts.lists(), round, "one fetch in each round");
    }
    receiver.poll().await.unwrap();

    assert_eq!(setting.contacts.lists(), 3, "no contact is due again yet");
    assert_eq!(setting.contacts.asked().lists, three_contacts());
}

#[tokio::test]
async fn a_message_whose_list_may_not_be_asked_for_in_this_round_is_opened_once_and_waits() {
    let setting = Setting::over(Node::default());
    let [bob, carol, _] = three_contacts();
    setting.message(bob, &[DUE; 4]);
    let waiting = setting.message(carol, &[DUE, Step::Opens]);
    let mut receiver = setting.receiver();

    let outcome = receiver.poll().await.unwrap();

    assert!(outcome.is_none(), "the message of Carol waits");
    assert_eq!(setting.contacts.asked().lists, [bob], "no fetch for Carol");
    assert_eq!(setting.opens.times_given(&waiting), 1);
}

/// The clock can pass the end of a hold after the handler refused the message and before the
/// receiver asks what to do with it: the script refuses once more to play that.
#[tokio::test]
async fn a_message_whose_hold_ends_after_its_open_is_opened_again_at_once_with_no_fetch() {
    let setting = Setting::over(Node::default());
    let [bob, carol, _] = three_contacts();
    setting.message(bob, &[DUE; 4]);
    let waiting = setting.message(carol, &[DUE, DUE, Step::Opens]);
    let mut receiver = setting.receiver();
    assert!(receiver.poll().await.unwrap().is_none(), "both wait");
    setting.advance(HOLD);

    let outcome = receiver.poll().await.unwrap();

    assert_eq!(text_of(outcome), waiting, "the message of Carol came out");
    assert_eq!(
        setting.contacts.asked().lists,
        [bob, bob],
        "no fetch for Carol"
    );
}

#[tokio::test]
async fn a_read_for_a_grant_opens_neither_a_held_message_nor_a_handled_one_again() {
    let setting = Setting::over(Node::default());
    let [bob, carol, _] = three_contacts();
    let held = setting.message(bob, &[DUE; 4]);
    let handled = setting.message(carol, &[Step::Opens]);
    let mut receiver = setting.receiver();
    assert_eq!(text_of(receiver.poll().await.unwrap()), handled);

    receiver.take_grants_from_mailbox().await.unwrap();

    let opens = [&held, &handled].map(|blob| setting.opens.times_given(blob));
    assert_eq!(opens, [1, 1], "the held and the handled message");
    assert_eq!(setting.contacts.lists(), 1, "no new fetch");
}

/// The list is wanted while the fetch of the own list is out, so it is asked for only later.
#[tokio::test(start_paused = true)]
async fn a_list_that_waited_for_another_work_is_asked_for_only_while_it_is_due() {
    type Event = fn(&Profile, AccountId);
    let nothing: Event = |_, _| {};
    let deleted: Event = |profile, contact| profile.delete_contact(&contact).unwrap();
    let answered_elsewhere: Event = |profile, contact| {
        let fetch = profile.contact_list_fetch(contact).unwrap();
        fetch.answered();
    };
    for (event, asked) in [(nothing, 1), (deleted, 0), (answered_elsewhere, 0)] {
        let setting = Setting::over(Node::timed());
        let profile = &setting.fixture.scene.profile;
        let sender = Peer::new(&[b'6'; 64]);
        let contact = sender.account_id();
        let list = sender.device_list(1, &sender.first_devices());
        profile
            .accept_contact_crypto(&contact, &sender.identity_doc(), &list)
            .unwrap();
        setting.message(contact, &[DUE, Step::Opens]);
        setting.contacts.asked().own_list_waits = true;
        let mut receiver = setting.receiver();
        receiver.after_open.own_list_wanted = true;
        assert!(receiver.poll().await.unwrap().is_none(), "it is held");
        assert_eq!(receiver.after_open.wanted, Some(contact));

        event(profile, contact);
        setting.contacts.asked().own_list_waits = false;
        let outcome = receiver.poll().await.unwrap();

        assert_eq!(setting.contacts.lists(), asked);
        assert_eq!(outcome.is_some(), asked == 0, "opened when not held");
    }
}

#[tokio::test]
async fn a_round_asks_a_node_that_answers_for_the_list_of_every_contact() {
    let setting = Setting::over(Node::default());
    for contact in three_contacts() {
        setting.message(
            contact,
            &[DUE, Step::Refuses(|| ReceiveError::PrekeyAlreadySpent)],
        );
    }
    setting.contacts.answer();
    let mut receiver = setting.receiver();

    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(setting.contacts.asked().lists, three_contacts());
    assert_eq!(
        setting.opens.times_given(bob().as_bytes()),
        2,
        "opened again in the same round"
    );
}

#[tokio::test(start_paused = true)]
async fn the_next_try_wakes_a_receiver_whose_two_streams_are_up() {
    let node = Node::timed();
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    node.script_subscribes(BlobSource::IntroQueue, &[Ok(())]);
    let setting = Setting::over(node);
    let blob = setting.message(bob(), &[DUE, DUE, Step::Opens]);
    let mut receiver = setting.receiver();

    let (message, ()) = tokio::join!(receiver.receive(4 * NEXT_TRY, SECOND), async {
        // Past the first try, before the earliest second one (half the longest wait).
        TokioTimer.sleep(NEXT_TRY / 3).await;
        setting.contacts.answer();
        setting.advance(NEXT_TRY);
    });

    assert!(message.is_ok(), "no notice came, and the message is read");
    assert_eq!(setting.contacts.lists(), 2);
    assert_eq!(setting.opens.times_given(&blob), 3);
}

#[tokio::test(start_paused = true)]
async fn a_wait_with_a_held_message_ends_at_its_next_step_and_a_wait_with_none_does_not() {
    let node = Node::timed();
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    node.script_subscribes(BlobSource::IntroQueue, &[Ok(())]);
    let setting = Setting::over(node);
    let mut receiver = setting.receiver();
    for _ in 0..2 {
        receiver
            .wait_for_round(Take::Everything, SECOND, None)
            .await;
    }

    let none_held = pigeon_crypto::clock::timeout(
        &TokioTimer,
        10 * NEXT_TRY,
        receiver.wait_for_round(Take::Everything, SECOND, None),
    )
    .await;
    let held = pigeon_crypto::clock::timeout(
        &TokioTimer,
        NEXT_TRY + SECOND,
        receiver.wait_for_round(Take::Everything, SECOND, Some(NEXT_TRY)),
    )
    .await;

    assert!(none_held.is_err(), "control: only a notice ends this wait");
    assert!(held.is_ok());
}

#[tokio::test]
async fn a_round_that_holds_a_message_has_not_handled_every_blob() {
    let setting = Setting::over(Node::default());
    plant_expired(&setting.fixture, 1);
    setting.message(bob(), &[DUE, DUE, Step::Control]);
    let mut receiver = setting.receiver();

    receiver.poll().await.unwrap();

    assert_eq!(
        setting.contacts.asked().prekey_steps,
        1,
        "the upkeep of the prekeys waits for no message"
    );
    assert!(holds(&setting.fixture, 1), "no sweep of the seen ids");
    assert!(
        setting
            .fixture
            .scene
            .profile
            .history_prune_time_for_a_test()
            .is_some(),
        "a node that serves no list does not keep the rows the user chose to delete"
    );

    // Control: once the message is handled, the sweep runs in a round that reads nothing.
    setting.contacts.answer();
    setting.advance(NEXT_TRY);
    receiver.poll().await.unwrap();
    receiver.poll().await.unwrap();
    assert_eq!(setting.contacts.asked().prekey_steps, 1, "once");
    assert!(!holds(&setting.fixture, 1));
}

#[tokio::test]
async fn a_held_message_is_logged_once_for_each_try_and_never_as_a_warning() {
    let capture = Capture::install();
    let setting = Setting::over(Node::default());
    setting.message(bob(), &[DUE, DUE, Step::Opens]);
    let mut receiver = setting.receiver();
    let line = "a message of a contact waits for the list of its sender";

    for _ in 0..3 {
        receiver.poll().await.unwrap();
    }
    assert_eq!(capture.text().matches(line).count(), 1, "one try");
    setting.advance(NEXT_TRY);
    receiver.poll().await.unwrap();

    let logged = capture.text();
    assert_eq!(logged.matches(line).count(), 2, "two tries");
    assert!(
        !logged.contains("skipped a blob that does not open"),
        "{logged}"
    );
    let contact = crate::text_display::lowercase_hex(bob().as_bytes());
    assert!(!logged.contains(&contact), "no account is logged");
}

#[tokio::test(start_paused = true)]
async fn a_receive_that_ends_with_a_held_message_answers_the_error_of_the_list() {
    let setting = Setting::over(Node::timed());
    setting.message(bob(), &[DUE; 4]);
    let mut receiver = setting.receiver();

    let ended = receiver.receive(5 * SECOND, SECOND).await;

    let error = ended.err().expect("nothing was received");
    assert!(is_silent(&error), "{error}");
}

#[tokio::test(start_paused = true)]
async fn a_receive_after_the_held_message_is_gone_answers_that_nothing_was_received() {
    let setting = Setting::over(Node::timed());
    setting.message(bob(), &[DUE; 4]);
    let mut receiver = setting.receiver();
    receiver.poll().await.unwrap();
    setting.node.drop_oldest(BlobSource::Mailbox);

    let ended = receiver.receive(5 * SECOND, SECOND).await;

    assert!(matches!(ended, Err(SdkError::NothingReceived)));
}

#[tokio::test(start_paused = true)]
async fn a_node_that_answers_no_read_is_read_at_the_interval_though_a_held_message_is_due() {
    let setting = Setting::over(Node::timed());
    setting.message(bob(), &[DUE; 4]);
    let mut receiver = setting.receiver();
    receiver.poll().await.unwrap();
    setting.node.fail_reads(BlobSource::Mailbox, true);
    setting.advance(NEXT_TRY);
    let before = setting.node.reads_of(BlobSource::IntroQueue).len();

    let ended = receiver.receive(10 * SECOND, 5 * SECOND).await;

    assert!(ended.is_err());
    let reads = setting.node.reads_of(BlobSource::IntroQueue).len() - before;
    assert!((2..=3).contains(&reads), "{reads} rounds in 10 seconds");
}

#[tokio::test(start_paused = true)]
async fn a_full_page_of_held_messages_is_not_read_again_at_the_floor() {
    let node = Node::timed();
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    node.script_subscribes(BlobSource::IntroQueue, &[Ok(())]);
    let setting = Setting::over(node);
    setting.accept(&bob());
    for number in 0..MAX_GET_BLOBS {
        let blob = vec![u8::try_from(number).unwrap(); 40];
        setting.node.put(BlobSource::Mailbox, blob.clone());
        setting.opens.script(&blob, &[DUE; 4]);
        setting.opens.due_for(&blob, bob());
    }
    let mut receiver = setting.receiver();

    let ended = receiver.receive(10 * SECOND, SECOND).await;

    assert!(ended.is_err());
    let reads = setting.node.reads_of(BlobSource::Mailbox).len();
    assert!(reads <= 4, "the page is read {reads} times in 10 seconds");
}

#[tokio::test(start_paused = true)]
async fn lists_recorded_in_silent_rounds_cost_one_round_for_each_contact_and_no_more() {
    let node = Node::timed();
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    node.script_subscribes(BlobSource::IntroQueue, &[Ok(())]);
    let setting = Setting::over(node);
    for contact in three_contacts() {
        setting.message(contact, &[DUE; 4]);
    }
    let other = Peer::new(&[b'6'; 64]);
    let list = other.device_list(1, &other.first_devices());
    let other = setting
        .fixture
        .scene
        .profile
        .accept_contact_crypto(&other.account_id(), &other.identity_doc(), &list)
        .unwrap();
    setting.contacts.asked().recorded_meanwhile = Some(other);
    let mut receiver = setting.receiver();

    let ended = receiver.receive(10 * SECOND, SECOND).await;

    assert!(ended.is_err(), "no message came out");
    assert_eq!(setting.contacts.asked().lists, three_contacts());
    let reads = setting.node.reads_of(BlobSource::Mailbox).len();
    assert!(reads <= 6, "the page is read {reads} times in 10 seconds");
}
