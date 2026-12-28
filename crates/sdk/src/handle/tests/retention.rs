// SPDX-License-Identifier: AGPL-3.0-only
//! A run of the retention rule beside the other calls: the session runs on the thread of the test,
//! over a real profile and nodes that answer, so a test sees how many texts are left at the moment
//! each call answers. What a part deletes is tested in `pigeon-store`, and what may change between
//! two parts in `first_message/tests/sessions/retention/parts.rs`.

use std::{collections::VecDeque, pin::pin, sync::Arc, time::Duration};

use pigeon_crypto::{account::AccountId as CryptoAccountId, clock::Timer as _, mothers};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use tokio::{
    sync::{mpsc, oneshot},
    task::yield_now,
};

use super::{
    closing::text::Conversation,
    contact_list::added,
    fixture::{PASSWORD, card_of, network, roles, within},
};
use crate::{
    Messenger, PendingRotation, Profile,
    handle::{
        ContactListPage, ContactListPageSize, GatePassword, HandleError, HistoryPage,
        HistoryPageSize, OutgoingText, ReceiverId, RetentionSetting, UnsentText,
        command::{Answer, Command, Reply},
        deletion::{self, DeletionRequest, Deletions},
        delivery::Handed,
        interrupts::Interrupts,
        lifecycle::{Shared, lifecycle},
        local_read::LocalRead,
        session::Session,
        shared::SharedConnector,
        unsent::{self, UnsentRequest, UnsentServer},
        wire::{Slot, Wire},
    },
    identifiers::AccountId,
    messaging_target::AsMessagingTarget,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, SendReport},
    profile::username::UsernameConfig,
    test_support::mesh::Mesh,
};

/// The texts with Bob, the ones the rule keeps, and the parts of a run over them: six that delete
/// and the last one, which finds nothing to delete.
const TEXTS: usize = 700;
const KEPT: usize = 100;
const PARTS: usize = 7;
/// More turns of the session than any run of these tests needs.
const MOST_TURNS: usize = 500;
/// What a text of the scene, of ten bytes to one device, is charged with the record of its copies.
const CHARGE: u64 = (26 + 10 + 1_024) + (1_024 + 43 + 17);

fn keep(rows: usize) -> RetentionSetting {
    RetentionSetting::new(u32::try_from(rows).unwrap()).unwrap()
}

fn fill(profile: &Profile, account: &CryptoAccountId, count: usize) {
    for number in 0..count {
        let text = format!("text {number:05}");
        assert_eq!(profile.record_sent_text(account, text.as_bytes()), None);
    }
}

/// Bob as an accepted contact with `texts` texts, and the profile open on this thread.
fn scene(texts: usize) -> (Conversation, Profile) {
    let conversation = Conversation::with_devices(1);
    let profile = conversation.home.open_here().unwrap();
    fill(&profile, &conversation.bob, texts);
    (conversation, profile)
}

/// How many texts the history of `profile` holds with every contact.
fn texts_in(profile: &Profile) -> usize {
    let names = profile.row_names_holding_for_a_test(".m.");
    let texts = names.iter().filter(|name| name.starts_with("history.v1."));
    texts.count()
}

/// Every way to ask the session. It ends when this drops.
struct Calls {
    commands: mpsc::Sender<Command>,
    reads: mpsc::Sender<LocalRead>,
    unsent: mpsc::Sender<UnsentRequest>,
    deletions: mpsc::Sender<DeletionRequest>,
    shared: Shared,
}

impl Calls {
    fn command<T: Wire>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Answer<T> {
        let (reply, answer) = Reply::channel();
        self.commands.try_send(command(reply)).ok().unwrap();
        answer
    }

    fn read<T: Wire>(&self, read: impl FnOnce(Reply<T>) -> LocalRead) -> Answer<T> {
        let (reply, answer) = Reply::channel();
        self.reads.try_send(read(reply)).ok().unwrap();
        answer
    }

    fn set(&self, retention: Option<RetentionSetting>) -> Answer<()> {
        let retention = Slot::new(retention);
        self.command(|reply| Command::SetHistoryRetention { retention, reply })
    }

    /// A command that asks no node and writes nothing.
    fn small_command(&self) -> Answer<Vec<PendingRotation>> {
        self.command(|reply| Command::RotationStatus { reply })
    }

    fn setting(&self) -> Answer<Option<RetentionSetting>> {
        self.read(|reply| LocalRead::HistoryRetention { reply })
    }

    async fn open_the_inbox(&self) -> ReceiverId {
        let (network, roles) = (Slot::new(network(b"public")), Slot::new(roles()));
        answered(self.command(|reply| Command::PublishInbox {
            network,
            roles,
            reply,
        }))
        .await
        .unwrap()
    }

    fn send(&self, receiver: ReceiverId, bob: &CryptoAccountId) -> Answer<SendReport> {
        self.command(|reply| Command::Send {
            receiver: Slot::new(receiver),
            target: Slot::new(card_of(bob).messaging_target()),
            network: Slot::new(network(b"public")),
            text: Slot::new(OutgoingText::new(b"new".to_vec()).unwrap()),
            reply,
        })
    }

    fn history_page(&self, bob: &CryptoAccountId) -> Answer<HistoryPage> {
        self.read(|reply| LocalRead::HistoryPage {
            account: Slot::new(AccountId::from_crypto(*bob)),
            cursor: Slot::new(None),
            size: Slot::new(HistoryPageSize::default()),
            reply,
        })
    }

    fn contact_list(&self) -> Answer<ContactListPage> {
        self.read(|reply| LocalRead::ContactList {
            cursor: Slot::new(None),
            size: Slot::new(ContactListPageSize::default()),
            reply,
        })
    }

    fn store_unsent(&self, bob: &CryptoAccountId) -> Answer<UnsentText> {
        let (reply, answer) = Reply::channel();
        let store = UnsentRequest::Store {
            account: Slot::new(AccountId::from_crypto(*bob)),
            network: Slot::new(network(b"public")),
            text: Slot::new(OutgoingText::new(b"typed".to_vec()).unwrap()),
            replaces: Slot::new(None),
            reply,
        };
        self.unsent.try_send(store).ok().unwrap();
        answer
    }

    fn delete_the_profile_with(&self, password: &str) -> Answer<()> {
        let (reply, answer) = Reply::channel();
        let password = Slot::new(GatePassword::new(password).unwrap());
        let request = DeletionRequest::DeleteThisDeviceProfile { password, reply };
        self.deletions.try_send(request).ok().unwrap();
        answer
    }
}

async fn answered<T: Wire>(answer: Answer<T>) -> Result<T, HandleError> {
    answer.await.expect("the call is answered").into_inner()
}

/// How many texts `profile` holds when `answer` is there, and the answer.
async fn texts_at<T: Wire>(
    profile: &Profile,
    answer: Answer<T>,
) -> (usize, Result<T, HandleError>) {
    let answer = answered(answer).await;
    (texts_in(profile), answer)
}

/// Gives the session its turns until `holds`.
async fn turns_until(holds: impl Fn() -> bool) {
    for _ in 0..MOST_TURNS {
        if holds() {
            return;
        }
        yield_now().await;
    }
    panic!("not after {MOST_TURNS} turns of the session");
}

/// Runs a session over `profile` beside `test`, on this thread: `test` gets its turn each time the
/// session yields.
async fn beside_a_session<T>(
    profile: &Profile,
    mesh: &Mesh,
    test: impl AsyncFnOnce(Calls) -> T,
) -> T {
    let (shared, shutdown, _end) = lifecycle();
    let (commands, queue) = mpsc::channel(4);
    let (asks, reads) = mpsc::channel(4);
    let (unsent, unsent_requests) = unsent::requests();
    let (deletions, deletion_requests) = deletion::requests();
    let (_returns, returned) = mpsc::unbounded_channel();
    let connector = SharedConnector::new(mesh.clone(), shutdown.clone());
    let messenger = Messenger::new(connector.clone(), profile, Arc::new(SystemClock))
        .unwrap()
        .ending_at(shutdown.clone());
    let signals = Interrupts::new(
        shutdown,
        Deletions::new(deletion_requests, profile),
        UnsentServer::new(unsent_requests, profile),
    );
    let usernames = UsernameConfig::standard().unwrap();
    let session = Session::new(&messenger, profile, connector, signals, &usernames, reads);
    let calls = Calls {
        commands,
        reads: asks,
        unsent,
        deletions,
        shared,
    };
    let mut session = Box::pin(session.run(queue, returned));
    let mut test = Box::pin(test(calls));
    within(async {
        let mut over = false;
        // The session first, always: `test` then sees each state that the session yields in.
        let seen = loop {
            tokio::select! {
                biased;
                _ = &mut session, if !over => over = true,
                seen = &mut test => break seen,
            }
        };
        drop(test);
        if !over {
            session.await;
        }
        seen
    })
    .await
}

#[tokio::test]
async fn a_send_a_page_and_a_list_given_at_the_start_of_a_run_answer_with_at_most_one_part_between()
{
    let (conversation, profile) = scene(TEXTS);
    let bob = conversation.bob;

    let (set, send, page, list) = beside_a_session(&profile, &conversation.mesh, async |calls| {
        let receiver = calls.open_the_inbox().await;
        let set = calls.set(Some(keep(KEPT)));
        let send = calls.send(receiver, &bob);
        let (page, list) = (calls.history_page(&bob), calls.contact_list());
        tokio::join!(
            texts_at(&profile, set),
            texts_at(&profile, send),
            texts_at(&profile, page),
            texts_at(&profile, list),
        )
    })
    .await;

    assert_eq!(page.0, TEXTS, "the page comes before the first part");
    assert_eq!(page.1.unwrap().messages().len(), 50);
    assert_eq!(send.0, TEXTS + 1 - 100, "one part, and the new text");
    assert_eq!(send.1.unwrap().devices().len(), 1);
    assert!(
        [TEXTS - 100, TEXTS + 1 - 100].contains(&list.0),
        "no other part: {} texts",
        list.0
    );
    assert_eq!(list.1.unwrap().rows().len(), 1);
    assert_eq!(set.0, KEPT, "the answer comes at the end of the run");
    set.1.unwrap();
}

#[tokio::test]
async fn an_unsent_text_a_deletion_request_and_a_read_go_before_the_first_part() {
    let (conversation, profile) = scene(TEXTS);
    let bob = conversation.bob;

    let (stored, refused, setting) =
        beside_a_session(&profile, &conversation.mesh, async |calls| {
            let _run = calls.set(Some(keep(KEPT)));
            let setting = calls.setting();
            let refused = calls.delete_the_profile_with("not the password");
            // The channel of the unsent texts and the one of the deletion are looked at again after
            // each request, so both wait when the command ends.
            let stored = calls.store_unsent(&bob);
            tokio::join!(
                texts_at(&profile, stored),
                texts_at(&profile, refused),
                texts_at(&profile, setting),
            )
        })
        .await;

    assert_eq!((stored.0, refused.0, setting.0), (TEXTS, TEXTS, TEXTS));
    stored.1.unwrap();
    assert!(matches!(refused.1, Err(HandleError::Gate(_))));
    assert_eq!(
        setting.1.unwrap(),
        Some(keep(KEPT)),
        "the setting is stored before the first part"
    );
}

/// Has two of `ask` wait at any time until the run of `set` answers: how many were answered first.
async fn answered_before<T: Wire>(set: Answer<()>, ask: impl Fn() -> Answer<T>) -> usize {
    let mut set = pin!(answered(set));
    let mut waiting = VecDeque::from([ask(), ask()]);
    for before in 0..MOST_TURNS {
        tokio::select! {
            biased;
            answer = waiting.front_mut().unwrap() => drop(answer.unwrap()),
            run = &mut set => {
                run.unwrap();
                return before;
            }
        }
        waiting.pop_front();
        waiting.push_back(ask());
    }
    panic!("the run has no end while calls wait");
}

#[tokio::test]
async fn a_run_does_one_part_after_each_of_the_commands_that_always_wait() {
    let (conversation, profile) = scene(TEXTS);

    let before = beside_a_session(&profile, &conversation.mesh, async |calls| {
        let set = calls.set(Some(keep(KEPT)));
        answered_before(set, || calls.small_command()).await
    })
    .await;

    assert_eq!(before, PARTS - 1, "one command between two parts");
    assert_eq!(texts_in(&profile), KEPT);
}

#[tokio::test]
async fn a_run_does_one_part_after_each_of_the_reads_that_always_wait() {
    let (conversation, profile) = scene(TEXTS);

    let before = beside_a_session(&profile, &conversation.mesh, async |calls| {
        let set = calls.set(Some(keep(KEPT)));
        answered_before(set, || calls.setting()).await
    })
    .await;

    assert_eq!(before, PARTS, "one read before each part");
    assert_eq!(texts_in(&profile), KEPT);
}

#[tokio::test]
async fn a_run_goes_on_to_its_end_when_its_caller_leaves() {
    let (conversation, profile) = scene(TEXTS);

    beside_a_session(&profile, &conversation.mesh, async |calls| {
        drop(calls.set(Some(keep(KEPT))));
        turns_until(|| texts_in(&profile) == KEPT).await;
        // No run is open any more, so a setting that calls for none answers at once.
        turns_until(|| profile.history_retention() == Ok(Some(keep(KEPT)))).await;
        answered(calls.set(Some(keep(KEPT + 1)))).await.unwrap();
    })
    .await;

    assert_eq!(texts_in(&profile), KEPT);
}

/// What a second setting leaves, given after the first part of a run that keeps [`KEPT`].
async fn left_by_a_second_setting(second: Option<RetentionSetting>) -> usize {
    let (conversation, profile) = scene(TEXTS);
    let (first, second) = beside_a_session(&profile, &conversation.mesh, async |calls| {
        let first = calls.set(Some(keep(KEPT)));
        turns_until(|| texts_in(&profile) == TEXTS - 100).await;
        let second = calls.set(second);
        tokio::join!(texts_at(&profile, first), texts_at(&profile, second))
    })
    .await;
    first.1.unwrap();
    second.1.unwrap();
    let left = texts_in(&profile);
    assert_eq!((first.0, second.0), (left, left), "both at the end");
    left
}

#[tokio::test]
async fn a_higher_count_and_off_during_a_run_delete_nothing_more() {
    // What is left after the first part, or after the one that runs before the second command.
    let after_a_part = [TEXTS - 100, TEXTS - 200];
    for second in [Some(keep(TEXTS)), None] {
        let left = left_by_a_second_setting(second).await;
        assert!(after_a_part.contains(&left), "{second:?}: {left} texts");
    }
    assert_eq!(left_by_a_second_setting(Some(keep(350))).await, 350);
}

/// The part that deletes in the second conversation passed the first one, so the run goes back to it
/// when the lower count comes.
#[tokio::test]
async fn a_lower_count_during_a_run_reaches_the_conversations_that_the_run_left_behind() {
    let (conversation, profile) = scene(400);
    let carol = added(&profile, mothers::provisioning_c()).account_id();
    fill(&profile, &carol, 400);
    let of = |account: &CryptoAccountId| {
        let charged = profile.history_usage(account).unwrap();
        charged.conversation_charged() / CHARGE
    };
    let first_passed = || [of(&conversation.bob), of(&carol)] == [300, 300];

    let (first, second) = beside_a_session(&profile, &conversation.mesh, async |calls| {
        let first = calls.set(Some(keep(300)));
        turns_until(first_passed).await;
        let second = calls.set(Some(keep(KEPT)));
        tokio::join!(texts_at(&profile, first), texts_at(&profile, second))
    })
    .await;

    first.1.unwrap();
    second.1.unwrap();
    assert_eq!((first.0, second.0), (2 * KEPT, 2 * KEPT), "both at the end");
    assert_eq!((of(&conversation.bob), of(&carol)), (100, 100));
}

/// Whether the counter, the total, the texts and the records of their copies say the same.
fn agrees(profile: &Profile, bob: &CryptoAccountId, texts: usize) {
    let usage = profile.history_usage(bob).unwrap();
    let charged = u64::try_from(texts).unwrap() * CHARGE;
    assert_eq!(texts_in(profile), texts);
    assert_eq!(usage.conversation_charged(), charged);
    assert_eq!(usage.profile_charged(), charged);
    let pointers = profile.row_names_holding_for_a_test("history.v1.i.");
    assert_eq!(pointers.len(), texts);
}

async fn read_the_inbox(calls: &Calls, receiver: ReceiverId) -> Result<(), HandleError> {
    let receiver = Slot::new(receiver);
    answered::<Handed>(calls.command(|reply| Command::Poll { receiver, reply }))
        .await
        .map(drop)
}

#[tokio::test]
async fn a_close_after_any_part_leaves_a_true_state_and_the_next_open_that_reads_does_the_rest() {
    for parts in [1, 3, 6] {
        let (conversation, profile) = scene(TEXTS);
        let left = TEXTS - 100 * parts;

        let answer = beside_a_session(&profile, &conversation.mesh, async |calls| {
            let set = calls.set(Some(keep(KEPT)));
            turns_until(|| texts_in(&profile) == left).await;
            calls.shared.request_shutdown();
            answered(set).await
        })
        .await;

        answer.expect("the setting is stored, which the answer says at a close");
        drop(profile);
        let profile = conversation.home.open_here().unwrap();
        assert_eq!(profile.history_retention(), Ok(Some(keep(KEPT))));
        agrees(&profile, &conversation.bob, left);
        beside_a_session(&profile, &conversation.mesh, async |calls| {
            let receiver = calls.open_the_inbox().await;
            read_the_inbox(&calls, receiver).await.unwrap();
            turns_until(|| texts_in(&profile) == KEPT).await;
        })
        .await;
        agrees(&profile, &conversation.bob, KEPT);
    }
}

#[tokio::test]
async fn a_right_password_during_a_run_ends_it_before_its_next_part() {
    let (conversation, profile) = scene(TEXTS);
    let password = std::str::from_utf8(PASSWORD).unwrap();

    let set = beside_a_session(&profile, &conversation.mesh, async |calls| {
        let set = calls.set(Some(keep(KEPT)));
        turns_until(|| texts_in(&profile) == TEXTS - 100).await;
        let _allowed = calls.delete_the_profile_with(password);
        answered(set).await
    })
    .await;

    set.expect("the setting was stored before the deletion was allowed");
    assert_eq!(texts_in(&profile), TEXTS - 100);
}

/// The rule is on, and texts came since its last run.
fn a_scene_with_a_run_that_is_due() -> (Conversation, Profile) {
    let (conversation, profile) = scene(0);
    assert_eq!(profile.write_history_retention(Some(keep(KEPT))), Ok(true));
    drop(profile);
    let profile = conversation.home.open_here().unwrap();
    fill(&profile, &conversation.bob, TEXTS);
    (conversation, profile)
}

/// Asserts that `read` answers before the first part of the run that is due, and that the run is
/// done with no other call. Commands that read no mailbox make no run.
async fn answers_before_a_due_run<T: Wire>(read: impl FnOnce(&Calls, ReceiverId) -> Answer<T>) {
    let (conversation, profile) = a_scene_with_a_run_that_is_due();
    beside_a_session(&profile, &conversation.mesh, async |calls| {
        let receiver = calls.open_the_inbox().await;
        answered(calls.small_command()).await.unwrap();
        for _ in 0..10 {
            yield_now().await;
        }
        assert_eq!(texts_in(&profile), TEXTS, "no round found a run due");

        let (texts, _) = texts_at(&profile, read(&calls, receiver)).await;

        // The answer and the first part come in one turn of the session.
        assert!([TEXTS, TEXTS - 100].contains(&texts), "{texts} texts");
        turns_until(|| texts_in(&profile) == KEPT).await;
    })
    .await;
}

#[tokio::test]
async fn a_poll_and_a_receive_answer_before_the_run_that_their_round_finds_due() {
    answers_before_a_due_run::<Handed>(|calls, receiver| {
        let receiver = Slot::new(receiver);
        calls.command(|reply| Command::Poll { receiver, reply })
    })
    .await;
    answers_before_a_due_run::<Handed>(|calls, receiver| {
        calls.command(|reply| Command::Receive {
            receiver: Slot::new(receiver),
            timeout: Slot::new(Duration::from_millis(50)),
            interval: Slot::new(MIN_RECEIVE_POLL_INTERVAL),
            reply,
        })
    })
    .await;
}

/// The round ends long before the window of the receive, and the run waits for the end of the window.
#[tokio::test]
async fn a_receive_has_no_part_of_the_run_that_it_finds_due_inside_its_window() {
    let (conversation, profile) = a_scene_with_a_run_that_is_due();
    beside_a_session(&profile, &conversation.mesh, async |calls| {
        let receiver = calls.open_the_inbox().await;
        let mut receive = calls.command(|reply| Command::Receive {
            receiver: Slot::new(receiver),
            timeout: Slot::new(Duration::from_millis(300)),
            interval: Slot::new(MIN_RECEIVE_POLL_INTERVAL),
            reply,
        });
        let mut fewest = TEXTS;
        while matches!(receive.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            fewest = texts_in(&profile);
            TokioTimer.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fewest, TEXTS);
        turns_until(|| texts_in(&profile) == KEPT).await;
    })
    .await;
}
