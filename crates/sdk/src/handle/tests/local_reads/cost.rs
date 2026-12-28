// SPDX-License-Identifier: AGPL-3.0-only
//! What a read waits for beside the longest steps of the library, and what the largest reads take
//! themselves (ADR 0028 section 2.9, "The read bound"). Printed; asserted only against the bound.
//! Run each alone, on a quiet machine, in the release profile. `TMPDIR` may be in memory, where
//! the fill is short; the profile is moved to a disk before anything is timed, since a profile in
//! memory hides the cost of a commit.

use std::{
    future::Future,
    pin::pin,
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::outbox::{MessageId as CoreMessageId, state::Trigger};
use pigeon_crypto::{
    clock::{Clock as _, Timer as _},
    mothers,
};
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::{MonotonicClock as _, SuspendCountingClock},
    timer::TokioTimer,
};
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::{
    super::{
        closing::{
            held_mesh::{Held, Holds},
            text::Conversation,
        },
        contact_list::{added, added_as, home_with},
        fixture::{Home, PASSWORD, card_of, network, roles, start},
        net::Script,
    },
    READ_BOUND, bob_id, still_runs,
};
use crate::{
    Profile, SourceRead,
    handle::{
        ContactListPageSize, ConversationListPageSize, Handle, HistoryMessage, HistoryPageSize,
        OutgoingText, PreviewLength, RetentionSetting,
    },
    identifiers::AccountId,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, MessageId},
    new_device_draft::ProfileEnvironment,
    profile::HistoryPrune,
};

/// The most copies of one account that await their acknowledgement.
const MOST_AWAITING: u64 = 4_096;
/// How long ago the copies were taken: past the wait of a new seal (72 hours) and below the age
/// limit of a text (7 days).
const TAKEN_AGO: u64 = 4 * 24 * 60 * 60;
/// The most blobs, and the most bytes of them, in one answer of an intro queue.
const INTRO_BLOBS: usize = 64;
const INTRO_BYTES: usize = 1024 * 1024;

/// Runs `operation` with one read after another beside it: its answer, the longest any read took
/// and how many there were. Prints the five longest with their place, which tells a long step of
/// the operation from a disk that was busy once.
async fn longest_wait<T>(
    handle: &Handle,
    operation: impl Future<Output = T>,
) -> (T, Duration, u32) {
    let clock = SuspendCountingClock::process();
    let mut operation = pin!(operation);
    let (mut waits, mut reads, mut ended) = (Vec::new(), 0, None);
    while ended.is_none() {
        let asked = clock.now();
        let mut read = pin!(handle.refuses_strangers());
        let answer = tokio::select! {
            biased;
            answer = &mut read => answer,
            answer = &mut operation => {
                ended = Some(answer);
                read.await
            }
        };
        answer.unwrap();
        reads += 1;
        waits.push((clock.now().saturating_sub(asked), reads));
    }
    waits.sort_unstable_by(|one, other| other.cmp(one));
    waits.truncate(5);
    println!("the longest waits and the number of their read: {waits:?}");
    (ended.unwrap(), waits[0].0, reads)
}

/// The time of one call.
async fn time_of<T>(name: &str, call: impl Future<Output = T>) -> T {
    let clock = SuspendCountingClock::process();
    let asked = clock.now();
    let answer = call.await;
    let took = clock.now().saturating_sub(asked);
    println!("{name}: {took:?}");
    answer
}

#[ignore = "a measurement of the read bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn a_read_beside_a_resend_of_the_most_late_copies_is_inside_the_bound() {
    let mut conversation = Conversation::with_devices(1);
    let (public, card) = (network(b"public"), card_of(&conversation.bob));
    let account = AccountId::from_crypto(conversation.bob);
    let handle = conversation.handle(&Holds::of(Held::Nothing)).await;
    let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
    for text in [&b"one"[..], b"two"] {
        let text = OutgoingText::new(text.to_vec()).unwrap();
        handle.send(receiver, &card, &public, text).await.unwrap();
    }
    handle.close().await.unwrap();
    conversation
        .plant_copies_taken_up_to(MOST_AWAITING, TAKEN_AGO)
        .await;
    conversation.home = conversation.home.moved_to_the_disk();

    let handle = conversation.handle(&Holds::of(Held::Nothing)).await;
    let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
    let resend = handle.resend_queued(receiver, &account, &card, &public);
    let (report, longest, reads) = longest_wait(&handle, resend).await;

    let report = report.unwrap();
    println!("resend of {MOST_AWAITING} late copies: longest wait {longest:?} of {reads} reads");
    println!("{report:?}");
    assert!(report.sent() > 0, "the late copies were sealed again");
    assert!(longest < READ_BOUND);
    handle.close().await.unwrap();
}

#[ignore = "a measurement of the read bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn a_read_beside_a_page_of_introductions_that_do_not_open_is_inside_the_bound() {
    let mut conversation = Conversation::with_devices(1);
    conversation.home = conversation.home.moved_to_the_disk();
    let (public, card) = (network(b"public"), card_of(&conversation.bob));
    let handle = conversation.handle(&Holds::of(Held::Nothing)).await;
    let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
    let text = OutgoingText::new(b"for Bob".to_vec()).unwrap();
    handle.send(receiver, &card, &public, text).await.unwrap();
    // A real introduction, sealed for another device, and bytes that are none.
    let foreign = conversation.sent_intro();
    let noise = vec![0x5A; INTRO_BYTES / INTRO_BLOBS];
    for (name, blob) in [("sealed for another", foreign), ("noise", noise)] {
        let blobs = (0..INTRO_BLOBS).map(|number| {
            let mut blob = blob.clone();
            *blob.last_mut().unwrap() ^= u8::try_from(number).unwrap();
            blob
        });
        conversation.serve_own_intro(blobs.collect());

        let (polled, longest, reads) = longest_wait(&handle, handle.poll(receiver)).await;

        println!("{INTRO_BLOBS} introductions, {name}: longest wait {longest:?} of {reads} reads");
        assert!(matches!(polled, Ok(None)), "the poll went over every blob");
        let reads = handle.inbox_reads(receiver).await.unwrap();
        assert_eq!(reads.intro_queue(), &SourceRead::Answered);
        assert!(longest < READ_BOUND);
    }
    handle.close().await.unwrap();
}

/// A profile that holds the most of what the lists show.
fn home_of_the_largest_lists() -> Home {
    home_with(|profile| {
        added_as(profile, mothers::provisioning_b(), "Bob");
        let bob = *bob_id().as_crypto();
        for number in 0..100_u8 {
            let mut seed = [b'z'; 64];
            seed[0] = b'a' + number / 26;
            seed[1] = b'a' + number % 26;
            let peer = added_as(profile, &seed, "a contact with a name");
            if usize::from(number) < 16 {
                let largest = vec![b'x'; MAX_TEXT_BYTES];
                assert_eq!(profile.record_sent_text(&peer.account_id(), &largest), None);
            }
        }
        let largest = vec![b'x'; MAX_TEXT_BYTES];
        for _ in 0..100 {
            assert_eq!(profile.record_sent_text(&bob, &largest), None);
        }
        let unsent = network(b"public");
        for _ in 0..256 {
            profile.store_unsent(&bob, &unsent, &largest, None).unwrap();
        }
    })
}

#[ignore = "a measurement of the read bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn one_call_of_each_list_at_its_largest_page() {
    let home = home_of_the_largest_lists().moved_to_the_disk();
    let (handle, bob) = (start(&home, &Script::new()).await, bob_id());

    let contacts = ContactListPageSize::new(100).unwrap();
    let list = time_of(
        "contact_list, 100 of 101",
        handle.contact_list(None, contacts),
    )
    .await;
    assert_eq!(list.unwrap().rows().len(), 100);
    time_of("contact_names, 101", handle.contact_names())
        .await
        .unwrap();
    let chats = ConversationListPageSize::new(16).unwrap();
    let preview = PreviewLength::new(1_024).unwrap();
    let chats = handle.conversations(None, chats, preview);
    let chats = time_of("conversations, 16 of 17", chats).await.unwrap();
    assert_eq!(chats.rows().len(), 16);
    let size = HistoryPageSize::new(100).unwrap();
    let page = handle.history_page(&bob, None, size);
    let page = time_of("history_page, 100 of the largest", page).await;
    let page = page.unwrap();
    let rows: Vec<_> = page.messages().iter().map(HistoryMessage::id).collect();
    assert_eq!(rows.len(), 100);
    time_of("delivery_of_rows, 100", handle.delivery_of_rows(rows))
        .await
        .unwrap();
    let ids = vec![MessageId::from_bytes([3; 16]); 100];
    time_of("outbox_states, 100", handle.outbox_states(ids))
        .await
        .unwrap();
    let unsent = time_of(
        "unsent_texts, 256 of the largest",
        handle.unsent_texts(&bob),
    )
    .await;
    assert_eq!(unsent.unwrap().texts().len(), 256);
    time_of("accounts_with_unsent", handle.accounts_with_unsent())
        .await
        .unwrap();
    handle.close().await.unwrap();
}

/// Fills the conversation with Bob up to the cap of one conversation, with texts of `bytes`: how
/// many rows it holds then.
fn fill_the_conversation(profile: &Profile, bytes: usize) -> u32 {
    let (bob, text) = (*bob_id().as_crypto(), vec![b'x'; bytes]);
    let mut rows = 0;
    while profile.record_sent_text(&bob, &text).is_none() {
        rows += 1;
    }
    rows
}

#[ignore = "a measurement of two commands of the person: run it alone, on a quiet machine"]
#[tokio::test]
async fn a_prune_and_a_delete_of_a_conversation_at_the_cap() {
    // The shortest text gives the most rows, the largest one the most bytes in each row.
    for bytes in [1, MAX_TEXT_BYTES] {
        for prunes in [true, false] {
            let mut rows = 0;
            let home = home_with(|profile| {
                added_as(profile, mothers::provisioning_b(), "Bob");
                rows = fill_the_conversation(profile, bytes);
            })
            .moved_to_the_disk();
            let handle = start(&home, &Script::new()).await;
            if prunes {
                let keep = RetentionSetting::new(100).unwrap();
                let prune = handle.set_history_retention(Some(keep));
                let name = format!("prune of {rows} texts of {bytes} bytes to 100");
                time_of(&name, prune).await.unwrap();
            } else {
                let account = bob_id();
                let delete = handle.delete_conversation(&account);
                let name = format!("delete of {rows} texts of {bytes} bytes");
                time_of(&name, delete).await.unwrap();
            }
            handle.close().await.unwrap();
        }
    }
}

/// A conversation with Bob at its cap, of texts of `bytes`, on the disk, and how many it holds.
fn conversation_at_the_cap(bytes: usize) -> (Conversation, u32) {
    let mut conversation = Conversation::with_devices(1);
    let texts = fill_the_conversation(&conversation.home.open_here().unwrap(), bytes);
    conversation.home = conversation.home.moved_to_the_disk();
    (conversation, texts)
}

#[ignore = "a measurement of the parts of a run: run it alone, on a quiet machine"]
#[test]
fn the_longest_part_of_a_run_of_the_retention_rule() {
    for bytes in [1, MAX_TEXT_BYTES] {
        let (conversation, texts) = conversation_at_the_cap(bytes);
        let profile = conversation.home.open_here().unwrap();
        let keep = RetentionSetting::new(100).unwrap();
        assert_eq!(profile.write_history_retention(Some(keep)), Ok(true));
        time_of_the_parts(&format!("{texts} texts of {bytes} bytes"), &profile);
    }
}

/// Prints how many parts a run over `profile` has and how long the longest one takes.
fn time_of_the_parts(name: &str, profile: &Profile) {
    let clock = SuspendCountingClock::process();
    let mut run = HistoryPrune::<()>::none();
    run.begin(profile);
    let mut parts = Vec::new();
    while run.is_open() {
        let began = clock.now();
        run.next_part(profile);
        parts.push(clock.now().saturating_sub(began));
    }
    let (count, whole) = (parts.len(), parts.iter().sum::<Duration>());
    let longest = parts.iter().max().unwrap();
    println!("{name}: {count} parts, {whole:?} in all, longest {longest:?}");
    assert!(*longest < READ_BOUND);
}

/// Contacts with nothing to delete, of which the ones that a run passes in its first part hold the
/// most copies that a profile keeps: in all 16 384 that await their acknowledgement, and 32 MiB of
/// queued ones that are past their age limit, whose values a run reads.
fn home_of_quiet_contacts(contacts: usize) -> Home {
    let home = home_with(|profile| {
        let mut accounts: Vec<_> = (0..contacts)
            .map(|number| {
                let mut seed = [b'z'; 64];
                seed[0] = b'a' + u8::try_from(number / 26).unwrap();
                seed[1] = b'a' + u8::try_from(number % 26).unwrap();
                added(profile, &seed).account_id()
            })
            .collect();
        accounts.sort_unstable_by_key(|account| *account.as_bytes());
        let now = SystemClock.now().duration_since(UNIX_EPOCH).unwrap();
        for account in &accounts[..64] {
            let contact = profile.contact_crypto(account).unwrap().unwrap();
            let device = contact.active_holders()[0];
            profile.plant_copies_past_sending_for_tests(&device, 8, 64_000);
            for number in 0..=u8::MAX {
                let mut id = [number; 16];
                id[..8].copy_from_slice(&account.as_bytes()[..8]);
                let id = CoreMessageId::from_bytes(id);
                profile.plant_queued_copy_for_tests(&device, id, now.as_secs());
                profile
                    .end_queued_copy(&device, &id, Trigger::NodeAccepted)
                    .unwrap();
            }
        }
    });
    home.moved_to_the_disk()
}

#[ignore = "a measurement of the read bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn a_run_over_contacts_with_nothing_to_delete_is_inside_the_bound() {
    const CONTACTS: usize = 300;
    let home = home_of_quiet_contacts(CONTACTS);
    let name = format!("{CONTACTS} contacts with nothing to delete");
    let keep = |rows| Some(RetentionSetting::new(rows).unwrap());
    {
        let profile = home.open_here().unwrap();
        assert_eq!(profile.write_history_retention(keep(200)), Ok(true));
        time_of_the_parts(&name, &profile);
    }
    let handle = start(&home, &Script::new()).await;
    let run = handle.set_history_retention(keep(100));
    let (answer, longest, reads) = longest_wait(&handle, run).await;
    answer.unwrap();
    println!("beside a run over {name}: longest of {reads} reads {longest:?}");
    assert!(longest < READ_BOUND);
    handle.close().await.unwrap();
}

#[ignore = "a measurement of the read bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn a_read_and_a_send_beside_a_run_of_the_retention_rule_are_inside_the_bound() {
    let clock = SuspendCountingClock::process();
    for bytes in [1, MAX_TEXT_BYTES] {
        let (conversation, texts) = conversation_at_the_cap(bytes);
        let (public, card) = (network(b"public"), card_of(&conversation.bob));
        let handle = conversation.handle(&Holds::of(Held::Nothing)).await;
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let keep = RetentionSetting::new(100).unwrap();
        let run = handle.set_history_retention(Some(keep));

        let sends = async {
            let (mut run, mut waits) = (pin!(run), Vec::new());
            while still_runs(&mut run).await {
                let text = OutgoingText::new(b"beside the run".to_vec()).unwrap();
                let asked = clock.now();
                handle.send(receiver, &card, &public, text).await.unwrap();
                waits.push(clock.now().saturating_sub(asked));
            }
            waits
        };
        let (sends, read, reads) = longest_wait(&handle, sends).await;

        let send = *sends.iter().max().unwrap();
        println!(
            "beside a run over {texts} texts of {bytes} bytes: longest of {reads} reads {read:?}, \
             longest of {} sends {send:?}",
            sends.len()
        );
        assert!(read < READ_BOUND && send < READ_BOUND);
        handle.close().await.unwrap();
    }
}

/// How a program reads its inbox while a run is open.
#[derive(Debug, Clone, Copy)]
enum Inbox {
    /// As the desktop client while a command of the person runs: one poll in each window.
    PollInEachWindow,
    /// One receive after another, each as long as the window.
    ReceiveForTheWindow,
}

#[ignore = "a measurement of one command of the person: it takes over five minutes"]
#[tokio::test]
async fn the_answer_of_a_run_beside_a_program_that_reads_its_inbox_in_windows() {
    const WINDOW: Duration = Duration::from_secs(2);
    for (bytes, inbox) in [
        (1, Inbox::PollInEachWindow),
        (MAX_TEXT_BYTES, Inbox::PollInEachWindow),
        (MAX_TEXT_BYTES, Inbox::ReceiveForTheWindow),
        (1, Inbox::ReceiveForTheWindow),
    ] {
        let (conversation, texts) = conversation_at_the_cap(bytes);
        let public = network(b"public");
        let handle = conversation.handle(&Holds::of(Held::Nothing)).await;
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let reading = async {
            loop {
                match inbox {
                    Inbox::PollInEachWindow => {
                        handle.poll(receiver).await.unwrap();
                        TokioTimer.sleep(WINDOW).await;
                    }
                    Inbox::ReceiveForTheWindow => {
                        let window = handle.receive(receiver, WINDOW, MIN_RECEIVE_POLL_INTERVAL);
                        assert!(window.await.is_err(), "nothing arrives");
                    }
                }
            }
        };
        let keep = RetentionSetting::new(100).unwrap();
        let name = format!("answer of a run over {texts} texts of {bytes} bytes, {inbox:?}");
        let run = time_of(&name, handle.set_history_retention(Some(keep)));
        tokio::select! {
            answer = run => answer.unwrap(),
            () = reading => {}
        }
        handle.close().await.unwrap();
    }
}

impl Conversation {
    /// Plants copies for the device of Bob, which a node took `ago` seconds before now and nothing
    /// acknowledged, until `most` await with the ones of the texts sent.
    async fn plant_copies_taken_up_to(&self, most: u64, ago: u64) {
        drop(self.home.reopened().await);
        let now = SystemClock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let clock = ManualClock::at_unix_secs(now - ago);
        let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
        let profile = Profile::open_existing_in(&self.home.path(), PASSWORD, &environment).unwrap();
        let contact = profile.contact_crypto(&self.bob).unwrap().unwrap();
        let device = contact.active_holders()[0];
        let awaiting = profile.outbox_left_rows(&self.bob).unwrap().awaiting;
        for number in u64::try_from(awaiting.len()).unwrap()..most {
            let mut id = [0x5A; 16];
            id[..8].copy_from_slice(&number.to_be_bytes());
            let id = CoreMessageId::from_bytes(id);
            profile.plant_queued_copy_for_tests(&device, id, now - ago);
            profile
                .end_queued_copy(&device, &id, Trigger::NodeAccepted)
                .unwrap();
        }
    }

    /// The last introduction that a node took for the first device of Bob.
    fn sent_intro(&self) -> Vec<u8> {
        self.mesh
            .intro_blob_for(*self.bob.as_bytes(), 1)
            .expect("the send left an introduction")
    }

    fn serve_own_intro(&self, blobs: Vec<Vec<u8>>) {
        self.mesh.serve_own_intro(blobs);
    }
}
