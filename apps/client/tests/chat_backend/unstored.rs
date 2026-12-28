// SPDX-License-Identifier: AGPL-3.0-only
//! A message that still waits in the app when the app closes, on the real
//! library and nodes. Behind a node that takes a connection and never answers a
//! send can wait for a long time; its text is in the profile meanwhile, a quit or
//! a crash leaves it there as not sent, and only a press sends it.

use std::fmt::Debug;
use std::path::Path;
use std::time::{Duration, Instant};

use pigeon_client::port::chat::{
    AccountKey, ChatEvent, ContactsPort, Delivery, Direction, HistoryPort, LinkState, MessageText,
    PastedCard, RowKey, SessionPort, StoredText, TalkPort,
};
use pigeon_test_support::files;

use super::node_process::NodeProcess;
use super::support::switch::Switch;
use super::support::{
    Running, block_on, block_on_for, card_of, folder, opened, start, wait_for_message,
};
use super::{acquainted, history, sends, state_of, timed_drop, unlocked_on};

/// A send that takes longer than this waits for something else: one to a node
/// that answers takes a few hundredths of a second, and the read of the inbox
/// that catches up ends after two seconds.
const WAITS: Duration = Duration::from_millis(2500);

/// The longest a text takes to be stored, whatever a node does. Only a local step
/// is before it.
const STORED: Duration = Duration::from_secs(1);

/// The longest the quit takes while a node is silent.
const QUIT: Duration = Duration::from_secs(20);

/// The display name of the account whose profile the tests look at.
const OWN_NAME: &str = "Ada Lovelace";

/// The value of `answer`; a refusal ends the test, with `what` that was asked.
#[track_caller]
fn done<T, E: Debug>(what: &str, answer: Result<T, E>) -> T {
    match answer {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error:?}"),
    }
}

/// Waits until `switch` has taken more than `before` connections without an
/// answer.
fn until_one_hangs(switch: &Switch, before: usize) {
    let end = Instant::now() + Duration::from_secs(60);
    while switch.held() <= before {
        assert!(Instant::now() < end, "nothing asked the silent node");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `from` sends `text` to `to`: it is stored within [`STORED`].
#[track_caller]
fn press(from: &Running, to: AccountKey, text: &str) -> StoredText {
    let asked = from.chat.send(to, MessageText::new(text.to_owned()), None);
    match block_on_for(asked, STORED) {
        Some(Ok(stored)) => stored,
        Some(Err(fault)) => panic!("{text:?} was not stored: {fault:?}"),
        None => panic!("{text:?} was not stored in {STORED:?}"),
    }
}

/// Whether the send of `stored` still waits after [`WAITS`].
fn waits(stored: &mut StoredText) -> bool {
    block_on_for(stored.sent.as_mut(), WAITS).is_none()
}

/// Quits `from`, whose node is silent, in time.
fn quits(from: Running) {
    let took = timed_drop(from);
    assert!(took < QUIT, "the quit took {took:?}");
}

/// The messages to `with` that were not sent, each with its key.
fn unsent(from: &Running, with: AccountKey) -> Vec<(RowKey, String)> {
    let page = done("the page", block_on(from.chat.page(with, None)));
    let Some(unsent) = page.unsent else {
        panic!("the newest page says nothing of the messages not sent");
    };
    assert_eq!(unsent.unreadable, 0);
    let texts = unsent.texts.into_iter();
    texts
        .map(|one| (one.row, one.text.as_text().to_owned()))
        .collect()
}

/// Opens the profile in `dir` and gives what stands there as not sent, read with
/// no node, for each of `with`. The account is open for the caller then, on
/// `node`.
fn left_in(dir: &Path, node: &str, with: &[AccountKey]) -> (Running, Vec<Vec<String>>) {
    let again = start(dir);
    unlocked_on(&again, node);
    // The runtime has asked no node: `start` was not called.
    let chats = done("the chats", block_on(again.chat.chats(None, 0)));
    let listed: Vec<_> = chats.unsent.iter().map(|line| line.account).collect();
    let left: Vec<Vec<String>> = with
        .iter()
        .map(|&with| {
            let texts = unsent(&again, with).into_iter().map(|(_, text)| text);
            let texts: Vec<String> = texts.collect();
            assert_eq!(!texts.is_empty(), listed.contains(&with), "{texts:?}");
            // One place only.
            let stored = history(&again, with);
            assert!(!stored.iter().any(|(_, line)| texts.contains(line)));
            texts
        })
        .collect();
    (again, left)
}

/// Checks that `text` to `with` stands in one place of the profile of `from`: the
/// library had the send of it when the app closed, so its message can be in the
/// history already, with the state that a message with no node has.
#[track_caller]
fn stands_once(from: &Running, with: AccountKey, text: &str) {
    let unsent = unsent(from, with).into_iter().map(|(_, held)| held);
    let stored = history(from, with).into_iter().map(|(_, held)| held);
    let places = unsent.chain(stored).filter(|held| held == text).count();
    assert_eq!(places, 1, "{text:?}");
}

/// How often the message `text` of `from` is in the history of `with`.
fn received(with: &Running, from: AccountKey, text: &str) -> usize {
    let line = (Direction::Received, text.to_owned());
    let lines = history(with, from);
    lines.iter().filter(|held| **held == line).count()
}

/// Adds the account of `card` at a node that answers all that the add asks and
/// nothing after it: the confirm that follows the add hangs.
fn added_and_then_silent(from: &Running, switch: &Switch, card: &str) {
    for more in 0..12 {
        let before = switch.held();
        switch.silence_after(more);
        let pasted = PastedCard::new(card.to_owned());
        let read = done("the card", block_on(from.chat.read_card(&pasted)));
        if block_on(from.chat.add_card(read.account)).is_ok() {
            until_one_hangs(switch, before);
            return;
        }
    }
    panic!("the contact was never added");
}

/// A node for the accounts of one test: the one that the other tests share has no
/// room for these too.
fn a_node() -> (NodeProcess, String) {
    NodeProcess::busy_identities_and_mailboxes_with(&["--mailbox-prefix-divisor", "2"])
}

/// Ada on a node behind a switch, and Bruno on the same node beside it, who hold
/// each other.
struct Pair {
    /// The node, which runs as long as this.
    _server: NodeProcess,
    address: String,
    switch: Switch,
    dir: tempfile::TempDir,
    ada: Running,
    _dir_b: tempfile::TempDir,
    bruno: Running,
    ada_key: AccountKey,
    bruno_key: AccountKey,
}

/// Such a pair. The library asks the node of a contact on this computer at the
/// own address of Ada.
fn a_pair() -> Pair {
    let (server, address) = a_node();
    let switch = Switch::to(&address);
    let way = switch.address().to_owned();
    a_pair_on(server, address, switch, &way)
}

/// As [`a_pair`], on the node `server` at `address`, which Ada reaches at `way`: the
/// one of `switch` or one before it.
fn a_pair_on(server: NodeProcess, address: String, switch: Switch, way: &str) -> Pair {
    let (dir, ada, _) = opened(way, OWN_NAME);
    let (dir_b, bruno, _) = opened(&address, "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    Pair {
        _server: server,
        address,
        switch,
        dir,
        ada,
        _dir_b: dir_b,
        bruno,
        ada_key,
        bruno_key,
    }
}

/// A pair, and a send of Ada to Cora that hangs: every later send and every
/// deletion waits behind it.
struct Behind {
    pair: Pair,
    _dir_c: tempfile::TempDir,
    _cora: Running,
    cora_key: AccountKey,
    _first: StoredText,
}

/// The text of the send that hangs.
const FIRST: &str = "to Cora, on its way";

fn behind_a_send() -> Behind {
    let pair = a_pair();
    let (dir_c, cora, _) = opened(&pair.address, "Cora Fuchs");
    let (_, cora_key) = acquainted(&pair.ada, &cora);
    let before = pair.switch.held();
    pair.switch.silence_after(0);
    let first = press(&pair.ada, cora_key, FIRST);
    until_one_hangs(&pair.switch, before);
    Behind {
        pair,
        _dir_c: dir_c,
        _cora: cora,
        cora_key,
        _first: first,
    }
}

/// The reads that the loop of the inbox makes while its node refuses, in seconds
/// since the app told that the node is away. Between two of them are the two
/// seconds of a read and a pause, which is one second at first and then twice as
/// long each time.
const READS_OF_THE_LOOP: [u64; 6] = [1, 5, 11, 21, 39, 71];

/// Cuts `switch`, the way to the node of `app`, and gives the time at which the app
/// told that its node is away.
fn away(app: &Running, switch: &Switch) -> Instant {
    // What was told before says nothing of the cut.
    while let Some(Some(_)) = block_on_for(app.chat.next_event(), Duration::ZERO) {}
    switch.cut();
    loop {
        match block_on_for(app.chat.next_event(), Duration::from_secs(30)) {
            Some(Some(ChatEvent::Link(LinkState::Unreachable))) => return Instant::now(),
            Some(Some(_)) => {}
            Some(None) | None => panic!("the app did not tell that its node is away"),
        }
    }
}

/// Waits until the read of the inbox before a resend hangs at the node behind
/// `switch`, which refuses since `away`. That read alone asks the node in a pause of
/// the loop: so the node takes a connection and says nothing in the pauses only, and
/// never so late that the loop reads while a send waits.
fn until_the_read_before_a_resend_hangs(switch: &Switch, away: Instant) {
    let at = |milliseconds| away + Duration::from_millis(milliseconds);
    let sleep_until = |at: Instant| {
        std::thread::sleep(at.saturating_duration_since(Instant::now()));
    };
    for pause in READS_OF_THE_LOOP.windows(2) {
        let (read, next) = (pause[0] * 1_000, pause[1] * 1_000);
        // Longer than `WAITS` before the next read.
        let until = at(next - 3_000);
        if until <= Instant::now() {
            continue;
        }
        if Instant::now() < at(read - 500) {
            sleep_until(at(read - 500));
            let before = switch.refused();
            sleep_until(at(read + 500));
            assert!(switch.refused() > before, "no read of the loop: {pause:?}");
        }
        let before = switch.held();
        switch.silence_after(0);
        while switch.held() == before && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        switch.answer_new();
        if switch.held() > before {
            return;
        }
    }
    panic!("no read before a resend asked the silent node");
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_send_does_not_wait_behind_the_read_before_a_resend_and_a_quit_loses_no_text() {
    let (server, address) = a_node();
    let switch = Switch::to(&address);
    // Ends a connection that the switch took and says nothing on.
    let line = Switch::to(switch.address());
    let pair = a_pair_on(server, address, switch, line.address());
    // Bruno is gone: no receipt comes, so each turn of the retries has something to
    // send again and reads the inbox first.
    drop(pair.bruno);
    let away = away(&pair.ada, &pair.switch);
    std::thread::sleep(Duration::from_secs(2));
    sends(&pair.ada, pair.bruno_key, "written while the node is away");
    // A pass of the retries comes every 10 seconds. Wherever in the pauses they fall,
    // one comes from 21.5 to 36 seconds and two from 39.5 to 68: three reads at least.
    let texts = ["first", "second", "third"];
    for text in texts {
        until_the_read_before_a_resend_hangs(&pair.switch, away);
        // The node answers a new connection; the one of the read still hangs.
        pair.switch.restore();
        let mut stored = press(&pair.ada, pair.bruno_key, text);
        match block_on_for(stored.sent.as_mut(), WAITS) {
            Some(Ok(sent)) => assert_eq!(state_of(&sent), Some(Delivery::Sent), "{text}"),
            Some(Err(fault)) => panic!("{text:?} was not sent: {fault:?}"),
            None => panic!("{text:?} waited behind the read before a resend"),
        }
        pair.switch.cut();
        line.hang_up();
    }
    let crashed = folder();
    copy_of_a_crash(pair.dir.path(), crashed.path());
    quits(pair.ada);
    pair.switch.restore();
    for dir in [crashed.path(), pair.dir.path()] {
        let (again, _) = left_in(dir, line.address(), &[pair.bruno_key]);
        for text in texts {
            stands_once(&again, pair.bruno_key, text);
        }
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_behind_the_confirm_of_another_contact_is_not_lost_by_a_quit() {
    let pair = a_pair();
    let (_dir_d, dora, _) = opened(&pair.address, "Dora Klein");
    added_and_then_silent(&pair.ada, &pair.switch, &card_of(&dora));
    let text = "behind a confirm";
    let mut stored = press(&pair.ada, pair.bruno_key, text);
    assert!(waits(&mut stored), "it did not wait");
    let crashed = folder();
    copy_of_a_crash(pair.dir.path(), crashed.path());
    quits(pair.ada);
    pair.switch.answer_new();
    let node = pair.switch.address();
    for dir in [crashed.path(), pair.dir.path()] {
        let (_again, left) = left_in(dir, node, &[pair.bruno_key]);
        assert_eq!(left, [[text]]);
    }
}

/// Copies the files of the profile in `from` to `to` while it is open: what a
/// crash at this instant leaves.
fn copy_of_a_crash(from: &Path, to: &Path) {
    for entry in done("the folder", files::read_dir(from)) {
        let entry = done("an entry", entry);
        let target = to.join(entry.file_name());
        if done("its kind", entry.file_type()).is_dir() {
            done("a folder", files::create_dir_all(&target));
            copy_of_a_crash(&entry.path(), &target);
        } else {
            done("a copy", files::copy(entry.path(), &target));
        }
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_behind_another_send_is_not_lost_by_a_quit() {
    let behind = behind_a_send();
    let pair = behind.pair;
    let texts = ["behind a send", "and one more"];
    let mut stored = texts.map(|text| press(&pair.ada, pair.bruno_key, text));
    assert!(waits(&mut stored[1]), "it did not wait");
    let crashed = folder();
    copy_of_a_crash(pair.dir.path(), crashed.path());
    quits(pair.ada);
    pair.switch.answer_new();
    let node = pair.switch.address();
    let after_a_quit = pair.dir.path();
    for dir in [crashed.path(), after_a_quit] {
        let (again, left) = left_in(dir, node, &[pair.bruno_key]);
        assert_eq!(left, [texts], "{}", dir == after_a_quit);
        stands_once(&again, behind.cora_key, FIRST);
    }
    let (again, _) = left_in(after_a_quit, node, &[pair.bruno_key]);

    // The runtime runs with its node there, and past the retries that follow the
    // start: nothing sends them.
    assert!(block_on(again.chat.start()).is_ok());
    std::thread::sleep(Duration::from_secs(25));
    let held = unsent(&again, pair.bruno_key);
    assert_eq!(held.len(), 2);
    assert_eq!(received(&pair.bruno, pair.ada_key, texts[0]), 0);

    // A press does, and the message is one under the key of its text.
    let row = held[0].0;
    let sent = block_on(again.chat.send_unsent(pair.bruno_key, row)).expect("it is sent");
    assert_eq!(sent.row, row);
    wait_for_message(&pair.bruno, pair.ada_key, Duration::from_secs(90));
    assert_eq!(received(&pair.bruno, pair.ada_key, texts[0]), 1);
    assert_eq!(unsent(&again, pair.bruno_key), held[1..]);
    let own = (Direction::Sent, texts[0].to_owned());
    let lines = history(&again, pair.bruno_key);
    assert_eq!(lines.iter().filter(|line| **line == own).count(), 1);
    // One that is a message already is no text to send or to delete.
    assert!(block_on(again.chat.send_unsent(pair.bruno_key, row)).is_err());
    assert!(block_on(again.chat.delete_unsent(row)).is_err());
    assert_eq!(block_on(again.chat.delete_unsent(held[1].0)), Ok(()));
    assert_eq!(unsent(&again, pair.bruno_key), []);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_quit_while_a_chat_waits_to_be_deleted_sends_nothing() {
    let Behind { pair, .. } = behind_a_send();
    let text = "in the chat that goes";
    let _stored = press(&pair.ada, pair.bruno_key, text);
    let mut deletion = pair.ada.chat.delete_history(pair.bruno_key);
    assert!(block_on_for(deletion.as_mut(), WAITS).is_none());
    let before = history(&pair.bruno, pair.ada_key);
    quits(pair.ada);
    pair.switch.answer_new();
    let node = pair.switch.address();
    let (again, left) = left_in(pair.dir.path(), node, &[pair.bruno_key]);
    assert_eq!(left, [[text]]);
    let kept = history(&again, pair.bruno_key).len();
    assert_eq!(kept, 2, "the chat was not deleted");
    assert!(block_on(again.chat.start()).is_ok());
    std::thread::sleep(Duration::from_secs(12));
    assert_eq!(history(&pair.bruno, pair.ada_key), before);
    // It can be deleted again, and takes the text with it.
    assert_eq!(block_on(again.chat.delete_history(pair.bruno_key)), Ok(()));
    assert_eq!(unsent(&again, pair.bruno_key), []);
    let chats = done("the chats", block_on(again.chat.chats(None, 0)));
    let listed = |with| chats.unsent.iter().any(|line| line.account == with);
    assert!(!listed(pair.bruno_key));
}

/// The files under `dir` that hold one of `planted`.
fn files_with(dir: &Path, planted: &[Vec<u8>]) -> (usize, Vec<String>) {
    let (mut read, mut found) = (0, Vec::new());
    for entry in done("the folder", files::read_dir(dir)) {
        let entry = done("an entry", entry);
        if done("its kind", entry.file_type()).is_dir() {
            let (more, inside) = files_with(&entry.path(), planted);
            read += more;
            found.extend(inside);
            continue;
        }
        read += 1;
        let bytes = done("the file", files::read(entry.path()));
        let holds = |one: &Vec<u8>| bytes.windows(one.len()).any(|part| part == one);
        if planted.iter().any(holds) {
            found.push(entry.path().display().to_string());
        }
    }
    (read, found)
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_unsent_text_leaves_no_trace_outside_the_profile() {
    let Behind { pair, .. } = behind_a_send();
    let text = "planted zorro 4711";
    let _stored = press(&pair.ada, pair.bruno_key, text);
    let account = pair.bruno_key.bytes();
    let hex = pigeon_sdk::lowercase_hex(account);
    let planted = [
        text.as_bytes().to_vec(),
        account.to_vec(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
        b"Bruno Diaz".to_vec(),
        OWN_NAME.as_bytes().to_vec(),
    ];
    let dir = pair.dir.path();
    // The search finds what is there.
    let control = dir.join("control");
    for there in [text, OWN_NAME] {
        files::write(&control, there).expect("the control is written");
        assert_eq!(files_with(dir, &planted).1.len(), 1, "{there}");
        files::remove_file(&control).expect("the control is removed");
    }
    // While the app runs, after a lock, and after its quit.
    let (_, found) = files_with(dir, &planted);
    assert_eq!(found, Vec::<String>::new());
    block_on(pair.ada.chat.lock());
    let (_, found) = files_with(dir, &planted);
    assert_eq!(found, Vec::<String>::new());
    quits(pair.ada);
    let (read, found) = files_with(dir, &planted);
    assert!(read > 1, "the profile and its settings are read");
    assert_eq!(found, Vec::<String>::new());
    // The text was there all the time.
    let node = pair.switch.address();
    pair.switch.answer_new();
    let (_again, left) = left_in(dir, node, &[pair.bruno_key]);
    assert_eq!(left, [[text]]);
}
