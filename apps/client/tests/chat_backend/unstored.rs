// SPDX-License-Identifier: AGPL-3.0-only
//! A message that still waits in the app when the app closes, on the real
//! library and nodes. Behind a node that takes a connection and never answers a
//! send can wait for a long time; its text is in the profile meanwhile, a quit or
//! a crash leaves it there as not sent, and only a press sends it.

use std::fmt::Debug;
use std::path::Path;
use std::time::{Duration, Instant};

use pigeon_client::port::chat::{
    AccountKey, ContactsPort, Direction, HistoryPort, MessageText, PastedCard, RowKey, SessionPort,
    StoredText, TalkPort,
};
use pigeon_test_support::files;

use super::node_process::NodeProcess;
use super::support::switch::Switch;
use super::support::{
    Running, block_on, block_on_for, card_of, folder, opened, start, wait_for_message,
};
use super::{acquainted, history, sends, timed_drop, unlocked_on};

/// A send that takes longer than this waits for something else: one to a node
/// that answers takes a few hundredths of a second, and the read of the inbox
/// that catches up ends after two seconds.
const WAITS: Duration = Duration::from_millis(2500);

/// The longest a text takes to be stored, whatever a node does. Only a local step
/// is before it.
const STORED: Duration = Duration::from_secs(1);

/// The longest the quit takes while a node is silent.
const QUIT: Duration = Duration::from_secs(20);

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
    let (dir, ada, _) = opened(switch.address(), "Ada Lovelace");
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

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_behind_a_read_of_the_inbox_is_not_lost_by_a_quit() {
    let pair = a_pair();
    // Bruno is gone: what waits for his receipt makes the app read the inbox
    // again and again, every ten seconds.
    drop(pair.bruno);
    sends(&pair.ada, pair.bruno_key, "no receipt comes");
    let mut number = 0;
    let text = loop {
        pair.switch.silence_after(0);
        pair.switch.hang_up();
        std::thread::sleep(Duration::from_secs(11 + number % 8));
        pair.switch.answer_new();
        let text = format!("waits {number}");
        if waits(&mut press(&pair.ada, pair.bruno_key, &text)) {
            break text;
        }
        number += 1;
        assert!(number < 16, "no send waited");
    };
    let crashed = folder();
    copy_of_a_crash(pair.dir.path(), crashed.path());
    quits(pair.ada);
    let node = pair.switch.address();
    for dir in [crashed.path(), pair.dir.path()] {
        let (again, _) = left_in(dir, node, &[pair.bruno_key]);
        stands_once(&again, pair.bruno_key, &text);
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
    ];
    let dir = pair.dir.path();
    // The search finds what is there.
    let control = dir.join("control");
    files::write(&control, text).expect("the control is written");
    assert_eq!(files_with(dir, &planted).1.len(), 1);
    files::remove_file(&control).expect("the control is removed");
    // While the app runs, and after its quit.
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
