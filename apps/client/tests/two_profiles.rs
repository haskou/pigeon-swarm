// SPDX-License-Identifier: AGPL-3.0-only
//! Two people use the app through its drawn screens, on a real node.
//!
//! Each person has the page that the app opens its window over, on the real
//! backends, with a profile folder of their own and a password as the only
//! protection. The test reads the page as the renderer writes it, and presses a
//! button by its words with the submit event that the window sends, so the
//! handler that runs is the one the screen installed. The seed is read from the
//! screen that shows it and from nowhere else: that is how the group that the
//! next screen asks for is typed.
//!
//! What `chat_backend.rs` proves of the backend is not proven again here: the
//! refusals, the ways to add a contact, the aliases, the deletions, and the
//! restore. This file proves the way of two people through the screens, and that
//! a contact outlives a restart of the node.
//!
//! This is not the end-to-end test of the app with real events of a system
//! (ADR 0007): no webview runs, so the page script, the checks of the webview
//! before a submit, the focus and the look are not tested here.
//!
//! The tests with a node (`#[ignore]`) run in flow F34
//! (`e2e/harness/sdk_flow.sh --client two_profiles`), which gives the address of
//! a node in the file named by `PIGEON_CLIENT_NODE_FILE`. The canary scan covers
//! the profile folders, the log of the client and the bytes between the apps and
//! the node. It does not cover the log of that node, which is out of reach here.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pigeon_client::port::chat::{MessageText, TalkPort as _};
use pigeon_test_support::files;
use zeroize::Zeroizing;

#[path = "two_profiles/canary.rs"]
mod canary;
#[path = "two_profiles/drawn.rs"]
mod drawn;
#[path = "../src/test_probes/events.rs"]
#[expect(dead_code, reason = "this program uses a part of the shared helpers")]
mod events;
// The node helper of `pigeon-libp2p-client`, for the test that restarts a node.
#[path = "../../../crates/libp2p-client/tests/support/node_process.rs"]
mod node_process;
#[path = "two_profiles/record.rs"]
mod record;
#[expect(dead_code, reason = "this program uses a part of the shared helpers")]
mod support;
#[path = "two_profiles/windows.rs"]
mod windows;

use drawn::Named::{Exactly, Holding};
use node_process::{IDENTITY_FLAGS, MAILBOX_FLAGS, NodeProcess};
use record::Recorder;
use support::relay::{Relay, Tap};
use support::{PASSWORD, Running};
use windows::Person::{Ada, Bruno};
use windows::{Person, Windows};

/// The most connections that two open apps hold at once to one node, seven each
/// (ADR 0021 section 2.13.1): three of the inbox, two of the command that runs,
/// one of the check of the own device list, and one of a linking offer that
/// waits for its person. Nobody links a device here, so the seventh is left for
/// a connection that is ending, which the relay still counts.
const MOST_CONNECTIONS: usize = 14;

/// The most connections of two open apps while no command runs: the three of
/// each inbox.
const QUIET_CONNECTIONS: usize = 6;

/// How long the connections of the last command may take to end.
const QUIET_WAIT: Duration = Duration::from_secs(5);

/// The title of the banner over the window of an account that only a password
/// protects.
const PASSWORD_ONLY: &str = "No hardware or system key store protects this account";

/// The messages of the conversation, in the order they are sent.
const MESSAGES: [(Person, &str); 4] = [
    (Bruno, "Hello Ada, it is Bruno from the market"),
    (Ada, "Hello Bruno, now we can both write"),
    (Bruno, "The boat leaves on Friday at nine"),
    (Ada, "Then I bring the bread and the maps"),
];

impl Person {
    /// The display name.
    const fn name(self) -> &'static str {
        match self {
            Ada => "Ada Quill",
            Bruno => "Bruno Vale",
        }
    }

    const fn other(self) -> Self {
        match self {
            Ada => Bruno,
            Bruno => Ada,
        }
    }
}

/// `who` makes an account on `node` through the screens of the first run, with
/// `username`, which is not published. Gives the seed the screen showed, whole
/// and with its check letters.
async fn creates(
    windows: &mut Windows,
    who: Person,
    node: &str,
    username: &str,
) -> [Zeroizing<String>; 2] {
    windows.shows(who, "Welcome to Pigeon Swarm").await;
    windows
        .press(who, Exactly("Create a new account"), &[])
        .await;
    windows.shows(who, "Choose a node").await;
    windows
        .press(who, Exactly("Connect"), &[("node-address", node)])
        .await;
    windows.press(who, Exactly("Use this node"), &[]).await;

    windows.shows(who, "Protect this device").await;
    // No key store is on the computer of this test. The screen says that the
    // password is the only protection before the person types one.
    windows.shows(who, "Password only").await;
    let password = [("password", PASSWORD), ("password-repeat", PASSWORD)];
    windows.press(who, Exactly("Continue"), &password).await;

    windows.press(who, Exactly("Show my seed"), &[]).await;
    let groups = windows.until(who, shown_seed).await;
    windows
        .press(who, Exactly("Continue"), &[("written-down", "yes")])
        .await;
    windows.shows(who, "Check your notes").await;
    let asked = windows.until(who, asked_group).await;
    windows
        .press(
            who,
            Exactly("Check"),
            &[("group-answer", &groups[asked - 1].0)],
        )
        .await;

    windows.shows(who, "How people see you").await;
    let names = [
        ("display-name", who.name()),
        ("username", username),
        ("findable", "not-published"),
    ];
    windows.press(who, Exactly("Done"), &names).await;
    windows.shows(who, "Your account is ready").await;
    windows.shows(who, "Password only").await;
    windows.shows(who, PASSWORD_ONLY).await;
    windows.press(who, Exactly("Open Pigeon Swarm"), &[]).await;
    windows.shows(who, "Connected").await;
    [
        groups
            .iter()
            .map(|(data, _)| data.as_str())
            .collect::<String>(),
        groups
            .iter()
            .flat_map(|(data, check)| [data.as_str(), check.as_str()])
            .collect(),
    ]
    .map(Zeroizing::new)
}

/// A group of a seed as the screen shows it: its characters and its check letter.
type SeedGroup = (Zeroizing<String>, Zeroizing<String>);

/// The groups of the seed that `page` shows, each with its check letter.
fn shown_seed(page: &drawn::Drawn<'_>) -> Result<Vec<SeedGroup>, String> {
    let texts = |class| {
        page.of_class(class)
            .into_iter()
            .map(|one| Zeroizing::new(one.words()))
    };
    let groups: Vec<_> = texts("seed-chars").zip(texts("seed-check")).collect();
    if groups.len() == 16 {
        Ok(groups)
    } else {
        Err(format!("{} groups of a seed", groups.len()))
    }
}

/// The number of the group that the text of `page` asks for.
fn asked_group(page: &drawn::Drawn<'_>) -> Result<usize, String> {
    let labels = page.of_class("field-label");
    let number = labels
        .iter()
        .find_map(|one| one.words().strip_prefix("Group ")?.parse().ok());
    number
        .filter(|number| (1..=16).contains(number))
        .ok_or_else(|| "no number of a group".to_owned())
}

/// `who` publishes `username`, for a search by name, from the page of the own
/// account in the settings.
async fn publishes(windows: &mut Windows, who: Person, username: &str) {
    windows.press(who, Exactly("User settings"), &[]).await;
    windows.press(who, Exactly("My account"), &[]).await;
    windows
        .press(who, Exactly("Publish my username"), &[])
        .await;
    windows.shows(who, "Your username").await;
    let fields = [("username", username), ("findable", "by-name")];
    windows.press(who, Exactly("Publish"), &fields).await;
    windows.shows(who, "Your username is published").await;
    windows.press(who, Exactly("Done"), &[]).await;
    windows.press(who, Exactly("Back to chats"), &[]).await;
}

/// `who` searches for `username`, adds the account and opens the chat with it.
async fn adds(windows: &mut Windows, who: Person, username: &str) {
    windows.press(who, Exactly("Add a contact"), &[]).await;
    windows
        .press(who, Exactly("Search"), &[("search", username)])
        .await;
    windows.press(who, Holding(username), &[]).await;
    windows.press(who, Exactly("Add this contact"), &[]).await;
    windows.press(who, Exactly("Send a message"), &[]).await;
}

/// `who` writes `text` in the open chat. The row in this window says "Sent", and
/// the message stands in the open chat of the other person.
async fn writes(windows: &mut Windows, who: Person, text: &str) {
    windows.press(who, Exactly("Send"), &[("text", text)]).await;
    let rows = |page: &drawn::Drawn<'_>| {
        let row = page
            .of_class("own")
            .into_iter()
            .find(|row| row.words().contains(text));
        match row {
            Some(row) if row.words().ends_with(&format!("{text} Sent")) => Ok(()),
            Some(row) => Err(format!("no Sent in {:?}", row.words())),
            None => Err(format!("no row of {text:?}")),
        }
    };
    windows.until(who, rows).await;
    windows.until(who.other(), |page| stands(page, text)).await;
}

/// `Ok` when the message `text` stands in the open chat of `page`.
fn stands(page: &drawn::Drawn<'_>, text: &str) -> Result<(), String> {
    let bodies = page.of_class("message-body");
    let found = bodies.iter().any(|body| body.words() == text);
    found
        .then_some(())
        .ok_or_else(|| format!("no message {text:?}"))
}

/// `who` opens the chat with the other person from the list.
async fn opens_the_chat(windows: &mut Windows, who: Person) {
    windows.press(who, Holding(who.other().name()), &[]).await;
}

/// Each person opens the comparison and types the number that stands in the
/// window of the other.
async fn compare(windows: &mut Windows) {
    let mut numbers = Vec::new();
    for who in Person::BOTH {
        windows.press(who, Exactly("Chat details"), &[]).await;
        windows.press(who, Holding("Verify this person"), &[]).await;
        let shown = |page: &drawn::Drawn<'_>| match page.of_class("safety-number").as_slice() {
            [number] => Ok(number.words()),
            other => Err(format!("{} safety numbers", other.len())),
        };
        numbers.push(windows.until(who, shown).await);
    }
    for (who, number) in Person::BOTH.into_iter().zip(numbers.iter().rev()) {
        windows
            .press(who, Exactly("Compare"), &[("number", number)])
            .await;
        windows.shows(who, "You verified this person.").await;
        windows.press(who, Exactly("Send a message"), &[]).await;
        windows.shows(who, "Verified").await;
    }
}

/// The whole conversation `who` sees: the name over each message, and its text.
async fn history(windows: &mut Windows, who: Person) -> Vec<(String, String)> {
    let read = |page: &drawn::Drawn<'_>| {
        let texts = |class| page.of_class(class).into_iter().map(drawn::Element::words);
        let rows: Vec<_> = texts("message-name").zip(texts("message-body")).collect();
        if rows.len() == MESSAGES.len() {
            Ok(rows)
        } else {
            Err(format!("{} messages", rows.len()))
        }
    };
    windows.until(who, read).await
}

/// Runs `test` as the window runs its page: on this thread, inside a runtime of
/// more threads, with no budget of its own.
fn on_the_page_thread(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        panic!("no runtime");
    };
    runtime.block_on(tokio::task::unconstrained(test));
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn two_people_meet_compare_and_talk_through_the_screens_and_read_it_again_after_a_restart() {
    let log = support::log::install(support::log::Installed::Client);
    let recorder = Arc::new(Recorder::default());
    let tap: Arc<dyn Tap> = Arc::<Recorder>::clone(&recorder);
    // One relay for both: the app refuses a node at an address that is not
    // public in the records of a contact, unless the person typed it.
    let relay = Relay::heard_by(&support::node_address(), usize::MAX, Some(tap));
    let folders = Person::BOTH.map(|_| support::folder());
    let usernames =
        Person::BOTH.map(|who| format!("{}{}", support::fresh_username(), who as usize));

    let mut seeds = Vec::new();
    on_the_page_thread(async {
        let open = || Windows::open(folders.each_ref().map(tempfile::TempDir::path));
        let mut windows = open();
        for (who, username) in Person::BOTH.into_iter().zip(&usernames) {
            seeds.extend(creates(&mut windows, who, relay.address(), username).await);
        }
        publishes(&mut windows, Ada, &usernames[0]).await;
        adds(&mut windows, Bruno, &usernames[0]).await;

        // The first message goes as a request, which Ada accepts.
        windows
            .press(Bruno, Exactly("Send"), &[("text", MESSAGES[0].1)])
            .await;
        windows
            .until(Ada, |page| page.button(Holding("1 waiting")).map(drop))
            .await;
        windows.press(Ada, Holding("Message requests"), &[]).await;
        // The app fetches nothing for a person who is no contact, so the request
        // has no name. The chat has it once Ada accepts.
        windows.press(Ada, Holding("No name"), &[]).await;
        windows.press(Ada, Exactly("Accept"), &[]).await;
        windows.press(Ada, Exactly("Accept and add"), &[]).await;
        let accepted = "Added to your contacts. Their messages are now in the chat.";
        windows.shows(Ada, accepted).await;
        opens_the_chat(&mut windows, Ada).await;
        windows.until(Ada, |page| stands(page, MESSAGES[0].1)).await;

        compare(&mut windows).await;
        for (who, text) in &MESSAGES[1..] {
            writes(&mut windows, *who, text).await;
        }
        // Both windows show the same names, also over the own messages.
        let conversation = MESSAGES.map(|(who, text)| (who.name().to_owned(), text.to_owned()));
        for who in Person::BOTH {
            assert_eq!(history(&mut windows, who).await, conversation);
        }

        let quiet = || recorder.open() <= QUIET_CONNECTIONS;
        let settled = windows.settles(QUIET_WAIT, quiet).await;
        let open_now = recorder.open();
        assert!(settled, "{open_now} connections while no command runs");
        drop(windows);
        let mut windows = open();
        for who in Person::BOTH {
            windows.shows(who, "Unlock Pigeon Swarm").await;
            windows.shows(who, PASSWORD_ONLY).await;
            windows
                .press(who, Exactly("Unlock"), &[("password", PASSWORD)])
                .await;
            opens_the_chat(&mut windows, who).await;
            windows.shows(who, "Verified").await;
            assert_eq!(history(&mut windows, who).await, conversation);
        }
    });
    let (peak, gap) = (recorder.peak(), recorder.longest_gap());
    println!("connections at once: {peak}; longest quiet gap: {gap:?}");
    assert!(peak <= MOST_CONNECTIONS, "{peak} connections at once");

    let (capture, logs) = (support::folder(), support::folder());
    for (place, bytes) in [
        (&capture, recorder.capture()),
        (&logs, log.text().into_bytes()),
    ] {
        let written = files::write(place.path().join("bytes"), bytes);
        assert!(written.is_ok(), "{written:?}");
    }
    let places: [(&str, &Path); 4] = [
        ("the profile of Ada", folders[0].path()),
        ("the profile of Bruno", folders[1].path()),
        ("the log of the client", logs.path()),
        ("the bytes of the connections", capture.path()),
    ];
    let mut secrets = vec![PASSWORD];
    secrets.extend(seeds.iter().map(|seed| seed.as_str()));
    secrets.extend(MESSAGES.map(|(_, text)| text));
    println!("{}", canary::scan(&places, &secrets));
}

/// Takes the address that [`NodeProcess::address`] gives out: the test hands it
/// on itself.
const fn type_node(_address: &str) {}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_arrives_with_the_old_grant_after_the_node_restarts() {
    let wait = Duration::from_secs(90);
    let (mut node, address) = NodeProcess::busy_identities_and_mailboxes_on_a_fixed_port();
    let (_ada_dir, ada, _) = support::opened(&address, "Ada Quill");
    let (_bruno_dir, bruno, _) = support::opened(&address, "Bruno Vale");
    let of_ada = support::add_by_card(&bruno, &support::card_of(&ada))
        .contact
        .account;
    let of_bruno = support::add_by_card(&ada, &support::card_of(&bruno))
        .contact
        .account;
    // A stranger to Ada, who has her card. She does not add the account.
    let (_clara_dir, clara, _) = support::opened(&address, "Clara Moss");
    support::add_by_card(&clara, &support::card_of(&ada));

    // Each step says its name when it starts: the last one is where a test ended.
    let writes = |from: &Running, to, text: &str| {
        println!("step: {text}");
        let typed = MessageText::new(text.to_owned());
        let sent = match support::block_on(from.chat.send(to, typed, None)) {
            Ok(stored) => support::block_on(stored.sent),
            Err(fault) => panic!("the text was not stored: {fault:?}"),
        };
        assert!(sent.is_ok(), "{sent:?}");
    };
    let sends = |from: &Running, to, by, at: &Running, text: &str| {
        writes(from, to, text);
        support::wait_for_message(at, by, wait);
    };
    // Each wrote once, so each may write to the mailbox of the other.
    sends(
        &ada,
        of_bruno,
        of_ada,
        &bruno,
        "from Ada before the restart",
    );
    sends(
        &bruno,
        of_ada,
        of_bruno,
        &ada,
        "from Bruno before the restart",
    );

    // A message that no grant lets into a mailbox goes to the introduction queue
    // and arrives all the same. The node that comes back takes one introduction
    // an hour from the address that everybody here has, and the stranger takes
    // it. So each message after it needs the grant of before.
    let rate = [
        "--requests-per-second",
        "200",
        "--request-burst",
        "200",
        "--intro-prefix-per-hour",
        "1",
        "--intro-prefix-burst",
        "1",
    ];
    node.restart_with(&[&MAILBOX_FLAGS[..], &IDENTITY_FLAGS, &rate].concat());
    assert_eq!(node.address(), address, "the node has another address");
    writes(&clara, of_ada, "from a stranger, the one introduction");
    support::wait_for_requests(&ada, 1, wait);
    sends(&ada, of_bruno, of_ada, &bruno, "from Ada after the restart");
    sends(
        &bruno,
        of_ada,
        of_bruno,
        &ada,
        "from Bruno after the restart",
    );
}
