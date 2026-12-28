// SPDX-License-Identifier: AGPL-3.0-only
//! The real chat backend, on the account library.
//!
//! Without a node: the runtime starts with no account, refuses a start it has
//! no account for, and its drop returns once its thread has ended.
//!
//! With a node (`#[ignore]`, run with `--ignored`): one account is made by the
//! real first-run backend and its first send is lost; after a restart it opens
//! as not finished, is sent again, handed to the chat runtime by "Open Pigeon
//! Swarm", and opened there; the shell reads its own name back. Two and three
//! accounts add each other by card, by name and by full username, and compare
//! their safety numbers through the account library. An account that wrote a
//! message is closed, opened again by its password, given its node after the
//! unlock, and reads the message back. Then a second device of that account,
//! restored from its seed, removes it: the next unlock opens it for reading
//! only, with no node, and it still reads the message. An account is restored
//! in a new folder by the first run itself, and receives a message there. A
//! name given to the own device outlives a restart until it is removed. A
//! message written with no node goes out after the next start, and one that
//! arrived long ago is not told as lost. The number of new messages of a chat
//! outlives a restart. A message that waited in the app when it closed is in the
//! profile and is sent by a press only. The address of the node comes from the file named by
//! `PIGEON_CLIENT_NODE_FILE` (a test input, not a setting of the client).
//!
//! The log tests at the end send real messages through the node and read what
//! the client logged: the log of the client holds no message text, no name, no
//! card text (nothing that starts with `PIGEON://CARD/`) and no key, and no run
//! of 64 or more hex digits, the shape of a key. They install the global
//! subscriber, so each runs in a process of its own (nextest starts one per
//! test); `cargo test` in one process is not supported for them.
//!
//! The node of the tests with a node is started by `e2e/harness/sdk_flow.sh
//! --client` (flow F34), which gives it the busy request rate and room for the
//! accounts of every test that shares it. To run one test by hand, start a node
//! as that script does. The tests of a node closed to new accounts and of a
//! node with no room for one start that node themselves, from the program that
//! `PIGEON_NODE_BIN` names; the script sets it. On macOS they stop before the account is made: its
//! profile would put an item in the login keychain.
//!
//! The tests that open a profile fail with the `TargetRefused` state on a
//! target the platform gate does not admit.

use std::error::Error;
use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use pigeon_client::backend::Backends;
use pigeon_client::backend::sdk_first_run::{PROFILE_DATABASE_FILE, stored_node};
use pigeon_client::model::shell::{Outcome, PortAnswer, Shell, ShellEffect, ShellEvent, UserEvent};
use pigeon_client::port::account_at::OwnNodeSays;
use pigeon_client::port::chat::{
    AcceptFault, Accepted, AccountKey, AddAnswer, AddFault, Added, AddedBy, AliasFault, ChatEvent,
    ChatPage, ContactFacts, ContactsPort, DeleteFault, Delivery, Direction, FindFault, Findable,
    Found, HasWritten, HistoryPort, LinkState, ListFault, LocalNameText, MessageText, NodeAnswer,
    NumberFault, PasteFault, PastedCard, RequestDeleteFault, RequestKey, RequestSet, RequestTrust,
    RequestsDeleted, RequestsPort, RowKey, SearchText, SendFault, SendOutcome, SessionPort,
    StartFault, StartReport, StoreFault, StoredPort, StoredRequests, StrangersFault, TalkPort,
    TextsFault, Told, Trust, TypedNumber,
};
use pigeon_client::port::devices::{DeviceState, OwnDevices};
use pigeon_client::port::first_run::{
    AccountNode, AfterPublish, DisplayName, FirstRunBackend, IdOrigin, Lookup, LowerTierChoice,
    NodeAddress, NodeBackend, NodeEntry, NodeRefusal, OpenAppFault, ProfileStart, ProtectRefusal,
    PublishFailure, PublishFault, ReachedNode, RestoreEnd, SendAgainFault, Unfinished,
    UnlockAnswer, UnlockFault, UnlockPolicy, Unlocked,
};
use pigeon_client::port::paper::PaperCopy;
use pigeon_client::port::password::{BrokenRule, ChangeFault, PasswordChanged, PasswordRules as _};
use pigeon_client::port::profile::{BioText, PictureState, ProfileEntry, ProfileFault};
use pigeon_client::port::username::{
    FullNameText, HeldNow, NodeFault, OwnName, Standing, TypedName as TypedUsername, UsernameFault,
    UsernameWrite,
};
use pigeon_client::secret::{ChangeEntry, SecretText};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_platform::key_files::{read_settings_file, update_settings_file};
use pigeon_sdk::handle::{FullHandle, HandleSuffix};
use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::new_device_draft::ProfileEnvironment;
use pigeon_sdk::node_address::{ThirdPartyAddresses, TypedNodes};
use pigeon_sdk::recovery::begin_recovery;
use pigeon_sdk::test_support::JoinedHandle;
use pigeon_sdk::{
    ContactListPageSize, Handle, HandleLimits, InboxOutcome, NetworkId, NetworkNodes, NodeRoles,
    OpenedAccount, OutgoingText, ProfileError, ReceiverId, SourceRead,
};
use pigeon_test_support::files;

#[path = "support/accounts.rs"]
#[expect(dead_code, reason = "this program uses a part of the shared helpers")]
mod accounts;
#[path = "chat_backend/away.rs"]
mod away;
#[path = "chat_backend/contact_devices.rs"]
mod contact_devices;
#[path = "chat_backend/device_names.rs"]
mod device_names;
#[path = "support/directory.rs"]
#[expect(dead_code, reason = "this program uses a part of the shared helpers")]
mod directory;
#[path = "chat_backend/keys_changed.rs"]
mod keys_changed;
#[path = "chat_backend/named.rs"]
mod named;
#[path = "chat_backend/node_account.rs"]
mod node_account;
#[path = "chat_backend/opened_chat.rs"]
mod opened_chat;
// The node helper of `pigeon-libp2p-client`, for a test that needs a node of its
// own.
#[path = "../../../crates/libp2p-client/tests/support/node_process.rs"]
mod node_process;
#[path = "chat_backend/reached.rs"]
mod reached;
use reached::names_until;
#[path = "chat_backend/shown.rs"]
mod shown;
mod support;
#[path = "chat_backend/unanswered.rs"]
mod unanswered;
#[path = "chat_backend/unstored.rs"]
mod unstored;

use accounts::Reached;
use node_process::{MAILBOX_FLAGS, NodeProcess};
use support::log::{HEX_RUN_LIMIT, Installed, Log, install, leaks};
use support::relay::Relay;
use support::switch::Switch;
use support::{
    PASSWORD, Running, add_by_card, block_on, block_on_for, card_of, create, environment, folder,
    fresh_username, node_address, open_and_name, opened, opened_with_seed, start, use_node,
    wait_for_message, wait_for_requests,
};

/// Drops `backends` and gives how long the drop took.
fn timed_drop(backends: Running) -> Duration {
    let begun = Instant::now();
    drop(backends);
    begun.elapsed()
}

#[test]
fn a_start_with_no_account_handed_over_is_not_open() {
    let dir = folder();
    let backends = start(dir.path());
    assert_eq!(block_on(backends.chat.start()), Err(StartFault::NotOpen));
    assert_eq!(
        block_on(backends.chat.contacts(None, 0)),
        Err(ListFault::Closed)
    );
    assert!(timed_drop(backends) < Duration::from_secs(10));
}

#[test]
fn open_app_with_no_open_account_hands_nothing_over() {
    let dir = folder();
    let backends = start(dir.path());
    assert_eq!(
        block_on(backends.first_run.open_app()),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(block_on(backends.chat.start()), Err(StartFault::NotOpen));
    drop(backends);
}

#[test]
fn a_new_password_below_the_floor_is_named_before_a_change_is_asked() {
    let dir = folder();
    let backends = start(dir.path());
    let rule_of = |new: &str| {
        let new = SecretText::from_field(new.to_owned());
        backends.chat.broken_rule(&new)
    };
    assert_eq!(rule_of("fourteen chars"), Some(BrokenRule::TooShort));
    assert_eq!(rule_of(PASSWORD), None);
    drop(backends);
}

/// How many entries `dir` holds.
fn entry_count(dir: &Path) -> usize {
    files::read_dir(dir).map_or(usize::MAX, Iterator::count)
}

#[test]
fn starting_and_dropping_the_backends_touches_no_file() {
    let dir = folder();
    drop(start(dir.path()));
    // The one file is the lock of the start, made before the backends.
    assert!(dir.path().join("client.lock").exists());
    assert_eq!(entry_count(dir.path()), 1);
}

/// Checks that the runtime opened the account with the username `own`: `name`,
/// found by name and confirmed by the node, as its page reads it too.
fn assert_username_confirmed(backends: &Backends, own: Option<&OwnName>, name: &str) {
    let read = block_on(backends.chat.own_username());
    assert_eq!(read.as_ref().map(Option::as_ref), Ok(own));
    let Some(own) = own else {
        panic!("no published username");
    };
    assert_eq!(own.name, name);
    assert_eq!(own.findable, Findable::ByName);
    assert_eq!(own.standing, Standing::Confirmed);
    // The full username is the text of the library: the name, `#`, and the
    // second part.
    let full = own.full.as_ref().map(FullNameText::text);
    assert!(
        full.is_some_and(|full| full.starts_with(&format!("{name}#"))),
        "{full:?}"
    );
    // The library compares a typed text: other letter case and wide letters
    // name the same username.
    let wide = |letter| char::from_u32(u32::from(letter) + 0xfee0).unwrap_or(letter);
    for (typed, named) in [
        (name.to_uppercase(), true),
        (name.chars().map(wide).collect(), true),
        (format!("{name}x"), false),
    ] {
        assert_eq!(own.is_named_by(&TypedUsername::new(typed)), named);
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_first_send_lost_before_a_restart_is_sent_again_and_the_app_opens_the_account_on_the_node() {
    let node = node_address();
    let dir = folder();
    let username = fresh_username();

    // The node is reached through a relay that carries the connection that asks
    // for its id and the one that proves it, and none after them: the records
    // are signed and kept, and their send is lost.
    let relay = Relay::to(&node, 2);
    let first = start(dir.path());
    let kept = create(&first, relay.address());
    let lost = block_on(first.first_run.publish(&kept));
    let not_confirmed = Unfinished::NotConfirmed { node: kept.clone() };
    assert_eq!(
        lost,
        Err(PublishFailure {
            fault: PublishFault::Unreachable,
            left: AfterPublish::Unfinished(not_confirmed.clone()),
        })
    );
    drop(first);
    assert_lock_free(dir.path());

    // The restart: the password finds the account not finished, names its node
    // and opens nothing. Without the relay the kept address reaches no node.
    drop(relay);
    let backends = start(dir.path());
    let password = SecretText::from_field(PASSWORD.to_owned());
    match block_on(backends.first_run.unlock(password, UnlockPolicy::Checked)) {
        Ok(UnlockAnswer::Unfinished { found, .. }) => assert_eq!(found, not_confirmed),
        other => panic!("not an unfinished account: {other:?}"),
    }
    assert_eq!(
        block_on(backends.first_run.open_app()),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(
        block_on(backends.first_run.send_again(&kept)),
        Err(SendAgainFault::NotConfirmed(PublishFault::Unreachable))
    );
    // Another address of the same node takes the kept records.
    let node = use_node(&backends.first_run, &node);
    let sent = block_on(backends.first_run.send_again(&node));
    assert!(sent.is_ok(), "{sent:?}");
    open_and_name(&backends.first_run, "Sam Rivera", &username);

    // "Open Pigeon Swarm": the account goes over; the first run holds none after it.
    assert_eq!(block_on(backends.first_run.open_app()), Ok(()));
    assert_eq!(
        block_on(backends.first_run.open_app()),
        Err(OpenAppFault::NotOpen)
    );

    // The shell opens it: re-check, rotations, inbox, the own person, the contacts.
    let report = match block_on(backends.chat.start()) {
        Ok(report) => report,
        Err(fault) => panic!("the chat runtime did not open the account: {fault:?}"),
    };
    let name = report.me.name.as_ref().map(|name| name.text().to_owned());
    assert_eq!(name.as_deref(), Some("Sam Rivera"));
    assert_username_confirmed(&backends, report.me.username.as_ref(), &username);
    assert_eq!(report.contacts.rows.len(), 0);
    assert_eq!(report.contacts.unreadable, 0);
    // The devices of a new account: this device is the one active key, and its
    // fingerprint is four groups of four symbols apart by a dash.
    let OwnDevices {
        rows: devices,
        waits,
    } = block_on(backends.chat.own_devices()).expect("the devices are read");
    // No device was removed, so no removal waits.
    assert_eq!(waits, []);
    assert_eq!(devices.len(), 1);
    assert!(devices[0].this_device);
    assert_eq!(devices[0].state, DeviceState::Active);
    let groups: Vec<&str> = devices[0].fingerprint.text().split('-').collect();
    assert_eq!(groups.len(), 4, "{groups:?}");
    assert!(groups.iter().all(|group| group.len() == 4), "{groups:?}");
    // A second start keeps the inbox it has.
    assert!(block_on(backends.chat.start()).is_ok());
    assert_eq!(
        block_on(backends.chat.contacts(None, 0)).map(|page| page.rows.len()),
        Ok(0)
    );

    // The inbox loop runs: for several receive windows the runtime names the
    // own node once, tells once that it has the account and once that the devices
    // of the contacts are to be listed, reports no outage and does not end.
    let (mut own_node, mut told, mut device_wakes) = (Vec::new(), Vec::new(), 0);
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match block_on_for(backends.chat.next_event(), left) {
            None => break,
            Some(Some(ChatEvent::Link(LinkState::Connected))) => {}
            Some(Some(ChatEvent::OwnNode { node, answer, .. })) => {
                own_node.push((node, answer));
            }
            Some(Some(ChatEvent::AccountAtOwnNode { node, says })) => told.push((node, says)),
            Some(Some(ChatEvent::ContactDevicesChanged)) => device_wakes += 1,
            Some(event) => panic!("the inbox loop reported {event:?}"),
        }
    }
    assert_eq!(own_node, [(node.clone(), NodeAnswer::Itself)]);
    assert_eq!(told, [(node, OwnNodeSays::Held)]);
    assert_eq!(device_wakes, 1);

    // The quit: the drop stops the inbox loop and the tick and closes the
    // account, which ends the re-check, before it returns.
    drop(backends);
    assert_lock_free(dir.path());
}

/// The trust the contact list of `backends` shows for `account`.
fn listed_trust(backends: &Backends, account: AccountKey) -> Option<Trust> {
    let page = block_on(backends.chat.contacts(None, 0)).ok()?;
    page.rows
        .iter()
        .find(|row| row.account == account)
        .map(|row| row.trust)
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn two_people_add_each_other_by_card_and_the_library_compares_their_number() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");

    // Each copies the own card and the other pastes it: nothing is verified.
    let ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let bruno_at_ada = add_by_card(&ada, &card_of(&bruno));
    assert_eq!(ada_at_bruno.contact.trust, Trust::NotVerified);
    assert_eq!(bruno_at_ada.contact.trust, Trust::NotVerified);
    assert_eq!(ada_at_bruno.username, None);
    // The answer waits for no profile, so it names nobody; the list does then.
    let name_of = |backends: &Backends, added: &Added| {
        assert!(!added.contact.name.is_named());
        listed_name(backends, added.contact.account)
    };
    assert_eq!(
        name_of(&bruno, &ada_at_bruno).as_deref(),
        Some("Ada Lovelace")
    );
    assert_eq!(name_of(&ada, &bruno_at_ada).as_deref(), Some("Bruno Diaz"));

    // Both see the same number, and the details compute it again.
    assert_eq!(ada_at_bruno.number, bruno_at_ada.number);
    let ada_key = ada_at_bruno.contact.account;
    // Ada's own account, which colours her own avatar and name, is
    // the account Bruno holds: both devices compute the same colour for her.
    assert_eq!(
        block_on(ada.chat.start()).map(|report| report.me.account),
        Ok(ada_key)
    );
    assert_eq!(
        block_on(bruno.chat.safety_number(ada_key)),
        Ok(ada_at_bruno.number.clone())
    );

    // A wrong number changes nothing.
    let wrong = TypedNumber::new("1".repeat(60));
    assert_eq!(
        block_on(bruno.chat.verify(ada_key, &wrong)),
        Err(NumberFault::Mismatch)
    );
    assert_eq!(listed_trust(&bruno, ada_key), Some(Trust::NotVerified));

    // The right number, typed in its groups, is recorded by the library.
    let right = TypedNumber::new(ada_at_bruno.number.groups().join(" "));
    assert_eq!(
        block_on(bruno.chat.verify(ada_key, &right)),
        Ok(Trust::Verified)
    );
    assert_eq!(listed_trust(&bruno, ada_key), Some(Trust::Verified));
    // The other side is not verified by it.
    let bruno_key = bruno_at_ada.contact.account;
    assert_eq!(listed_trust(&ada, bruno_key), Some(Trust::NotVerified));

    // Adding a card again keeps the trust the library stores.
    let again = add_by_card(&bruno, &card_of(&ada));
    assert_eq!(again.contact.trust, Trust::Verified);
}

/// The full username of the account `account`, which published `name`: the
/// name and the suffix the library writes for the account.
fn full_username(account: AccountKey, name: &str) -> String {
    let any = format!("{name}#0000-0000-0000-0000");
    let name = match FullHandle::parse(&any) {
        Ok(full) => full.into_parts().0,
        Err(error) => panic!("no username: {error:?}"),
    };
    let Some((suffix, _)) = account.bytes().split_first_chunk() else {
        panic!("an account is shorter than a suffix");
    };
    FullHandle::new(name, HandleSuffix::from_bytes(*suffix)).to_string()
}

/// The accounts `backends` finds for `text`.
fn search(backends: &Backends, text: &str) -> Vec<Found> {
    match block_on(backends.chat.search(&SearchText::new(text.to_owned()))) {
        Ok(found) => found,
        Err(fault) => panic!("the search failed: {fault:?}"),
    }
}

/// `backends` finds exactly `account` by the full username `full` and adds it.
fn add_by_full_username(
    backends: &Backends,
    full: &str,
    account: AccountKey,
) -> Result<Added, AddFault> {
    let found = search(backends, full);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].account, account);
    match block_on(backends.chat.add_found(account))? {
        AddAnswer::Added(added) => Ok(added),
        AddAnswer::Kept(contact) => panic!("the add did not end: {contact:?}"),
    }
}

/// Unlocks the account in the folder of `backends` with its password, and hands
/// it to the app on the node it keeps, which must be `node`.
fn unlocked_on(backends: &Backends, node: &str) {
    unlocked_with(backends, node, PASSWORD);
}

/// As [`unlocked_on`], with the password `password`.
fn unlocked_with(backends: &Backends, node: &str, password: &str) {
    let password = SecretText::from_field(password.to_owned());
    let kept = match block_on(backends.first_run.unlock(password, UnlockPolicy::Checked)) {
        Ok(UnlockAnswer::Opened(Unlocked {
            node: AccountNode::Kept(kept),
            ..
        })) => kept,
        other => panic!("not an open account with a node: {other:?}"),
    };
    assert_eq!(kept.address().text(), node);
    assert_eq!(
        block_on(backends.first_run.open_unlocked(kept.address())),
        Ok(())
    );
}

/// The address of the node the open account of `backends` keeps.
fn node_kept(backends: &Backends) -> Option<String> {
    match block_on(backends.chat.kept_node()) {
        Ok(node) => node.map(|node| node.address().text().to_owned()),
        Err(refusal) => panic!("the node of the account was not read: {refusal:?}"),
    }
}

/// Unlocks the account of `backends` as [`unlocked_on`], and opens the chats:
/// what the shell shows then.
fn opened_on(backends: &Backends, node: &str) -> StartReport {
    unlocked_on(backends, node);
    match block_on(backends.chat.start()) {
        Ok(report) => report,
        Err(fault) => panic!("the account did not open again: {fault:?}"),
    }
}

/// Locks the account of `backends` and opens it again on `node`, the one it
/// keeps, so nothing of its first session is left: what the shell shows then.
fn locked_and_opened_again(backends: &Backends, node: &str) -> StartReport {
    block_on(backends.chat.lock());
    let _ = block_on(backends.first_run.profile_start());
    opened_on(backends, node)
}

/// Checks what `ada`, of the account and the full username given, sees when she
/// adds `cy`, whose signed name draws nothing, by the full username of
/// `cy_name`; the card of the add.
fn cy_is_added_by_full_username(
    ada: &Backends,
    (ada_key, ada_full): (AccountKey, &str),
    cy: &Backends,
    (cy_key, cy_name): (AccountKey, &str),
    node: &str,
) -> Added {
    // As a person pastes it: with the space and the line end around it.
    let cy_full = full_username(cy_key, cy_name);
    let added = match add_by_full_username(ada, &format!(" {cy_full}\r\n"), cy_key) {
        Ok(added) => added,
        Err(fault) => panic!("the holder of the full username was not added: {fault:?}"),
    };
    assert_eq!(added.contact.account, cy_key);
    assert_eq!(
        added.username.as_ref().map(|name| name.text().to_owned()),
        Some(cy_name.to_owned())
    );
    assert_eq!(added.contact.trust, Trust::NotVerified);
    let expected = [(cy_key, BY_USERNAME, Trust::NotVerified)];
    assert_eq!(added.contact.facts, BY_USERNAME);
    assert_eq!(listed(ada), expected);
    assert_eq!(listed_name(ada, cy_key).as_deref(), Some(cy_name));

    // In a new session the row still shows the username, which only the
    // library kept.
    let report = locked_and_opened_again(ada, node);
    let rows: Vec<_> = report
        .contacts
        .rows
        .iter()
        .map(|row| (row.account, row.name.text().to_owned()))
        .collect();
    assert_eq!(rows, [(cy_key, cy_name.to_owned())]);

    // Cy, a contact already, is added again as one row: by a pasted card, whose
    // answer names Cy as the list does, and by the full username.
    let by_card = add_by_card(ada, &card_of(cy));
    assert_eq!(by_card.contact.name.text(), cy_name);
    assert_eq!(listed_name(ada, cy_key).as_deref(), Some(cy_name));
    // The way it was added first stays.
    assert_eq!(by_card.contact.facts, BY_USERNAME);
    let again = add_by_full_username(ada, &cy_full.to_lowercase(), cy_key);
    assert_eq!(again.map(|added| added.number), Ok(added.number.clone()));
    assert_eq!(listed(ada), expected);

    // The name of Cy with the part of another account is nobody, and the own
    // full username is the own account, which is no contact.
    let Some((_, ada_part)) = ada_full.split_once('#') else {
        panic!("no full username");
    };
    assert_eq!(search(ada, &format!("{cy_name}#{ada_part}")), []);
    let own = add_by_full_username(ada, ada_full, ada_key);
    assert_eq!(own.err(), Some(AddFault::OwnAccount));
    assert_eq!(listed(ada), expected);
    added
}

/// The own account of `backends`. It asks the library several times, and each
/// question can wait for a read of the inbox to end: a test keeps the answer.
fn own_account(backends: &Backends) -> AccountKey {
    match block_on(backends.chat.start()) {
        Ok(report) => report.me.account,
        Err(fault) => panic!("the own account was not read: {fault:?}"),
    }
}

/// The refusals that one person can get alone are in
/// `each_refusal_of_a_card_a_search_and_a_profile_is_typed_and_a_damaged_store_is_a_store_fault`.
#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_person_found_by_name_or_by_full_username_is_added_and_every_refusal_is_typed() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    // A signed name that draws nothing is no name: Cy is known by the username.
    let (_dir_c, cy, cy_name) = opened(&node, "\u{200b}");

    // The spaces around a username are not part of it.
    let found = search(&cy, &format!("  {ada_name}\n"));
    let one = found
        .iter()
        .find(|entry| entry.username.text() == ada_name)
        .unwrap_or_else(|| panic!("the search did not find the name: {found:?}"));
    let added = match block_on(cy.chat.add_found(one.account)) {
        Ok(AddAnswer::Added(added)) => added,
        other => panic!("the result was not added: {other:?}"),
    };
    assert_eq!(added.contact.account, one.account);
    assert_eq!(
        added.username.as_ref().map(|name| name.text().to_owned()),
        Some(ada_name.clone())
    );
    assert_eq!(added.contact.trust, Trust::NotVerified);
    assert_eq!(added.number.groups().len(), 12);
    assert_eq!(listed_trust(&cy, one.account), Some(Trust::NotVerified));

    // The account number of the result and of the contact is the end of the
    // full username, which Ada reads in her own app.
    let ada_full = full_username(one.account, &ada_name);
    let symbols = |text: &str| text.replace(['-', ' '], "");
    let (_, end) = ada_full.split_once('#').expect("a full username");
    assert_eq!(symbols(one.number.text()), symbols(end));
    assert_eq!(added.contact.number, one.number);

    // Ada adds Cy by the full username, and computes the same number.
    let cy_key = own_account(&cy);
    let cy_at_ada = cy_is_added_by_full_username(
        &ada,
        (one.account, &ada_full),
        &cy,
        (cy_key, &cy_name),
        &node,
    );
    assert_eq!(cy_at_ada.number, added.number);

    // The last search of Ada found another account.
    assert_eq!(
        block_on(ada.chat.add_found(cy_key)).err(),
        Some(AddFault::Gone)
    );
}

/// Checks the type of each refusal of a card and of a search that `ada`, whose
/// username is `ada_name` and who holds nobody, can get alone.
fn a_card_or_a_search_is_refused_with_its_type(ada: &Backends, ada_name: &str) {
    // A card whose node is at an address that is not public, and is not the node
    // Ada typed: the app refuses to dial it, says so, and holds nobody.
    let fault = add_by_card_fault(ada, CARD);
    assert_eq!(fault, AddFault::AddressNotPublic);
    assert_eq!(listed(ada), []);

    let ada_full = full_username(own_account(ada), ada_name);
    let padded = format!("a{ada_full}{}", " ".repeat(128));
    let misnamed = ada_full.replacen(ada_name, "Not A Name", 1);
    for (bad, fault) in [
        ("Not A Name".to_owned(), FindFault::Format),
        (padded, FindFault::Format),
        (misnamed, FindFault::Format),
        (format!("{ada_name}#abcd"), FindFault::Suffix),
        (format!("{ada_full}#"), FindFault::Suffix),
    ] {
        let refused = block_on(ada.chat.search(&SearchText::new(bad.clone())));
        assert_eq!(refused, Err(fault), "{bad:?}");
    }
    let not_card = PastedCard::new("hello".to_owned());
    assert_eq!(
        block_on(ada.chat.read_card(&not_card)),
        Err(PasteFault::NotACard)
    );
    let own = add_by_card_fault(ada, &card_of(ada));
    assert_eq!(own, AddFault::OwnAccount);
}

/// `backends` reads the pasted `card` and its add is refused; the fault.
fn add_by_card_fault(backends: &Backends, card: &str) -> AddFault {
    let read = match block_on(backends.chat.read_card(&PastedCard::new(card.to_owned()))) {
        Ok(read) => read,
        Err(fault) => panic!("the card was not read: {fault:?}"),
    };
    match block_on(backends.chat.add_card(read.account)) {
        Ok(added) => panic!("the add was not refused: {added:?}"),
        Err(fault) => fault,
    }
}

/// What the contact list of `backends` says about how `account` came to be a
/// contact and whether it has written.
fn listed_facts(backends: &Backends, account: AccountKey) -> Option<ContactFacts> {
    let page = block_on(backends.chat.contacts(None, 0)).ok()?;
    page.rows
        .iter()
        .find(|row| row.account == account)
        .map(|row| row.facts)
}

/// The facts of a contact added as `added_by` that `has_written`.
const fn facts(added_by: AddedBy, has_written: HasWritten) -> ContactFacts {
    ContactFacts {
        added_by,
        has_written,
    }
}

/// The facts of a contact added by card, no message of which is stored.
const BY_CARD: ContactFacts = facts(AddedBy::Card, HasWritten::NoneStored);

/// The facts of a contact added by username, no message of which is stored.
const BY_USERNAME: ContactFacts = facts(AddedBy::Username, HasWritten::NoneStored);

/// The rows the contact list of `backends` shows, in its order: each account
/// with what is kept of how it was added, and its trust.
fn listed(backends: &Backends) -> Vec<(AccountKey, ContactFacts, Trust)> {
    match block_on(backends.chat.contacts(None, 0)) {
        Ok(page) => page
            .rows
            .iter()
            .map(|row| (row.account, row.facts, row.trust))
            .collect(),
        Err(fault) => panic!("the contact list was not read: {fault:?}"),
    }
}

/// The name the contact list of `backends` shows for `account`.
fn listed_name(backends: &Backends, account: AccountKey) -> Option<String> {
    let page = block_on(backends.chat.contacts(None, 0)).ok()?;
    page.rows
        .iter()
        .find(|row| row.account == account)
        .map(|row| row.name.text().to_owned())
}

/// `backends` searches `name` and adds the account found under it; its key.
fn add_by_name(backends: &Backends, name: &str) -> AccountKey {
    let found = match block_on(backends.chat.search(&SearchText::new(name.to_owned()))) {
        Ok(found) => found,
        Err(fault) => panic!("the search failed: {fault:?}"),
    };
    let one = found
        .iter()
        .find(|entry| entry.username.text() == name)
        .unwrap_or_else(|| panic!("the search did not find the name: {found:?}"));
    match block_on(backends.chat.add_found(one.account)) {
        Ok(AddAnswer::Added(added)) => added.contact.account,
        other => panic!("the result was not added: {other:?}"),
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_list_holds_the_stored_contacts_once_each_with_how_they_were_added_and_their_name() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, bruno_name) = opened(&node, "Bruno Diaz");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");

    assert_eq!(listed(&ada), []);
    // Cy by the card he issued: confirmed, and a message can go to him.
    let cy_key = add_by_card(&ada, &card_of(&cy)).contact.account;
    // Bruno by name.
    let bruno_key = add_by_name(&ada, &bruno_name);
    let mut rows = listed(&ada);
    rows.sort_by_key(|row| row.0.bytes().to_owned());
    let mut expected = [
        (cy_key, BY_CARD, Trust::NotVerified),
        (bruno_key, BY_USERNAME, Trust::NotVerified),
    ];
    expected.sort_by_key(|row| row.0.bytes().to_owned());
    assert_eq!(rows, expected);
    // The row shows the username Ada found him by until his profile was read,
    // and never his account number.
    let before = names_until(&ada, bruno_key, "Bruno Diaz");
    assert!(before.iter().all(|name| *name == bruno_name), "{before:?}");
    assert_eq!(listed_name(&ada, cy_key).as_deref(), Some("Cy Young"));
    // Cy's card again: still one row for him.
    let _again = add_by_card(&ada, &card_of(&cy));
    assert_eq!(listed(&ada).len(), 2);
    drop(bruno);
}

/// What the contact list of `backends` shows for `account`: the name, and the
/// name the contact chose when the user gave it another.
fn listed_names(backends: &Backends, account: AccountKey) -> Option<(String, Option<String>)> {
    let page = block_on(backends.chat.contacts(None, 0)).ok()?;
    page.rows
        .iter()
        .find(|row| row.account == account)
        .map(|row| {
            (
                row.name.text().to_owned(),
                row.chosen.as_ref().map(|chosen| chosen.text().to_owned()),
            )
        })
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_contact_is_aliased_for_this_device_only_and_the_name_is_removed_again() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");
    let cy_key = add_by_card(&ada, &card_of(&cy)).contact.account;
    assert_eq!(
        listed_names(&ada, cy_key),
        Some(("Cy Young".to_owned(), None))
    );

    let name = LocalNameText::new("Mum".to_owned());
    assert_eq!(block_on(ada.chat.set_alias(cy_key, &name)), Ok(()));
    assert_eq!(
        listed_names(&ada, cy_key),
        Some(("Mum".to_owned(), Some("Cy Young".to_owned())))
    );
    // A text that draws nothing is refused and the name stays.
    let blank = LocalNameText::new("\u{200b}".to_owned());
    assert_eq!(
        block_on(ada.chat.set_alias(cy_key, &blank)),
        Err(AliasFault::Empty)
    );
    assert_eq!(
        listed_names(&ada, cy_key),
        Some(("Mum".to_owned(), Some("Cy Young".to_owned())))
    );

    assert_eq!(block_on(ada.chat.clear_alias(cy_key)), Ok(()));
    assert_eq!(
        listed_names(&ada, cy_key),
        Some(("Cy Young".to_owned(), None))
    );
    // Removing a name that is not there changes nothing.
    assert_eq!(block_on(ada.chat.clear_alias(cy_key)), Ok(()));
    drop(cy);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_card_of_a_contact_added_again_shows_the_name_the_list_shows() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");
    let card = card_of(&cy);
    let cy_key = add_by_card(&ada, &card).contact.account;
    let name = LocalNameText::new("Mum".to_owned());
    assert_eq!(block_on(ada.chat.set_alias(cy_key, &name)), Ok(()));
    let (_, chose) = listed_names(&ada, cy_key).expect("the contact is listed");

    // The same contact added again: the card names it as the list does, and
    // keeps the name it chose beside it.
    let again = add_by_card(&ada, &card).contact;
    assert_eq!(again.name.text(), "Mum");
    assert_eq!(
        again.chosen.as_ref().map(|name| name.text().to_owned()),
        chose
    );

    assert_eq!(block_on(ada.chat.clear_alias(cy_key)), Ok(()));
    let cleared = add_by_card(&ada, &card).contact;
    assert_eq!(cleared.chosen, None);
    assert_eq!(
        Some((cleared.name.text().to_owned(), None)),
        listed_names(&ada, cy_key)
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_deleted_contact_is_gone_from_the_list_and_its_name_goes_with_it() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    let cy_key = add_by_card(&ada, &card_of(&cy)).contact.account;
    let name = LocalNameText::new("Mum".to_owned());
    assert_eq!(block_on(ada.chat.set_alias(cy_key, &name)), Ok(()));

    // Written to one after the other: the newest chat is on top, under the
    // name the user gave.
    assert_eq!(chats(&ada), []);
    write(&ada, bruno_key, "to Bruno");
    write(&ada, cy_key, "to Cy");
    assert_eq!(
        chats(&ada),
        [
            own_chat(cy_key, "Mum", "to Cy"),
            own_chat(bruno_key, "Bruno Diaz", "to Bruno"),
        ]
    );

    assert_eq!(block_on(ada.chat.delete_contact(cy_key)), Ok(()));
    assert_eq!(listed_names(&ada, cy_key), None);
    assert_eq!(
        listed_names(&ada, bruno_key),
        Some(("Bruno Diaz".to_owned(), None))
    );
    // Nothing is left to delete or to name.
    assert_eq!(
        block_on(ada.chat.delete_contact(cy_key)),
        Err(DeleteFault::NotAContact)
    );
    assert_eq!(
        block_on(ada.chat.set_alias(cy_key, &name)),
        Err(AliasFault::NotAContact)
    );
    assert_eq!(
        block_on(ada.chat.clear_alias(cy_key)),
        Err(AliasFault::NotAContact)
    );
    // The chat went with the contact, and the other one stays.
    assert_eq!(chats(&ada), [own_chat(bruno_key, "Bruno Diaz", "to Bruno")]);
    // Added again, the contact has no name of the user's own.
    let again = add_by_card(&ada, &card_of(&cy)).contact.account;
    assert_eq!(
        listed_names(&ada, again),
        Some(("Cy Young".to_owned(), None))
    );
}

/// One chat of a list: the contact, the name shown, who wrote the newest
/// message, its text, and where it is.
type Chat = (AccountKey, String, Direction, String, Option<Delivery>);

/// The chats of `page`, top first.
fn chats_in(page: &ChatPage) -> Vec<Chat> {
    page.rows
        .iter()
        .map(|row| {
            (
                row.contact.account,
                row.contact.name.text().to_owned(),
                row.last.direction,
                row.last.preview.as_text().to_owned(),
                row.last.delivery,
            )
        })
        .collect()
}

/// The chats `backends` lists, top first.
fn chats(backends: &Backends) -> Vec<Chat> {
    match block_on(backends.chat.chats(None, 0)) {
        Ok(page) => chats_in(&page),
        Err(fault) => panic!("the chats were not read: {fault:?}"),
    }
}

/// The chat with `account`, shown as `name`, whose newest message is the own
/// `text`, taken by the node.
fn own_chat(account: AccountKey, name: &str, text: &str) -> Chat {
    (
        account,
        name.to_owned(),
        Direction::Sent,
        text.to_owned(),
        Some(Delivery::Sent),
    )
}

/// `from` sends `text` to `to`: the text is stored, and then sent.
fn send(from: &Backends, to: AccountKey, text: &str) -> Result<SendOutcome, SendFault> {
    let typed = MessageText::new(text.to_owned());
    match block_on(from.chat.send(to, typed, None)) {
        Ok(stored) => {
            let sent = block_on(stored.sent)?;
            assert_eq!(sent.row, stored.row, "a message keeps the key of its text");
            Ok(sent)
        }
        Err(StoreFault::Refused(fault)) => Err(fault),
        Err(fault) => panic!("the text was not stored: {fault:?}"),
    }
}

/// `backends` sends `text` to `with`.
fn write(backends: &Backends, with: AccountKey, text: &str) {
    if let Err(fault) = send(backends, with, text) {
        panic!("the message was not sent: {fault:?}");
    }
}

/// The texts of the newest page of the conversation of `backends` with
/// `with`, oldest first, each with who wrote it.
fn history(backends: &Backends, with: AccountKey) -> Vec<(Direction, String)> {
    match block_on(backends.chat.page(with, None)) {
        Ok(slice) => slice
            .lines
            .iter()
            .map(|line| (line.direction, line.text.as_text().to_owned()))
            .collect(),
        Err(fault) => panic!("the history was not read: {fault:?}"),
    }
}

/// The state of the message `sent` stored, from the page of its answer.
fn state_of(sent: &SendOutcome) -> Option<Delivery> {
    let line = sent.slice.lines.iter().find(|line| line.row == sent.row)?;
    line.delivery.map(|told| told.state)
}

/// The key and the state of each own message on the newest page of the
/// conversation of `backends` with `with`, oldest first.
fn own_states(backends: &Backends, with: AccountKey) -> Vec<(RowKey, Option<Delivery>)> {
    match block_on(backends.chat.page(with, None)) {
        Ok(slice) => slice
            .lines
            .iter()
            .filter(|line| line.direction == Direction::Sent)
            .map(|line| (line.row, line.delivery.map(|told| told.state)))
            .collect(),
        Err(fault) => panic!("the history was not read: {fault:?}"),
    }
}

/// Where the message `row` to `with` is now.
fn told_of(backends: &Backends, with: AccountKey, row: RowKey) -> Told {
    match block_on(backends.chat.delivery(with, vec![row]))[..] {
        [(answered, told)] if answered == row => told,
        ref other => panic!("not one answer for one message: {other:?}"),
    }
}

/// Waits until no copy of the message `row` to `with` can change any more:
/// the tick read it again after the contact confirmed it.
fn settled(backends: &Backends, with: AccountKey, row: RowKey) -> Told {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let told = told_of(backends, with, row);
        if !told.open {
            return told;
        }
        assert!(Instant::now() < deadline, "still open: {told:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_contact_held_by_name_is_written_to_at_the_target_the_library_makes_of_it() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");

    // Bruno holds Ada by name: no card names a node of hers, so the message goes
    // through her introduction queue, never to a mailbox node nobody named.
    let ada_key = add_by_name(&bruno, &ada_name);
    names_until(&bruno, ada_key, "Ada Lovelace");
    assert_eq!(listed_facts(&bruno, ada_key), Some(BY_USERNAME));
    let sent = match send(&bruno, ada_key, "before the card") {
        Ok(sent) => sent,
        Err(fault) => panic!("the message to a contact held by name was not sent: {fault:?}"),
    };
    assert!(
        matches!(state_of(&sent), Some(Delivery::Sent | Delivery::Waiting)),
        "{sent:?}"
    );
    assert_eq!(
        history(&bruno, ada_key),
        [(Direction::Sent, "before the card".to_owned())]
    );
    // The page read again and the call for one message name the same message.
    let states = own_states(&bruno, ada_key);
    assert!(
        matches!(states[..], [(row, Some(Delivery::Sent | Delivery::Waiting))] if row == sent.row),
        "{states:?}"
    );
    // A request that nobody answered yet can still change.
    assert!(told_of(&bruno, ada_key, sent.row).open);
    // Its chat has the name Ada chose, as the list has.
    let state = state_of(&sent);
    let (_, name, direction, text, _) = own_chat(ada_key, "Ada Lovelace", "before the card");
    assert_eq!(chats(&bruno), [(ada_key, name, direction, text, state)]);
    // With its history deleted the contact has no chat and stays a contact.
    assert_eq!(block_on(bruno.chat.delete_history(ada_key)), Ok(()));
    assert_eq!(chats(&bruno), []);
    assert_eq!(listed_facts(&bruno, ada_key), Some(BY_USERNAME));
    drop(ada);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_card_contact_keeps_its_chip_after_a_reopen() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, bruno_name) = opened(&node, "Bruno Diaz");
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    assert_eq!(listed_facts(&ada, bruno_key), Some(BY_CARD));
    locked_and_opened_again(&ada, &node);
    assert_eq!(listed_facts(&ada, bruno_key), Some(BY_CARD));
    // Nor does a later add by username change it.
    assert_eq!(add_by_name(&ada, &bruno_name), bruno_key);
    assert_eq!(listed_facts(&ada, bruno_key), Some(BY_CARD));
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_deleted_history_does_not_bring_back_the_note_after_a_reopen() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let ada_key = add_by_card(&bruno, &card_of(&ada)).contact.account;
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    sends(&bruno, ada_key, "hello, Ada");
    wait_for_message(&ada, bruno_key, Duration::from_secs(90));
    let wrote = Some(facts(AddedBy::Card, HasWritten::Yes));
    assert_eq!(listed_facts(&ada, bruno_key), wrote);
    // The control: Bruno wrote, and no message of Ada is on his device.
    assert_eq!(listed_facts(&bruno, ada_key), Some(BY_CARD));

    assert_eq!(block_on(ada.chat.delete_history(bruno_key)), Ok(()));
    assert_eq!(history(&ada, bruno_key), []);
    assert_eq!(listed_facts(&ada, bruno_key), wrote);
    locked_and_opened_again(&ada, &node);
    assert_eq!(history(&ada, bruno_key), []);
    assert_eq!(listed_facts(&ada, bruno_key), wrote);
}

/// The interval at which the inbox loop asks the node again while the notify
/// stream is down (`FALLBACK_POLL_INTERVAL` of the chat runtime, which is not
/// public). A message that reaches an inbox sooner than this was not found by
/// a poll.
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// The longest the inbox loop takes to listen for a notice again after a command
/// or a message: the rest of the window of one read (`RECEIVE_WINDOW` of the chat
/// runtime, 2 s), the window of the read after it, and a second to spare.
const LISTENS_AGAIN: Duration = Duration::from_secs(5);

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_reaches_the_inbox_on_the_notice_sooner_than_the_fallback_poll_would_find_it() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let ada_key = add_by_card(&bruno, &card_of(&ada)).contact.account;
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;

    // The first message opens the conversation and gives the inbox loop of
    // Bruno time to hold its notify stream.
    let first = send(&ada, bruno_key, "first");
    assert!(first.is_ok(), "{first:?}");
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    std::thread::sleep(LISTENS_AGAIN);

    let second = send(&ada, bruno_key, "second");
    assert!(second.is_ok(), "{second:?}");
    let sent = Instant::now();
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    let elapsed = sent.elapsed();
    assert!(
        elapsed < FALLBACK_POLL_INTERVAL,
        "the message took {elapsed:?}, as long as a poll"
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn two_people_who_hold_each_others_card_write_to_each_other_through_the_node() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");

    // Bruno finds Ada by name first: held with no card she issued.
    let found = match block_on(bruno.chat.search(&SearchText::new(ada_name.clone()))) {
        Ok(found) => found,
        Err(fault) => panic!("the search failed: {fault:?}"),
    };
    let one = found
        .iter()
        .find(|entry| entry.username.text() == ada_name)
        .unwrap_or_else(|| panic!("the search did not find the name: {found:?}"));
    let ada_key = one.account;
    assert!(block_on(bruno.chat.add_found(ada_key)).is_ok());
    assert_eq!(listed_facts(&bruno, ada_key), Some(BY_USERNAME));
    assert_eq!(history(&bruno, ada_key), Vec::<(Direction, String)>::new());

    // They exchange the cards they issued themselves.
    let ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let bruno_at_ada = add_by_card(&ada, &card_of(&bruno));
    assert_eq!(ada_at_bruno.contact.account, ada_key);
    // The way she was added first stays.
    assert_eq!(ada_at_bruno.contact.facts, BY_USERNAME);
    assert_eq!(listed_facts(&bruno, ada_key), Some(BY_USERNAME));
    let bruno_key = bruno_at_ada.contact.account;

    // Ada writes; the node takes it; Bruno's inbox loop stores it.
    let planted = "<b>hi</b> https://planted.example \u{202e}olleh";
    let sent = match send(&ada, bruno_key, planted) {
        Ok(sent) => sent,
        Err(fault) => panic!("Ada's message was not sent: {fault:?}"),
    };
    assert_eq!(state_of(&sent), Some(Delivery::Sent), "{sent:?}");
    assert_eq!(
        history(&ada, bruno_key),
        [(Direction::Sent, planted.to_owned())]
    );
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    assert_eq!(
        history(&bruno, ada_key),
        [(Direction::Received, planted.to_owned())]
    );

    // Bruno answers; Ada receives it.
    let reply = "Hola Ada";
    let answered = send(&bruno, ada_key, reply);
    assert!(answered.is_ok(), "{answered:?}");
    wait_for_message(&ada, bruno_key, Duration::from_secs(90));
    assert_eq!(
        history(&ada, bruno_key),
        [
            (Direction::Sent, planted.to_owned()),
            (Direction::Received, reply.to_owned()),
        ]
    );
    let bruno_diaz = "Bruno Diaz".to_owned();
    assert_eq!(
        chats(&ada),
        [(
            bruno_key,
            bruno_diaz,
            Direction::Received,
            reply.to_owned(),
            None
        )]
    );

    // Bruno's device confirmed the message: its state is final, and stays.
    assert_eq!(settled(&ada, bruno_key, sent.row).state, Delivery::Sent);
    assert_eq!(
        own_states(&ada, bruno_key),
        [(sent.row, Some(Delivery::Sent))]
    );
    // A message this profile does not hold is known to nobody here.
    let foreign = told_of(&bruno, ada_key, sent.row);
    assert_eq!((foreign.state, foreign.open), (Delivery::NotKnown, false));
}

/// The lock of the profile in `dir` is free: the library opens it, and the
/// open is closed again at once. Any refusal fails, not only `AlreadyOpen`:
/// a profile that does not open proves nothing about its lock.
fn assert_lock_free(dir: &Path) {
    let database = dir.join(PROFILE_DATABASE_FILE);
    match OpenedAccount::open_in(&database, PASSWORD.as_bytes(), &environment(), None) {
        Ok(again) => drop(again),
        Err(ProfileError::AlreadyOpen) => panic!("the lock of the profile is still held"),
        Err(refused) => panic!("the profile did not open again: {refused:?}"),
    }
}

/// Reads what the app of a removed device shows of Ada, by the calls it has and
/// with no session with the node: her name, the one contact `with`, the
/// message `planted` she wrote to it, and that no request is stored.
fn reads_with_no_session(backends: &Backends, with: AccountKey, planted: &str) {
    let me = block_on(backends.chat.own_person());
    let name = me.and_then(|me| me.name.map(|name| name.text().to_owned()));
    assert_eq!(name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(
        block_on(backends.chat.stored_requests()),
        StoredRequests::None
    );
    let rows = match block_on(backends.chat.contacts(None, 0)) {
        Ok(page) => page.rows,
        Err(fault) => panic!("the stored contacts were not read: {fault:?}"),
    };
    let listed: Vec<_> = rows.iter().map(|row| row.account).collect();
    assert_eq!(listed, [with]);
    assert_eq!(
        history(backends, with),
        [(Direction::Sent, planted.to_owned())]
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_account_opened_again_by_its_password_opens_on_the_node_it_keeps_and_reads_its_history() {
    let node = node_address();
    let (dir_a, ada, _, seed) = opened_with_seed(&node, "Ada Lovelace");
    the_paper_copy_of_the_seed_is_checked(&ada, &seed);
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let bruno_card = card_of(&bruno);
    let _ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let bruno_key = add_by_card(&ada, &bruno_card).contact.account;
    let planted = "written before the quit";
    let sent = match send(&ada, bruno_key, planted) {
        Ok(sent) => sent,
        Err(fault) => panic!("the message was not sent: {fault:?}"),
    };
    assert_eq!(state_of(&sent), Some(Delivery::Sent), "{sent:?}");
    assert_eq!(
        history(&ada, bruno_key),
        [(Direction::Sent, planted.to_owned())]
    );

    // The quit: the account is closed and its lock is free.
    drop(ada);
    assert_lock_free(dir_a.path());

    // The launch finds the account and asks for its password.
    let again = start(dir_a.path());
    let started = block_on(again.first_run.profile_start());
    assert!(
        matches!(started, ProfileStart::ProfileExists { tier: Some(_) }),
        "{started:?}"
    );
    // A wrong password opens nothing, and nothing goes to the app.
    let wrong = format!("{PASSWORD} but not quite");
    let refused = block_on(
        again
            .first_run
            .unlock(SecretText::from_field(wrong), UnlockPolicy::Checked),
    );
    assert!(refused.is_err(), "a wrong password opened the account");
    let own_node = stored_node(&node).expect("the address of a node");
    assert_eq!(
        block_on(again.first_run.open_unlocked(&own_node)),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(block_on(again.chat.start()), Err(StartFault::NotOpen));

    // The right password opens it, and the app takes the account and opens it
    // on the node it was published on, which nobody names again.
    let report = opened_on(&again, &node);
    let name = report.me.name.as_ref().map(|name| name.text().to_owned());
    assert_eq!(name.as_deref(), Some("Ada Lovelace"));
    // The list the profile kept shows the contact with the name it signed and as added by
    // card, and its history is read.
    assert_eq!(report.contacts.unreadable, 0);
    assert_eq!(report.contacts.more, None);
    let reopened: Vec<_> = report
        .contacts
        .rows
        .iter()
        .map(|row| (row.account, row.name.text().to_owned(), row.facts))
        .collect();
    assert_eq!(reopened, [(bruno_key, "Bruno Diaz".to_owned(), BY_CARD)]);
    assert_eq!(
        report.chats.as_deref().map(chats_in),
        Ok(vec![own_chat(bruno_key, "Bruno Diaz", planted)])
    );
    assert_eq!(
        history(&again, bruno_key),
        [(Direction::Sent, planted.to_owned())]
    );
    // The message of the earlier run is the same one, with its state.
    assert_eq!(
        own_states(&again, bruno_key),
        [(sent.row, Some(Delivery::Sent))]
    );
    drop(again);
    assert_lock_free(dir_a.path());

    // Another device of the account removes this one while it is closed.
    let other_device = folder();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => panic!("no runtime for the other device: {error}"),
    };
    runtime.block_on(removed_by_a_restored_device(
        &node,
        &seed,
        &other_device.path().join(PROFILE_DATABASE_FILE),
    ));
    drop(runtime);
    learns_of_the_removal(dir_a.path(), &node);
    a_removed_device_still_reads(dir_a.path(), &own_node, bruno_key, planted, sent.row);
}

/// `backends` checks typed copies of `seed`, the 16 groups of its account with
/// their check letters: the right ones match however they are written, a slip
/// with the letters names its group, one without them is another seed, and a
/// text with a group too few is no seed. No assertion prints what was typed.
fn the_paper_copy_of_the_seed_is_checked(backends: &Backends, seed: &SecretText) {
    let check = |typed: String| {
        let typed = SecretText::from_field(typed);
        block_on(backends.chat.check_paper_copy(typed))
    };
    let other = |character: char| if character == 'a' { 'b' } else { 'a' };
    let whole: Vec<char> = seed.as_str().chars().collect();
    let groups: Vec<&[char]> = whole.chunks(5).collect();
    assert_eq!(groups.len(), 16);
    let bare: String = groups.iter().flat_map(|group| &group[..4]).collect();

    assert_eq!(check(seed.as_str().to_owned()), Ok(PaperCopy::Match));
    assert_eq!(check(bare.clone()), Ok(PaperCopy::Match));
    let written: Vec<String> = groups
        .iter()
        .map(|group| group[..4].iter().collect::<String>().to_uppercase())
        .collect();
    assert_eq!(check(written.join(" - ")), Ok(PaperCopy::Match));

    // The first character of group 7, with the letters and without them.
    let mut slip = whole.clone();
    slip[30] = other(slip[30]);
    let named = Ok(PaperCopy::Groups(vec![7]));
    assert_eq!(check(slip.iter().collect()), named);
    let mut slip: Vec<char> = bare.chars().collect();
    slip[24] = other(slip[24]);
    assert_eq!(check(slip.iter().collect()), Ok(PaperCopy::NoMatch));

    let short: String = whole[..75].iter().collect();
    assert_eq!(check(short), Ok(PaperCopy::NotASeed));
    assert_eq!(check("a".repeat(100_000)), Ok(PaperCopy::NotASeed));
}

/// Restores the account of `seed` as a second device, in the profile
/// `database`, and removes the first device with it.
async fn removed_by_a_restored_device(node: &str, seed: &SecretText, database: &Path) {
    let connector =
        Libp2pConnector::new(TypedNodes::new(Some(node)), ThirdPartyAddresses::PublicOnly);
    let candidate = match begin_recovery(&connector, node, seed.as_str()).await {
        Ok(candidate) => candidate,
        Err(error) => panic!("the account was not found: {error}"),
    };
    let restored = candidate
        .activate(&connector, database, PASSWORD.as_bytes(), 1, &SystemClock)
        .await;
    let identity = match restored {
        Ok(recovered) => recovered.identity,
        Err(error) => panic!("the account was not restored: {error}"),
    };
    let Ok(Some(records)) = identity.published_records() else {
        panic!("the restored device kept no records");
    };
    // The device ids ascend, and the first device took the lowest.
    let active = records.device_list().devices().active();
    let [(_, first), _] = active.as_slice() else {
        panic!("the account has {} devices", active.len());
    };
    let profile = identity.into_profile_for_test();
    let Ok(authorization) = profile.authorize(PASSWORD.as_bytes()) else {
        panic!("the password does not authorize the removal");
    };
    let nodes = [NetworkNodes::new(
        NetworkId::public(),
        vec![node.to_owned()],
    )];
    let removed = profile
        .revoke_device_in_networks(authorization, &connector, &nodes, first)
        .await;
    match removed {
        Ok(reach) => assert_eq!(reach.unreached, []),
        Err(error) => panic!("the device was not removed: {error}"),
    }
}

/// Opens the account in `dir` on `node`, as a device that does not know yet
/// that it was removed, until its own device list says so.
fn learns_of_the_removal(dir: &Path, node: &str) {
    let device = start(dir);
    unlocked_on(&device, node);
    let started = block_on(device.chat.start());
    assert!(
        matches!(started, Ok(_) | Err(StartFault::DeviceRemoved)),
        "{started:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let rows = match block_on(device.chat.own_devices()) {
            Ok(devices) => devices.rows,
            Err(fault) => panic!("the own devices were not read: {fault:?}"),
        };
        if rows
            .iter()
            .any(|row| row.this_device && row.state == DeviceState::Removed)
        {
            return;
        }
        assert!(Instant::now() < deadline, "the removal was not learned");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The unlock of the removed device in `dir` opens it for reading only: with no
/// node it still shows who the person is, the contact `with` and the message
/// `planted` of the key `row`, which a node took before the removal.
fn a_removed_device_still_reads(
    dir: &Path,
    node: &NodeAddress,
    with: AccountKey,
    planted: &str,
    row: RowKey,
) {
    let device = start(dir);
    let password = SecretText::from_field(PASSWORD.to_owned());
    let unlocked = block_on(device.first_run.unlock(password, UnlockPolicy::Checked));
    assert!(
        matches!(unlocked, Ok(UnlockAnswer::Removed { .. })),
        "{unlocked:?}"
    );
    assert_eq!(
        block_on(device.first_run.open_unlocked(node)),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(block_on(device.first_run.open_to_read()), Ok(()));
    assert_eq!(block_on(device.chat.start()), Err(StartFault::NotOpen));
    reads_with_no_session(&device, with, planted);
    let states = own_states(&device, with);
    assert!(
        matches!(states.as_slice(), [(kept, Some(Delivery::Sent))] if *kept == row),
        "{states:?}"
    );
    assert_eq!(told_of(&device, with, row).state, Delivery::Sent);
    // It writes to nobody.
    let refused = send(&device, with, "after the removal").err();
    assert_eq!(refused, Some(SendFault::DeviceRemoved));
    drop(device);
    assert_lock_free(dir);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_account_is_restored_from_its_seed_in_a_new_folder_and_receives_a_message() {
    let node = node_address();
    let (dir_a, first, _, seed) = opened_with_seed(&node, "Ada Lovelace");
    let own = own_account(&first);
    drop(first);
    let number = own_number(dir_a.path());
    let old = files_of(dir_a.path());

    // The person starts the app with a new folder: the node, a password and the
    // seed.
    let dir = folder();
    let ada = start(dir.path());
    assert_eq!(block_on(ada.first_run.profile_start()), ProfileStart::Fresh);
    let kept = use_node(&ada.first_run, &node);
    let password = SecretText::from_field(PASSWORD.to_owned());
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    let set = block_on(ada.first_run.set_password(password, choice));
    assert!(set.is_ok(), "{set:?}");
    let read = block_on(ada.first_run.read_seed(seed));
    assert!(read.is_ok(), "{read:?}");
    assert_eq!(
        block_on(ada.first_run.find_account(&kept, choice)),
        Ok(Lookup::Found)
    );
    let restored = block_on(ada.first_run.restore());
    assert!(
        matches!(restored, Ok(RestoreEnd::Restored(_))),
        "{restored:?}"
    );

    // It is the same account, in the folder and in the app.
    let opened_as = block_on(ada.first_run.open_session());
    assert_eq!(opened_as.map(|own| own.text().to_owned()), Ok(number));
    assert_eq!(block_on(ada.first_run.open_app()), Ok(()));
    let started = block_on(ada.chat.start());
    assert!(started.is_ok(), "{started:?}");
    assert_eq!(own_account(&ada), own);
    // The old folder is as it was, byte for byte.
    assert!(
        files_of(dir_a.path()) == old,
        "a file of the old folder changed"
    );

    // A person writes to it, and it answers.
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    assert_eq!(ada_key, own);
    assert_eq!(
        history(&ada, bruno_key).last(),
        Some(&(Direction::Received, "hello, Ada".to_owned()))
    );

    // The old folder still opens with its own password.
    drop(ada);
    let old = opened_again(dir_a.path(), &node);
    assert_eq!(own_account(&old), own);
}

/// The name and the bytes of each file in `dir`.
fn files_of(dir: &Path) -> Vec<(OsString, Vec<u8>)> {
    let Ok(read) = pigeon_test_support::files::read_dir(dir) else {
        panic!("the folder cannot be read");
    };
    let mut files: Vec<_> = read
        .flatten()
        .map(|entry| {
            let Ok(bytes) = pigeon_test_support::files::read(entry.path()) else {
                panic!("a file of the folder cannot be read");
            };
            (entry.file_name(), bytes)
        })
        .collect();
    files.sort();
    files
}

/// The backends on the account of the folder `dir`, opened again by its
/// password on `node` after a quit.
fn opened_again(dir: &Path, node: &str) -> Running {
    let again = start(dir);
    let _ = block_on(again.first_run.profile_start());
    let checked = use_node(&again.first_run, node);
    let password = SecretText::from_field(PASSWORD.to_owned());
    let unlocked = block_on(again.first_run.unlock(password, UnlockPolicy::Checked));
    assert!(unlocked.is_ok(), "{unlocked:?}");
    assert_eq!(block_on(again.first_run.open_unlocked(&checked)), Ok(()));
    let started = block_on(again.chat.start());
    assert!(started.is_ok(), "{started:?}");
    again
}

/// `from` sends `text` to `to`; the message and its first state.
fn sends(from: &Backends, to: AccountKey, text: &str) -> (RowKey, Option<Delivery>) {
    match send(from, to, text) {
        Ok(sent) => (sent.row, state_of(&sent)),
        Err(fault) => panic!("{text:?} was not sent: {fault:?}"),
    }
}

/// `ada` and `bruno` hold each other's card and wrote to each other once, so
/// each may write to the mailbox of the other. The key of Ada and of Bruno.
fn acquainted(ada: &Backends, bruno: &Backends) -> (AccountKey, AccountKey) {
    let ada_key = add_by_card(bruno, &card_of(ada)).contact.account;
    let bruno_key = add_by_card(ada, &card_of(bruno)).contact.account;
    sends(ada, bruno_key, "hello");
    wait_for_message(bruno, ada_key, Duration::from_secs(90));
    sends(bruno, ada_key, "hello, Ada");
    wait_for_message(ada, bruno_key, Duration::from_secs(90));
    (ada_key, bruno_key)
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_message_queued_offline_goes_out_after_a_reopen_with_no_new_message() {
    let switch = Switch::to(&node_address());
    let (dir_a, ada, _) = opened(switch.address(), "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(switch.address(), "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);

    // No node answers: the message waits, and the app is closed.
    switch.cut();
    let (row, state) = sends(&ada, bruno_key, "written offline");
    assert_eq!(state, Some(Delivery::Waiting));
    drop(ada);

    // The next start finds the node. Nobody writes anything.
    switch.restore();
    let again = opened_again(dir_a.path(), switch.address());
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    let received = (Direction::Received, "written offline".to_owned());
    assert_eq!(history(&bruno, ada_key).last(), Some(&received));

    // No page of the chat was read since the start, only the list of chats: the
    // runtime tells the new state by itself, and the list is read again on it.
    let deadline = Instant::now() + Duration::from_secs(90);
    let told = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match block_on_for(again.chat.next_event(), left) {
            Some(Some(ChatEvent::Delivery {
                with,
                row: told_row,
                told,
            })) if (with, told_row) == (bruno_key, row) => break told,
            Some(Some(_)) => {}
            Some(None) | None => panic!("no new state of the message was told"),
        }
    };
    assert_eq!(told.state, Delivery::Sent);

    // Bruno does not answer either: his app confirms the message by itself.
    assert_eq!(settled(&again, bruno_key, row).state, Delivery::Sent);
    assert_eq!(
        history(&bruno, ada_key)
            .iter()
            .filter(|line| **line == received)
            .count(),
        1
    );

    // After the restart the history reads back page by page: the page before a
    // message holds every message above it, and none twice.
    let page = |older| match block_on(again.chat.page(bruno_key, older)) {
        Ok(slice) => slice.lines,
        Err(fault) => panic!("the history was not read: {fault:?}"),
    };
    let newest = page(None);
    let texts: Vec<&str> = newest.iter().map(|line| line.text.as_text()).collect();
    assert_eq!(texts, ["hello", "hello, Ada", "written offline"]);
    for (above, line) in newest.iter().enumerate() {
        let older: Vec<_> = page(Some(line.at)).iter().map(|line| line.row).collect();
        let expected: Vec<_> = newest.iter().take(above).map(|line| line.row).collect();
        assert_eq!(older, expected, "before {:?}", line.at);
    }
}

/// Opens the account of the folder `dir`, closed until now, with the library
/// alone, runs `work` on it and its inbox on `node`, and closes it again.
fn on_the_library<T>(
    dir: &Path,
    node: &str,
    environment: &ProfileEnvironment,
    work: impl AsyncFnOnce(&Handle, ReceiverId) -> Result<T, Box<dyn Error>>,
) -> Result<T, Box<dyn Error>> {
    let database = dir.join(PROFILE_DATABASE_FILE);
    let opened = OpenedAccount::open_in(&database, PASSWORD.as_bytes(), environment, None)?;
    let OpenedAccount::Confirmed(profile) = opened else {
        return Err("the account is not finished".into());
    };
    let connector =
        Libp2pConnector::new(TypedNodes::new(Some(node)), ThirdPartyAddresses::PublicOnly);
    let network = NetworkId::new(b"public".to_vec())?;
    let roles = NodeRoles::choose(&[node.to_owned()])?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let limits = HandleLimits::default();
        let handle = JoinedHandle::new(
            Handle::spawn_confirmed(limits, Arc::new(SystemClock), connector, profile).await?,
        );
        let inbox = handle.publish_inbox(&network, &roles).await?;
        let done = work(&handle, inbox).await?;
        handle.close().await?;
        Ok(done)
    })
}

/// Reads what waits in the inbox of the account of the folder `dir`, closed
/// until now: a quiet read that has opened a message is dropped before its
/// answer is read, as a command of the person drops it in the inbox loop. What
/// the reads after it give, in order; `None` for one with no text.
fn read_after_a_cut(dir: &Path, node: &str) -> Result<Vec<Option<String>>, Box<dyn Error>> {
    on_the_library(dir, node, &environment(), async |handle, inbox| {
        // The library runs one command at a time, and `inbox_reads` is a command:
        // its answer says that the read ended, so its message is open and nobody
        // has it.
        let read = handle.receive(inbox, Duration::from_secs(20), FALLBACK_POLL_INTERVAL);
        let asked = Instant::now();
        let reads = handle.inbox_reads(inbox).await?;
        let failed = matches!(reads.mailbox(), SourceRead::Failed(_));
        if failed || asked.elapsed() > Duration::from_secs(10) {
            return Err("the read opened nothing".into());
        }
        drop(read);
        let mut given = Vec::new();
        while let Some(outcome) = handle.poll(inbox).await? {
            given.push(match outcome {
                InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text) => {
                    Some(String::from_utf8(text.to_vec())?)
                }
                InboxOutcome::MessageRequest { .. }
                | InboxOutcome::Control
                | InboxOutcome::Linking(_) => None,
            });
        }
        Ok(given)
    })
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn messages_that_come_while_commands_end_the_reads_are_each_stored_once_and_in_order() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (dir_b, bruno, _) = opened(&node, "Bruno Diaz");

    // A command does not wait for the quiet read of the inbox to end.
    let found = search(&bruno, &ada_name);
    let one = found
        .iter()
        .find(|entry| entry.username.text() == ada_name)
        .unwrap_or_else(|| panic!("the search did not find the name: {found:?}"));
    let given = Instant::now();
    assert!(block_on(bruno.chat.add_found(one.account)).is_ok());
    let taken = given.elapsed();
    assert!(taken < Duration::from_secs(2), "the add took {taken:?}");

    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    while let Some(Some(_)) = block_on_for(bruno.chat.next_event(), Duration::ZERO) {}
    let mut expected = history(&bruno, ada_key);

    // Ada writes ten messages, and Bruno gives one command after the other
    // until the last one is stored.
    let texts: Vec<String> = (0..10).map(|number| format!("message {number}")).collect();
    let writes = async {
        for text in &texts {
            let typed = MessageText::new(text.clone());
            let stored = ada.chat.send(bruno_key, typed, None).await;
            let sent = stored.expect("the text is stored").sent.await;
            assert!(sent.is_ok(), "{text:?}: {sent:?}");
        }
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let commands = async {
        let mut given = 0_usize;
        loop {
            let page = bruno.chat.page(ada_key, None).await.expect("a page");
            given += 1;
            let last = page.lines.last().map(|line| line.text.as_text().to_owned());
            if last.as_ref() == texts.last() {
                return given;
            }
            assert!(Instant::now() < deadline, "the last message did not come");
        }
    };
    let ((), given) = block_on(async { tokio::join!(writes, commands) });
    assert!(given >= 10, "{given} commands are too few to end the reads");
    expected.extend(texts.iter().map(|text| (Direction::Received, text.clone())));
    assert_eq!(history(&bruno, ada_key), expected);
    // Each was announced once.
    let mut told = 0;
    while let Some(Some(event)) = block_on_for(bruno.chat.next_event(), Duration::from_secs(3)) {
        if matches!(event, ChatEvent::Received { from } if from == ada_key) {
            told += 1;
        }
    }
    assert_eq!(told, texts.len());

    // The cut that falls after a message was opened and before its answer was
    // read: the next read gives the same message, first and once.
    drop(bruno);
    for text in ["first", "second"] {
        sends(&ada, bruno_key, text);
    }
    match read_after_a_cut(dir_b.path(), &node) {
        Ok(given) => assert_eq!(given, ["first", "second"].map(|text| Some(text.to_owned()))),
        Err(error) => panic!("the inbox was not read: {error}"),
    }
}

/// Opens the account of the folder `dir`, closed until now, as its user did
/// `ago` before now, and sends `text` to its one contact through `node`. Only
/// the time the message is dated with is moved: the node refuses a request
/// that is not of now.
fn sent_long_ago(dir: &Path, node: &str, ago: Duration, text: &str) -> Result<(), Box<dyn Error>> {
    let then = SystemTime::now() - ago;
    let environment = environment().with_wall_clock(ManualClock::at(then).wall_clock());
    on_the_library(dir, node, &environment, async |handle, inbox| {
        let page = handle
            .contact_list(None, ContactListPageSize::default())
            .await?;
        let contact = page.rows().first().ok_or("no contact")?.account_id();
        let roles = NodeRoles::choose(&[node.to_owned()])?;
        let target = handle.target_of_contact(&contact, &roles).await?;
        let network = NetworkId::new(b"public".to_vec())?;
        let text = OutgoingText::new(text.as_bytes().to_vec())?;
        let report = handle.send(inbox, &target, &network, text).await?;
        if !report.taken_for_every_device() {
            return Err("no node took the message".into());
        }
        Ok(())
    })
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_acknowledgement_waiting_in_the_mailbox_wins_over_the_retry_after_a_long_close() {
    let node = node_address();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    drop(ada);

    // Bruno writes while the app of Ada is closed: these messages lie in her
    // mailbox before anything he sends later, so one read does not reach it.
    for text in ["are you there?", "call me"] {
        assert_eq!(sends(&bruno, ada_key, text).1, Some(Delivery::Sent));
    }

    // Ada wrote nine days ago and closed the app: longer than a message is
    // kept trying. Bruno read it, and his answer took the confirmation along.
    let days = Duration::from_hours(9 * 24);
    let sent = sent_long_ago(dir_a.path(), &node, days, "nine days ago");
    assert!(sent.is_ok(), "{sent:?}");
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    assert_eq!(
        sends(&bruno, ada_key, "got it").1,
        Some(Delivery::Sent),
        "the node holds the confirmation and the answer"
    );

    // The first retry runs right after the open, and reads the whole inbox
    // before it. The message arrived, so it is never told as lost, and Bruno
    // does not get it twice.
    let again = opened_again(dir_a.path(), &node);
    let (row, _) = own_states(&again, bruno_key)
        .last()
        .copied()
        .expect("the message is in the history");
    assert_eq!(settled(&again, bruno_key, row).state, Delivery::Sent);
    let texts = history(&bruno, ada_key);
    let received = (Direction::Received, "nine days ago".to_owned());
    assert_eq!(texts.iter().filter(|line| **line == received).count(), 1);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_locked_account_opens_again_and_receives_and_moves_to_a_saved_node_only_with_a_whole_save() {
    let node = node_address();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let bruno_card = card_of(&bruno);
    let ada_key = add_by_card(&bruno, &card_of(&ada)).contact.account;
    let bruno_key = add_by_card(&ada, &bruno_card).contact.account;
    let before = send(&ada, bruno_key, "before the lock");
    assert!(before.is_ok(), "{before:?}");

    // The lock: the account is closed, its profile lock is free, and the
    // runtime holds nothing to answer with.
    block_on(ada.chat.lock());
    assert_lock_free(dir_a.path());
    assert_eq!(block_on(ada.chat.start()), Err(StartFault::NotOpen));
    assert!(block_on(ada.chat.own_card()).is_err());

    // The unlock on the same backends: the account opens again and the inbox
    // loop of the new session reads what the other side sends now.
    let started = block_on(ada.first_run.profile_start());
    assert!(
        matches!(started, ProfileStart::ProfileExists { tier: Some(_) }),
        "{started:?}"
    );
    let report = opened_on(&ada, &node);
    let name = report.me.name.as_ref().map(|name| name.text().to_owned());
    assert_eq!(name.as_deref(), Some("Ada Lovelace"));
    let after = send(&bruno, ada_key, "after the unlock");
    assert!(after.is_ok(), "{after:?}");
    // The new session confirms its held contacts, so the message comes named:
    // the inbox loop of the new session read it from the node and knows Bruno.
    wait_for_message(&ada, bruno_key, Duration::from_secs(90));
    the_password_is_changed_and_changed_back(&ada, &node);

    // The Nodes page: the person types another address of the node. A save that
    // reaches the settings file and not the account is no save, and the next
    // unlock is where it was.
    let new = Relay::to(&node, RELAYED);
    let reached = reached_beside_the_kept(&ada, new.address());
    assert_eq!(reached.origin(), IdOrigin::Typed);
    block_on(ada.chat.lock());
    assert_eq!(block_on(ada.first_run.save_node(&reached)), Ok(()));
    assert_eq!(
        block_on(ada.chat.keep_node(&reached)),
        Err(NodeRefusal::NotSaved)
    );
    let before_a_save = new.carried();
    opened_on(&ada, &node);
    assert_eq!(new.carried(), before_a_save, "a node not saved was dialled");

    // A save of both holds for the next unlock, after a lock and after a start,
    // and that unlock reaches the saved node.
    assert_eq!(block_on(ada.first_run.save_node(&reached)), Ok(()));
    assert_eq!(block_on(ada.chat.keep_node(&reached)), Ok(()));
    assert_eq!(node_kept(&ada).as_deref(), Some(new.address()));
    block_on(ada.chat.lock());
    opened_on(&ada, new.address());
    let after_a_lock = new.carried();
    assert!(
        after_a_lock > before_a_save,
        "the saved node was not dialled"
    );
    drop(ada);
    assert_lock_free(dir_a.path());
    opened_on(&start(dir_a.path()), new.address());
    assert!(
        new.carried() > after_a_lock,
        "the saved node was not dialled"
    );
}

/// Changes the password of the open account of `backends`: a wrong current one
/// changes nothing, after a change only the new one opens the account, and the
/// change back gives the first one to what comes next.
fn the_password_is_changed_and_changed_back(backends: &Backends, node: &str) {
    let secret = |text: &str| SecretText::from_field(text.to_owned());
    let change = |current: &str, new: &str| {
        let entry = ChangeEntry::new(secret(current), secret(new));
        block_on(backends.chat.change_password(entry))
    };
    let locked = || {
        block_on(backends.chat.lock());
        let _ = block_on(backends.first_run.profile_start());
    };
    let refused = |password: &str| {
        let answer = block_on(
            backends
                .first_run
                .unlock(secret(password), UnlockPolicy::Checked),
        );
        assert_eq!(answer.err(), Some(UnlockFault::WrongPasswordOrFactor));
    };
    let new = "five other random words here";
    let wrong = ChangeFault::Current(UnlockFault::WrongPasswordOrFactor);
    assert_eq!(change(new, new), Err(wrong));
    let short = ChangeFault::New(ProtectRefusal::PasswordTooShort);
    assert_eq!(change(PASSWORD, "short"), Err(short));
    locked();
    refused(new);
    unlocked_with(backends, node, PASSWORD);
    assert!(block_on(backends.chat.start()).is_ok());

    assert_eq!(change(PASSWORD, new), Ok(PasswordChanged::Confirmed));
    locked();
    refused(PASSWORD);
    unlocked_with(backends, node, new);
    assert!(block_on(backends.chat.start()).is_ok());
    assert_eq!(change(new, PASSWORD), Ok(PasswordChanged::Confirmed));

    // With no open account nothing is sent, and nothing says it was changed.
    locked();
    assert_ne!(change(PASSWORD, new), Ok(PasswordChanged::Confirmed));
    opened_on(backends, node);
}

/// How many connections the relay of a saved node carries: more than a session
/// opens.
const RELAYED: usize = 256;

/// Reaches the node at `typed` as the Nodes page does, beside the one the open
/// account of `backends` keeps.
fn reached_beside_the_kept(backends: &Backends, typed: &str) -> ReachedNode {
    let kept = match block_on(backends.chat.kept_node()) {
        Ok(kept) => kept,
        Err(refusal) => panic!("the node of the account was not read: {refusal:?}"),
    };
    let typed = NodeEntry::typed(typed.to_owned());
    match block_on(backends.first_run.reach_node(&typed, kept.as_ref())) {
        Ok(reached) => reached,
        Err(refusal) => panic!("the node was not reached: {refusal:?}"),
    }
}

/// An id that no node of these tests has.
const ANOTHER_ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The profile folder of an account that keeps the node at `kept`. It was
/// published to a directory in memory, so the node of the run holds nothing of
/// it.
fn made_on(kept: &str) -> tempfile::TempDir {
    let dir = folder();
    let probe = start(dir.path());
    block_on(probe.first_run.profile_start());
    drop(probe);
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    block_on(accounts::make(
        dir.path(),
        PASSWORD,
        choice,
        kept,
        Reached::Confirmed,
    ));
    dir
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_node_that_proves_another_id_is_not_used_and_changes_nothing_after_a_start_or_a_lock() {
    let node = node_address();
    let Some((place, _)) = node.rsplit_once("/p2p/") else {
        panic!("not the address of a node: {node}");
    };
    // The account keeps a node with an id of its own at the place where the node
    // of this run answers.
    let kept = format!("{place}/p2p/{ANOTHER_ID}");
    let dir = made_on(&kept);
    // The settings file lists the true id of that place, through a relay that
    // sees every connection to it.
    let listed = Relay::to(&node, RELAYED);
    let text = format!("node_addresses = [{:?}]\n", listed.address());
    let written = update_settings_file(dir.path(), |_current| {
        Ok::<_, ()>(text.clone().into_bytes())
    });
    assert!(written.is_ok(), "the settings file was not written");

    let backends = start(dir.path());
    for opened_after in ["a start", "a lock"] {
        unlocked_on(&backends, &kept);
        assert!(block_on(backends.chat.start()).is_err(), "{opened_after}");
        // An account that opens says once that the devices of its contacts are
        // to be listed.
        let first = block_on_for(backends.chat.next_event(), Duration::from_secs(10));
        assert_eq!(
            first,
            Some(Some(ChatEvent::ContactDevicesChanged)),
            "{opened_after}"
        );
        let told = block_on_for(backends.chat.next_event(), Duration::from_secs(10));
        assert!(
            matches!(
                &told,
                Some(Some(ChatEvent::OwnNode { node, answer: NodeAnswer::Another, .. }))
                    if node.text() == kept
            ),
            "{opened_after}: {told:?}"
        );
        // The Nodes page asks the same node and is told of both ids.
        let account_node = block_on(backends.chat.kept_node()).expect("read");
        let asked = block_on(
            backends
                .first_run
                .reach_node(&NodeEntry::typed(kept.clone()), account_node.as_ref()),
        );
        assert!(
            matches!(&asked, Err(NodeRefusal::DifferentNode(_))),
            "{opened_after}: {asked:?}"
        );
        assert_eq!(node_kept(&backends), Some(kept.clone()), "{opened_after}");
        assert_eq!(listed.carried(), 0, "{opened_after}");
        let file = read_settings_file(dir.path()).expect("the settings file is read");
        assert_eq!(file, Some(text.clone().into_bytes()), "{opened_after}");
        block_on(backends.chat.lock());
    }
}

/// Takes the address that [`NodeProcess::address`] gives out: the tests hand it
/// on themselves.
const fn type_node(_address: &str) {}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_username_refused_by_a_node_closed_to_new_accounts_says_so_and_not_the_clock() {
    // The node takes no new accounts, and it holds nothing of this one.
    let closed = NodeProcess::spawn_with(&MAILBOX_FLAGS);
    let node = closed.address();
    let dir = made_on(&node);
    let backends = start(dir.path());
    unlocked_on(&backends, &node);
    let opened = block_on(backends.chat.start());
    assert!(opened.is_ok(), "{opened:?}");
    let username = fresh_username();
    let written = block_on(backends.chat.write_username(&UsernameWrite::Publish {
        typed: TypedUsername::new(username.clone()),
        findable: Findable::ByName,
    }));
    let refused = written.outcome.expect_err("the node is closed");
    assert_eq!(refused.fault, UsernameFault::Node(NodeFault::NotAdmitted));
    // The answer names the name of the refused step, and no log does.
    let named = refused.name.as_ref().map(TypedUsername::text);
    assert_eq!(named, Some(username.as_str()));
    assert!(!format!("{refused:?}").contains(&username));
    let HeldNow::Read(held) = written.held else {
        panic!("what is held was not read");
    };
    assert!(held.is_none_or(|held| !held.is_published()));
}

/// Starts a node on the loopback `port` that takes up to `accounts` accounts.
fn node_for(port: u16, accounts: &str) -> NodeProcess {
    let identities = ["--allow-new-identities", "--max-identities", accounts];
    NodeProcess::spawn_on_port(port, &[&MAILBOX_FLAGS[..], &identities].concat())
}

/// The node `full` again at its address, with what it holds, taking up to
/// `accounts` accounts: what its owner does to make room.
fn with_room(mut full: NodeProcess, port: u16, accounts: &str) -> NodeProcess {
    full.stop();
    // A node keeps its flags for a restart, so the new flags come from another
    // one, which then starts again on the data of `full`.
    let mut node = node_for(port, accounts);
    node.stop();
    let moved = files::remove_dir_all(node.data_dir())
        .and_then(|()| files::rename(full.data_dir(), node.data_dir()));
    assert!(moved.is_ok(), "{moved:?}");
    node.restart();
    node
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_account_refused_by_a_full_node_is_finished_there_once_the_owner_makes_room() {
    let port = NodeProcess::free_port();
    let full = node_for(port, "1");
    let address = full.address();
    // The one account that the node takes.
    let first_dir = folder();
    let first = start(first_dir.path());
    let node = create(&first, &address);
    assert_eq!(block_on(first.first_run.publish(&node)), Ok(()));
    drop(first);

    let dir = folder();
    let backends = start(dir.path());
    let node = create(&backends, &address);
    assert_eq!(
        block_on(backends.first_run.publish(&node)),
        Err(PublishFailure {
            fault: PublishFault::NodeFull,
            left: AfterPublish::Unfinished(Unfinished::NotConfirmed { node: node.clone() }),
        })
    );
    // "Try this node again" while it is still full.
    assert_eq!(
        block_on(backends.first_run.send_again(&node)),
        Err(SendAgainFault::NotConfirmed(PublishFault::NodeFull))
    );

    let roomy = with_room(full, port, "2");
    assert_eq!(roomy.address(), address, "it is the same node");
    // The same press finishes the same account: nothing is made again.
    let sent = block_on(backends.first_run.send_again(&node));
    assert!(sent.is_ok(), "{sent:?}");
    open_and_name(&backends.first_run, "Sam Rivera", &fresh_username());
    assert_eq!(block_on(backends.first_run.open_app()), Ok(()));
    let opened = block_on(backends.chat.start());
    assert!(opened.is_ok(), "{opened:?}");
}

/// `backends` finds `name`, adds the account and writes `text` to it; its key.
fn write_by_name(backends: &Backends, name: &str, text: &str) -> AccountKey {
    let key = add_by_name(backends, name);
    write_to(backends, key, text);
    key
}

/// `backends` sends `text` to `to`.
fn write_to(backends: &Backends, to: AccountKey, text: &str) {
    let sent = send(backends, to, text);
    assert!(sent.is_ok(), "{sent:?}");
}

/// The number of the account in `dir`, computed by the library from the closed
/// profile.
fn own_number(dir: &Path) -> String {
    let Ok(OpenedAccount::Confirmed(profile)) = OpenedAccount::open_in(
        &dir.join(PROFILE_DATABASE_FILE),
        PASSWORD.as_bytes(),
        &environment(),
        None,
    ) else {
        panic!("the closed profile did not open")
    };
    let Ok(account) = profile.device_account() else {
        panic!("the device has no account")
    };
    let Ok(id) = account.account_id() else {
        panic!("the account has no id")
    };
    CheckCode::of(&id).to_display_text()
}

/// The texts that `backends` holds with the request `request`, oldest first.
/// None of them was lost, and each has the time at which it arrived.
fn texts_of(backends: &Backends, request: RequestKey) -> Vec<String> {
    let Ok(held) = block_on(backends.chat.request_texts(request)) else {
        panic!("the texts were not read")
    };
    assert!(!held.not_kept);
    assert!(
        held.texts
            .iter()
            .all(|one| one.time_ms >= request.first_seen_ms)
    );
    held.texts
        .iter()
        .map(|one| one.text.as_text().to_owned())
        .collect()
}

/// How long a test waits for a first message to become a request.
const REQUEST_WAIT: Duration = Duration::from_secs(90);

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_first_message_is_a_request_that_opens_nothing_until_it_is_accepted() {
    let log = install(Installed::Everything);
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, ADA);
    let (dir_b, bruno, bruno_name) = opened(&node, BRUNO);
    let ada_key = write_by_name(&bruno, &ada_name, MESSAGE);

    let requests = wait_for_requests(&ada, 1, REQUEST_WAIT);
    let bruno_key = requests[0].account;
    assert_eq!(requests[0].trust, RequestTrust::NotCompared);
    assert!(requests[0].first_seen_ms > 0);
    let held = texts_of(&ada, requests[0].key());
    assert_eq!(held, [MESSAGE]);

    // A request is no contact, and its key opens no chat and sends nothing.
    assert_eq!(listed(&ada), []);
    let page = block_on(ada.chat.page(bruno_key, None));
    assert!(page.is_err(), "{page:?}");
    let sent = send(&ada, bruno_key, REPLY);
    assert!(sent.is_err(), "{sent:?}");
    assert_eq!(
        block_on(ada.chat.delete_contact(bruno_key)),
        Err(DeleteFault::NotAContact)
    );

    // Its number is compared as the number of a contact is, and the result is the same after
    // the account was closed and opened again.
    let number = block_on(ada.chat.safety_number(bruno_key)).expect("the number is computed");
    assert_eq!(
        block_on(bruno.chat.safety_number(ada_key)),
        Ok(number.clone())
    );
    let typed = TypedNumber::new(number.groups().join(" "));
    assert_eq!(
        block_on(ada.chat.verify(bruno_key, &typed)),
        Ok(Trust::Verified)
    );
    block_on(ada.chat.lock());
    assert_eq!(block_on(ada.chat.requests()), Err(ListFault::Closed));
    let report = opened_on(&ada, &node);
    assert_eq!(report.contacts.rows, []);
    let requests = wait_for_requests(&ada, 1, REQUEST_WAIT);
    assert_eq!(requests[0].account, bruno_key);
    assert_eq!(requests[0].trust, RequestTrust::Compared);
    assert_eq!(texts_of(&ada, requests[0].key()), [MESSAGE]);

    // The accept: the account is a contact and no request, its message is in the chat, and Ada
    // can write to Bruno.
    assert_eq!(
        block_on(ada.chat.accept_request(requests[0].key())),
        Ok(Accepted {
            texts: 1,
            ..Accepted::default()
        })
    );
    // The texts left with the request.
    assert_eq!(
        block_on(ada.chat.request_texts(requests[0].key())),
        Err(TextsFault::Gone)
    );
    assert_eq!(
        history(&ada, bruno_key),
        [(Direction::Received, MESSAGE.to_owned())]
    );
    assert_eq!(
        block_on(ada.chat.accept_request(requests[0].key())),
        Err(AcceptFault::Gone)
    );
    assert_eq!(wait_for_requests(&ada, 0, REQUEST_WAIT), []);
    assert_eq!(listed_trust(&ada, bruno_key), Some(Trust::Verified));
    assert_eq!(
        listed_facts(&ada, bruno_key),
        Some(facts(AddedBy::Request, HasWritten::Yes))
    );
    write_to(&ada, bruno_key, REPLY);
    wait_for_message(&bruno, ada_key, REQUEST_WAIT);
    assert_eq!(
        history(&bruno, ada_key),
        [
            (Direction::Sent, MESSAGE.to_owned()),
            (Direction::Received, REPLY.to_owned()),
        ]
    );

    // The number of the row is the one Bruno's own account has.
    let shown = requests[0].number.text().to_owned();
    drop(bruno);
    drop(ada);
    assert_eq!(shown, own_number(dir_b.path()));
    let planted = [
        MESSAGE,
        REPLY,
        ADA,
        BRUNO,
        ada_name.as_str(),
        bruno_name.as_str(),
        shown.as_str(),
    ];
    assert_eq!(leaks(&log.text(), &planted), Vec::<String>::new());
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_deleted_request_is_gone_for_good_and_the_person_can_write_again() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");
    let ada_key = write_by_name(&bruno, &ada_name, "first of bruno");
    let bruno_first = wait_for_requests(&ada, 1, REQUEST_WAIT)[0].key();
    let bruno_key = bruno_first.account;
    write_by_name(&cy, &ada_name, "first of cy");
    let both = wait_for_requests(&ada, 2, REQUEST_WAIT);
    let cy_key = both
        .iter()
        .map(|row| row.account)
        .find(|account| *account != bruno_key)
        .expect("two accounts wrote");

    // One goes and the other stays; there is nothing left of the first to delete.
    assert_eq!(block_on(ada.chat.delete_request(bruno_first)), Ok(()));
    let left = wait_for_requests(&ada, 1, REQUEST_WAIT);
    assert_eq!(left[0].account, cy_key);
    assert_eq!(
        block_on(ada.chat.delete_request(bruno_first)),
        Err(RequestDeleteFault::NotARequest)
    );
    let rest = RequestSet::Listed(vec![bruno_first, left[0].key()]);
    assert_eq!(
        block_on(ada.chat.delete_requests(rest)),
        Ok(RequestsDeleted {
            deleted: 1,
            unreadable: 0,
            gone: 1,
        })
    );
    assert_eq!(wait_for_requests(&ada, 0, REQUEST_WAIT), []);

    // A call on the requests ends the quiet read of the inbox: a few in a row do not each wait
    // for the end of a read of two seconds.
    let asked = Instant::now();
    for _ in 0..6 {
        assert!(block_on(ada.chat.requests()).is_ok());
    }
    assert!(asked.elapsed() < Duration::from_secs(5));

    // Still gone after the account was closed and opened again; no contact was made.
    block_on(ada.chat.lock());
    let report = opened_on(&ada, &node);
    assert_eq!(report.contacts.rows, []);
    assert_eq!(
        block_on(ada.chat.requests()).map(|list| list.rows.len()),
        Ok(0)
    );

    // Bruno writes again on a new session, which removing Ada and adding her again starts: a new
    // request, seen later than the one that was deleted. A message on the old session makes
    // none, because the deletion removed that session here (`Handle::delete_message_request`).
    assert_eq!(block_on(bruno.chat.delete_contact(ada_key)), Ok(()));
    write_by_name(&bruno, &ada_name, "second of bruno");
    let again = wait_for_requests(&ada, 1, REQUEST_WAIT);
    assert_eq!(again[0].account, bruno_key);
    assert!(again[0].first_seen_ms > bruno_first.first_seen_ms);

    // What the person was asked about the first request never touches the new one.
    assert_eq!(
        block_on(ada.chat.accept_request(bruno_first)),
        Err(AcceptFault::Gone)
    );
    assert_eq!(
        block_on(ada.chat.delete_request(bruno_first)),
        Err(RequestDeleteFault::NotARequest)
    );
    assert_eq!(wait_for_requests(&ada, 1, REQUEST_WAIT), again);
    assert_eq!(listed(&ada), []);
    // The control: asked about the new one, it is deleted.
    assert_eq!(block_on(ada.chat.delete_request(again[0].key())), Ok(()));
}

/// What `shell` asks for after `event`, which it takes.
#[track_caller]
fn moved(shell: &mut Shell, event: ShellEvent) -> ShellEffect {
    match shell.apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(refusal) => panic!("refused: {refusal:?}"),
    }
}

/// Gives `shell` the requests of `backends`, which `effect` asks for.
#[track_caller]
fn read_requests(shell: &mut Shell, effect: &ShellEffect, backends: &Backends) {
    let ShellEffect::LoadRequests { op } = *effect else {
        panic!("the requests are not read: {effect:?}");
    };
    let answer = block_on(backends.chat.requests());
    let answer = PortAnswer::RequestsLoaded { op, answer };
    moved(shell, ShellEvent::Port(answer));
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn delete_all_leaves_a_request_that_came_while_its_question_was_open() {
    // A node of its own: the shared one has no room for four accounts more.
    let (_node, node) = NodeProcess::busy_identities_and_mailboxes();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");
    let (_dir_d, dee, _) = opened(&node, "Dee Moss");
    write_by_name(&bruno, &ada_name, "first of bruno");
    write_by_name(&cy, &ada_name, "first of cy");
    let both = wait_for_requests(&ada, 2, REQUEST_WAIT);

    // The question is open over the two of them.
    let mut shell = Shell::new();
    let report = locked_and_opened_again(&ada, &node);
    let started = ShellEvent::Port(PortAnswer::Started(Ok(report)));
    let effect = moved(&mut shell, started);
    read_requests(&mut shell, &effect, &ada);
    for press in [
        UserEvent::RequestsPressed,
        UserEvent::RequestDeleteAllPressed,
    ] {
        moved(&mut shell, ShellEvent::User(press));
    }

    // A third one arrives, and the list under the question shows it.
    write_by_name(&dee, &ada_name, "first of dee");
    let three = wait_for_requests(&ada, 3, REQUEST_WAIT);
    let changed = ChatEvent::RequestsChanged { from: None };
    let effect = moved(&mut shell, ShellEvent::Runtime(changed));
    read_requests(&mut shell, &effect, &ada);
    assert_eq!(shell.requests.rows(), three);
    let third: Vec<_> = three
        .into_iter()
        .filter(|row| !both.contains(row))
        .collect();
    assert_eq!(third.len(), 1);

    // The person confirms: the two of the question go.
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::RequestConfirmed));
    let ShellEffect::DeleteRequests { op, requests } = effect else {
        panic!("nothing is deleted: {effect:?}");
    };
    let answer = block_on(ada.chat.delete_requests(requests));
    assert_eq!(
        answer,
        Ok(RequestsDeleted {
            deleted: 2,
            unreadable: 0,
            gone: 0,
        })
    );
    let answer = PortAnswer::RequestsDeleted { op, answer };
    let effect = moved(&mut shell, ShellEvent::Port(answer));
    assert_eq!(shell.requests.rows(), third);
    read_requests(&mut shell, &effect, &ada);
    assert_eq!(shell.requests.rows(), third);
    assert_eq!(texts_of(&ada, third[0].key()), ["first of dee"]);

    // The same after the account was closed and opened again.
    locked_and_opened_again(&ada, &node);
    assert_eq!(wait_for_requests(&ada, 1, REQUEST_WAIT), third);
    assert_eq!(texts_of(&ada, third[0].key()), ["first of dee"]);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_stranger_is_refused_while_the_setting_is_on_and_a_person_who_was_added_is_not() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, bruno_name) = opened(&node, "Bruno Diaz");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");
    let (_dir_d, dee, _) = opened(&node, "Dee Moss");
    let refuses = || block_on(ada.chat.refuses_strangers());

    // Off by default, and what is set is what is read, also after a lock.
    assert_eq!(refuses(), Ok(false));
    assert_eq!(block_on(ada.chat.set_refuse_strangers(true)), Ok(()));
    assert_eq!(refuses(), Ok(true));
    block_on(ada.chat.lock());
    assert_eq!(refuses(), Err(StrangersFault::Closed));
    opened_on(&ada, &node);
    assert_eq!(refuses(), Ok(true));

    // Cy is a stranger: the message makes no request. Bruno was added, so his arrives. It is
    // written after that of Cy, so once it is here the one of Cy was taken as well.
    let bruno_key = add_by_name(&ada, &bruno_name);
    write_by_name(&cy, &ada_name, "from a stranger");
    write_by_name(&bruno, &ada_name, "from a friend");
    wait_for_message(&ada, bruno_key, REQUEST_WAIT);
    assert_eq!(
        history(&ada, bruno_key),
        [(Direction::Received, "from a friend".to_owned())]
    );
    assert_eq!(
        block_on(ada.chat.requests()).map(|list| list.rows),
        Ok(vec![])
    );

    // The control: off again, another stranger is a request. The one that was dropped is gone.
    assert_eq!(block_on(ada.chat.set_refuse_strangers(false)), Ok(()));
    assert_eq!(refuses(), Ok(false));
    write_by_name(&dee, &ada_name, "from another stranger");
    let requests = wait_for_requests(&ada, 1, REQUEST_WAIT);
    assert_eq!(texts_of(&ada, requests[0].key()), ["from another stranger"]);
}

#[test]
fn the_scan_finds_a_planted_text_and_a_long_hex_run_and_passes_a_clean_log() {
    let hex = "ab".repeat(HEX_RUN_LIMIT / 2);
    assert_eq!(leaks("a line", &["marker"]), Vec::<String>::new());
    assert_eq!(leaks("a line with marker in it", &["marker"]).len(), 1);
    assert_eq!(leaks(&format!("card {hex}"), &["marker"]).len(), 1);
    assert_eq!(leaks(&format!("card {}", &hex[1..]), &["marker"]).len(), 0);
    assert_eq!(leaks("card PIGEON://CARD/080G in it", &["marker"]).len(), 1);
    assert_eq!(leaks("card PIGEON://INVITE/080G", &["marker"]).len(), 0);
}

/// Words that the people of these tests write and are called by.
const MESSAGE: &str = "plantedmessage-7f3c1d-never-in-a-log";
const REPLY: &str = "plantedreply-91ab44-never-in-a-log";
/// A full username and a card text that nobody of these tests has. The one node
/// of the card is at `10.0.0.1`, with an id that no node has.
const FULL_USERNAME: &str = "plantedname#K7Q2-M9XD-3F6T-HW48";
const CARD: &str = "PIGEON://CARD/080G2081040G2081040G2081040G2081040G2081040G2081040G20806420M0000430Z8D50CK0090804920081040G2081040G2081040G2081040G2081040G2081040G2081";
const ADA: &str = "Plantedada Lovelace";
const BRUNO: &str = "Plantedbruno Diaz";

/// Starts the backends with no account and asks them, with planted texts, for
/// what an open account would do. Every call is refused; none may log a text.
fn refused_calls_with_planted_texts(log: &Log) {
    let dir = folder();
    let backends = start(dir.path());
    assert_eq!(block_on(backends.chat.start()), Err(StartFault::NotOpen));
    let search = block_on(backends.chat.search(&SearchText::new(MESSAGE.to_owned())));
    assert!(search.is_err(), "{search:?}");
    let full = SearchText::new(format!("{FULL_USERNAME}\n"));
    let search = block_on(backends.chat.search(&full));
    assert!(search.is_err(), "{search:?}");
    for text in [REPLY.to_owned(), format!(" {CARD}\r\n")] {
        let pasted = block_on(backends.chat.read_card(&PastedCard::new(text)));
        assert!(pasted.is_err(), "{pasted:?}");
    }
    drop(backends);
    let planted = [MESSAGE, REPLY, FULL_USERNAME, CARD];
    assert_eq!(leaks(&log.text(), &planted), Vec::<String>::new());
}

#[test]
fn the_log_the_client_installs_holds_no_text_of_a_refused_search_or_paste() {
    let log = install(Installed::Client);
    refused_calls_with_planted_texts(&log);
}

#[test]
fn the_log_of_every_level_holds_no_text_of_a_refused_search_or_paste() {
    let log = install(Installed::Everything);
    refused_calls_with_planted_texts(&log);
}

/// Two people exchange cards and write to each other through the node; the
/// log of the whole run holds none of what they wrote or were called.
fn two_people_write_and_the_log_holds_none_of_it(log: &Log) {
    let node = node_address();
    let (_dir_a, ada, ada_username) = opened(&node, ADA);
    let (_dir_b, bruno, bruno_username) = opened(&node, BRUNO);
    let (ada_card, bruno_card) = (card_of(&ada), card_of(&bruno));
    let ada_key = add_by_card(&bruno, &ada_card).contact.account;
    let bruno_key = add_by_card(&ada, &bruno_card).contact.account;
    let sent = send(&ada, bruno_key, MESSAGE);
    assert!(sent.is_ok(), "{sent:?}");
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    let answered = send(&bruno, ada_key, REPLY);
    assert!(answered.is_ok(), "{answered:?}");
    wait_for_message(&ada, bruno_key, Duration::from_secs(90));
    drop(ada);
    drop(bruno);
    let planted = [
        MESSAGE,
        REPLY,
        ADA,
        BRUNO,
        ada_username.as_str(),
        bruno_username.as_str(),
        ada_card.as_str(),
        bruno_card.as_str(),
    ];
    assert_eq!(leaks(&log.text(), &planted), Vec::<String>::new());
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_log_the_client_installs_holds_nothing_two_people_wrote_or_were_called() {
    let log = install(Installed::Client);
    two_people_write_and_the_log_holds_none_of_it(&log);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_log_of_every_level_holds_nothing_two_people_wrote_or_were_called() {
    let log = install(Installed::Everything);
    two_people_write_and_the_log_holds_none_of_it(&log);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_person_publishes_the_own_profile_and_a_contact_reads_it_with_no_picture_bytes() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");

    // The first run signed the name and no bio, and no picture.
    let first = block_on(ada.chat.own_profile())
        .expect("the own profile is read")
        .expect("the first run published a profile");
    assert_eq!(first.name.text(), "Ada Lovelace");
    assert!(first.bio.is_empty());
    assert_eq!(
        (first.avatar, first.banner),
        (PictureState::Absent, PictureState::Absent)
    );

    // An edit is published as typed, and the next read gives it back.
    let typed = ProfileEntry {
        name: DisplayName::typed("Ada King".to_owned()),
        bio: BioText::typed("Analytical engines.\nTea.".to_owned()),
    };
    let saved = block_on(ada.chat.publish_profile(&typed)).expect("the edit is published");
    assert_eq!(saved.name.text(), "Ada King");
    assert_eq!(saved.bio.text(), "Analytical engines.\nTea.");
    assert_eq!(block_on(ada.chat.own_profile()), Ok(Some(saved.clone())));

    // A contact added by card has the profile read at its nodes.
    let ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let ada_key = ada_at_bruno.contact.account;
    let seen = block_on(bruno.chat.contact_profile(ada_key))
        .expect("the profile of the contact is read")
        .expect("the contact published one");
    assert_eq!(seen.name.text(), "Ada King");
    assert_eq!(seen.bio.text(), "Analytical engines.\nTea.");
    assert_eq!(
        (seen.avatar, seen.banner),
        (PictureState::Absent, PictureState::Absent)
    );
    assert_eq!(
        block_on(bruno.chat.contact_profile(ada_key)),
        Ok(Some(seen))
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn each_refusal_of_a_card_a_search_and_a_profile_is_typed_and_a_damaged_store_is_a_store_fault() {
    let node = node_address();
    let (dir, ada, ada_name) = opened(&node, "Ada Lovelace");
    a_card_or_a_search_is_refused_with_its_type(&ada, &ada_name);
    let (_dir_b, bruno, bruno_name) = opened(&node, "Bruno Diaz");

    let with_bio = |bio: String| ProfileEntry {
        name: DisplayName::typed("Ada King".to_owned()),
        bio: BioText::typed(bio),
    };

    // The account library refuses the text, and the profile stays as it was.
    let before = block_on(ada.chat.own_profile()).expect("the own profile is read");
    assert_eq!(
        block_on(ada.chat.publish_profile(&with_bio("a".repeat(200)))),
        Err(ProfileFault::Refused)
    );
    assert_eq!(block_on(ada.chat.own_profile()), Ok(before));

    // Ada reads a card and finds the account of it, and adds neither yet.
    let card = PastedCard::new(card_of(&bruno));
    let read = block_on(ada.chat.read_card(&card)).expect("the card is read");
    let found = search(&ada, &bruno_name);
    assert_eq!(found.first().map(|one| one.account), Some(read.account));

    // The file of the open store is overwritten: its pages authenticate no more.
    let database = dir.path().join(PROFILE_DATABASE_FILE);
    let length = files::read(&database).expect("the store is a file").len();
    files::write(&database, vec![0xA5; length]).expect("the store is overwritten");
    assert_eq!(block_on(ada.chat.own_profile()), Err(ProfileFault::Store));
    assert_eq!(
        block_on(ada.chat.publish_profile(&with_bio("Tea.".to_owned()))),
        Err(ProfileFault::Store)
    );
    // An add fails there too, and the contact list that would say whether the
    // contact was kept cannot be read either: the app does not say that it was not.
    let by_card = block_on(ada.chat.add_card(read.account));
    assert_eq!(by_card.err(), Some(AddFault::NotKnown));
    let by_username = block_on(ada.chat.add_found(read.account));
    assert_eq!(by_username.err(), Some(AddFault::NotKnown));
}
