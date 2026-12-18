// SPDX-License-Identifier: AGPL-3.0-only
//! The real chat backend, on the account library.
//!
//! Without a node: the runtime starts with no account, refuses a start it has
//! no account for, and its drop returns once its thread has ended.
//!
//! With a node (`#[ignore]`, run with `--ignored`): one account is made and
//! published by the real first-run backend, handed to the chat runtime by
//! "Open Pigeon Swarm", and opened there; the shell reads its own name back.
//! Two and three accounts add each other by card and by name, and compare
//! their safety numbers through the account library. An account that wrote a
//! message is closed, opened again by its password, given its node after the
//! unlock, and reads the message back.
//! The address of the node comes from the file named by
//! `PIGEON_CLIENT_NODE_FILE` (a test input, not a setting of the client).
//! The tests that open a profile fail with the `TargetRefused` state on a
//! target the platform gate does not admit.

use std::path::Path;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::{Duration, Instant};

use pigeon_client::backend::sdk_first_run::{PROFILE_DATABASE_FILE, SdkFirstRunBackend};
use pigeon_client::backend::{self, Backends};
use pigeon_client::port::chat::{
    AccountKey, AddFault, AliasFault, ChatBackend, ChatEvent, DeleteFault, Delivery, Direction,
    FindFault, Findable, LinkState, ListFault, LocalNameText, MessageText, NumberFault, PasteFault,
    PastedCard, Route, SearchText, StartFault, Trust, TypedNumber,
};
use pigeon_client::port::first_run::{
    DisplayName, Findability, FirstRunBackend, GroupCheck, LowerTierChoice, OpenAppFault,
    ProfileStart, ProtectRefusal, UnlockPolicy, UsernameText,
};
use pigeon_client::secret::SecretText;
use pigeon_sdk::new_device_draft::ProfileEnvironment;
use pigeon_sdk::{Profile, ProfileError};

/// The password of the profiles these tests make.
const PASSWORD: &str = "four random words typed here";

/// The variable that names the file with the address of the node.
const NODE_FILE: &str = "PIGEON_CLIENT_NODE_FILE";

/// Wakes the thread that waits for a future.
struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `future` to its end on this thread, as the UI runtime does in the
/// window.
fn block_on<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        std::thread::park();
    }
}

/// Polls `future` on this thread until it answers or `wait` has passed;
/// `None` when it did not answer in time.
fn block_on_for<T>(future: impl Future<Output = T>, wait: Duration) -> Option<T> {
    let deadline = Instant::now() + wait;
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return Some(value);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::park_timeout(left);
    }
}

/// A new, empty folder that the start accepts and that is removed when the
/// test ends.
fn folder() -> tempfile::TempDir {
    match pigeon_platform::data_dir::private_tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("no temporary folder: {error}"),
    }
}

/// Both backends for the profile folder `dir`.
fn start(dir: &Path) -> Backends {
    match backend::start(dir.to_path_buf()) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    }
}

/// Drops `backends` and gives how long the drop took.
fn timed_drop(backends: Backends) -> Duration {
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
        Err(ListFault::Unclassified)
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

/// How many entries `dir` holds.
fn entry_count(dir: &Path) -> usize {
    pigeon_test_support::files::read_dir(dir).map_or(usize::MAX, Iterator::count)
}

#[test]
fn starting_and_dropping_the_backends_touches_no_file() {
    let dir = folder();
    drop(start(dir.path()));
    assert_eq!(entry_count(dir.path()), 0);
}

/// The address of the node, from the file named by [`NODE_FILE`].
fn node_address() -> String {
    let Some(file) = std::env::var_os(NODE_FILE) else {
        panic!("{NODE_FILE} is not set: the test needs the address of a node");
    };
    match pigeon_test_support::files::read_to_string(&file) {
        Ok(text) => text.trim().to_owned(),
        Err(error) => panic!("the node file cannot be read: {error}"),
    }
}

/// A username of 10 lowercase characters that no other run takes.
fn fresh_username() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let mut value = nanos ^ u128::from(std::process::id());
    let mut name = String::from("pc");
    for _ in 0..8 {
        let letter = u8::try_from(value % 26).unwrap_or(0);
        name.push(char::from(b'a' + letter));
        value /= 26;
    }
    name
}

/// Makes and publishes an account with `first_run` on `node`, with the
/// display name `display` and the username `username`, findable by name.
fn create_and_publish(first_run: &SdkFirstRunBackend, node: &str, display: &str, username: &str) {
    assert_eq!(block_on(first_run.profile_start()), ProfileStart::Fresh);
    let node = match first_run.check_node_address(node) {
        Ok(node) => node,
        Err(refusal) => panic!("the node address was refused: {refusal:?}"),
    };
    let password = || SecretText::from_field(PASSWORD.to_owned());
    let mut choice = LowerTierChoice::FollowSelection;
    match block_on(first_run.set_password(password(), choice)) {
        Ok(()) => {}
        Err(ProtectRefusal::KeyStoreTemporary) => {
            choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
            assert_eq!(block_on(first_run.set_password(password(), choice)), Ok(()));
        }
        Err(refusal) => panic!("the password step answered {refusal:?}"),
    }
    let mut groups = Vec::new();
    let asked = match first_run.reveal_seed(&mut |sheet| {
        groups = sheet.groups().map(|group| group.data.to_owned()).collect();
    }) {
        Ok(asked) => asked,
        Err(fault) => panic!("no seed was shown: {fault:?}"),
    };
    let answer = SecretText::from_field(groups[usize::from(asked.number()) - 1].clone());
    assert_eq!(first_run.confirm_group(answer), Ok(GroupCheck::Matched));
    let created = block_on(first_run.create_profile(choice));
    assert!(created.is_ok(), "{created:?}");
    assert_eq!(block_on(first_run.publish(&node)), Ok(()));
    let opened = block_on(first_run.open_session());
    assert!(opened.is_ok(), "{opened:?}");
    let name = DisplayName::typed(display.to_owned());
    assert_eq!(block_on(first_run.publish_display_name(&name)), Ok(()));
    let username = UsernameText::typed(username.to_owned());
    assert_eq!(
        block_on(first_run.publish_username(&username, Findability::ByName)),
        Ok(())
    );
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn open_pigeon_swarm_hands_the_account_to_the_chat_runtime_which_opens_it_on_the_node() {
    let node = node_address();
    let dir = folder();
    let backends = start(dir.path());
    let username = fresh_username();
    create_and_publish(&backends.first_run, &node, "Sam Rivera", &username);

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
    assert_eq!(report.me.username.as_deref(), Some(username.as_str()));
    assert_eq!(report.me.findable, Findable::ByName);
    assert_eq!(report.contacts.rows.len(), 0);
    assert_eq!(report.contacts.unreadable, 0);
    // A second start keeps the inbox it has.
    assert!(block_on(backends.chat.start()).is_ok());
    assert_eq!(
        block_on(backends.chat.contacts(None, 0)).map(|page| page.rows.len()),
        Ok(0)
    );

    // The inbox loop runs: for several receive windows the runtime reports no
    // outage and does not end. (A message received end to end is stage 3.)
    let mut next = backends.chat.next_event();
    let event = block_on_for(next.as_mut(), Duration::from_secs(8));
    assert!(
        matches!(
            event,
            None | Some(Some(ChatEvent::Link(LinkState::Connected)))
        ),
        "the inbox loop reported {event:?}"
    );
    drop(next);

    // The quit: the drop stops the inbox loop and the tick, stops the re-check
    // and closes the account before it returns.
    drop(backends);
    assert_lock_free(dir.path());
}

/// An account of `display` made, published and opened by the chat runtime
/// on `node`: its folder, its backends and its username.
fn opened(node: &str, display: &str) -> (tempfile::TempDir, Backends, String) {
    let dir = folder();
    let backends = start(dir.path());
    let username = fresh_username();
    create_and_publish(&backends.first_run, node, display, &username);
    assert_eq!(block_on(backends.first_run.open_app()), Ok(()));
    let started = block_on(backends.chat.start());
    assert!(started.is_ok(), "{started:?}");
    (dir, backends, username)
}

/// The text of the own card of `backends`, as the person copies it.
fn card_of(backends: &Backends) -> String {
    match block_on(backends.chat.own_card()) {
        Ok(card) => card.as_text().to_owned(),
        Err(fault) => panic!("no own card: {fault:?}"),
    }
}

/// `backends` reads the pasted `card` and adds its account; the account.
fn add_by_card(backends: &Backends, card: &str) -> pigeon_client::port::chat::Added {
    let pasted = PastedCard::new(format!("  {card}\n"));
    let read = match block_on(backends.chat.read_card(&pasted)) {
        Ok(read) => read,
        Err(fault) => panic!("the card was not read: {fault:?}"),
    };
    match block_on(backends.chat.add_card(read.account)) {
        Ok(added) => {
            assert_eq!(added.contact.account, read.account);
            added
        }
        Err(fault) => panic!("the card was not added: {fault:?}"),
    }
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
    assert_eq!(ada_at_bruno.contact.name.text(), "Ada Lovelace");
    assert_eq!(bruno_at_ada.contact.name.text(), "Bruno Diaz");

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

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_person_found_by_name_is_added_and_every_refusal_is_typed() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");

    let found = match block_on(cy.chat.search(&SearchText::new(ada_name.clone()))) {
        Ok(found) => found,
        Err(fault) => panic!("the search failed: {fault:?}"),
    };
    let one = found
        .iter()
        .find(|entry| entry.username.text() == ada_name)
        .unwrap_or_else(|| panic!("the search did not find the name: {found:?}"));
    let added = match block_on(cy.chat.add_found(one.account)) {
        Ok(added) => added,
        Err(fault) => panic!("the result was not added: {fault:?}"),
    };
    assert_eq!(added.contact.account, one.account);
    assert_eq!(
        added.username.as_ref().map(|name| name.text().to_owned()),
        Some(ada_name.clone())
    );
    assert_eq!(added.contact.trust, Trust::NotVerified);
    assert_eq!(added.number.groups().len(), 12);
    assert_eq!(listed_trust(&cy, one.account), Some(Trust::NotVerified));
    // Ada computes the same number for Cy once she holds Cy too.
    let cy_at_ada = add_by_card(&ada, &card_of(&cy));
    assert_eq!(cy_at_ada.number, added.number);

    // The refusals, each typed.
    let full = SearchText::new(format!("{ada_name}#abcd"));
    assert_eq!(block_on(cy.chat.search(&full)), Err(FindFault::FullHandle));
    let bad = SearchText::new("Not A Name".to_owned());
    assert_eq!(block_on(cy.chat.search(&bad)), Err(FindFault::Format));
    let not_card = PastedCard::new("hello".to_owned());
    assert_eq!(
        block_on(cy.chat.read_card(&not_card)),
        Err(PasteFault::NotACard)
    );
    let own = add_by_card_fault(&cy, &card_of(&cy));
    assert_eq!(own, AddFault::OwnAccount);
    let never_read = cy_at_ada.contact.account;
    assert_eq!(
        block_on(ada.chat.add_found(never_read)).err(),
        Some(AddFault::Gone)
    );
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

/// The route the contact list of `backends` shows for `account`.
fn listed_route(backends: &Backends, account: AccountKey) -> Option<Route> {
    let page = block_on(backends.chat.contacts(None, 0)).ok()?;
    page.rows
        .iter()
        .find(|row| row.account == account)
        .map(|row| row.route)
}

/// The rows the contact list of `backends` shows, in its order: each account
/// with its route and its trust.
fn listed(backends: &Backends) -> Vec<(AccountKey, Route, Trust)> {
    match block_on(backends.chat.contacts(None, 0)) {
        Ok(page) => page
            .rows
            .iter()
            .map(|row| (row.account, row.route, row.trust))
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
        Ok(added) => added.contact.account,
        Err(fault) => panic!("the result was not added: {fault:?}"),
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_list_holds_the_stored_contacts_once_each_with_their_route_and_name() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, bruno_name) = opened(&node, "Bruno Diaz");
    let (_dir_c, cy, _) = opened(&node, "Cy Young");

    assert_eq!(listed(&ada), []);
    // Cy by the card he issued: confirmed, and a message can go to him.
    let cy_key = add_by_card(&ada, &card_of(&cy)).contact.account;
    // Bruno by name: held with no card he issued, so not confirmed and paused.
    let bruno_key = add_by_name(&ada, &bruno_name);
    let mut rows = listed(&ada);
    rows.sort_by_key(|row| row.0.bytes().to_owned());
    let mut expected = [
        (cy_key, Route::PeerCard, Trust::NotVerified),
        (bruno_key, Route::HeldOnly, Trust::NotVerified),
    ];
    expected.sort_by_key(|row| row.0.bytes().to_owned());
    assert_eq!(rows, expected);
    // Bruno's profile is not fetched with no target: the row shows the
    // username Ada found him by, never his account in hex.
    assert_eq!(listed_name(&ada, bruno_key), Some(bruno_name.clone()));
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
    // Added again, the contact has no name of the user's own.
    let again = add_by_card(&ada, &card_of(&cy)).contact.account;
    assert_eq!(
        listed_names(&ada, again),
        Some(("Cy Young".to_owned(), None))
    );
}

/// Waits up to `wait` for the event that says a message of `from` was
/// stored; every other event is passed over, except a message the runtime
/// could not name or store, which fails the test with what it was.
fn wait_for_message(backends: &Backends, from: AccountKey, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no message arrived in {wait:?}");
        let mut next = backends.chat.next_event();
        match block_on_for(next.as_mut(), left) {
            Some(Some(ChatEvent::Received { from: sender })) if sender == from => return,
            Some(Some(
                ChatEvent::Link(_) | ChatEvent::Delivery { .. } | ChatEvent::Received { .. },
            )) => {}
            Some(Some(
                other @ (ChatEvent::Unnamed { .. } | ChatEvent::ReceivedNotSaved { .. }),
            )) => {
                panic!("the message arrived as {other:?}")
            }
            Some(None) => panic!("the runtime ended while a message was awaited"),
            None => panic!("no message arrived in {wait:?}"),
        }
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

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_contact_held_by_name_is_written_to_at_the_target_the_library_makes_of_it() {
    let node = node_address();
    let (_dir_a, ada, ada_name) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");

    // Bruno holds Ada by name: no card she issued, so the library makes the
    // target and the message goes through her introduction queue, never to a
    // mailbox node nobody named.
    let ada_key = add_by_name(&bruno, &ada_name);
    assert_eq!(listed_route(&bruno, ada_key), Some(Route::HeldOnly));
    let sent = match block_on(
        bruno
            .chat
            .send(ada_key, MessageText::new("before the card".to_owned())),
    ) {
        Ok(sent) => sent,
        Err(fault) => panic!("the message to a contact held by name was not sent: {fault:?}"),
    };
    assert!(
        matches!(sent.delivery, Delivery::Sent | Delivery::Waiting),
        "{sent:?}"
    );
    assert_eq!(
        history(&bruno, ada_key),
        [(Direction::Sent, "before the card".to_owned())]
    );
    drop(ada);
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
    assert_eq!(listed_route(&bruno, ada_key), Some(Route::HeldOnly));
    assert_eq!(history(&bruno, ada_key), Vec::<(Direction, String)>::new());

    // They exchange the cards they issued themselves.
    let ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let bruno_at_ada = add_by_card(&ada, &card_of(&bruno));
    assert_eq!(ada_at_bruno.contact.account, ada_key);
    assert_eq!(ada_at_bruno.contact.route, Route::PeerCard);
    assert_eq!(listed_route(&bruno, ada_key), Some(Route::PeerCard));
    let bruno_key = bruno_at_ada.contact.account;

    // Ada writes; the node takes it; Bruno's inbox loop stores it.
    let planted = "<b>hi</b> https://planted.example \u{202e}olleh";
    let sent = match block_on(
        ada.chat
            .send(bruno_key, MessageText::new(planted.to_owned())),
    ) {
        Ok(sent) => sent,
        Err(fault) => panic!("Ada's message was not sent: {fault:?}"),
    };
    assert_eq!(sent.delivery, Delivery::Sent);
    assert!(sent.row.is_some(), "the send has no row: {sent:?}");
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
    let answered = block_on(bruno.chat.send(ada_key, MessageText::new(reply.to_owned())));
    assert!(answered.is_ok(), "{answered:?}");
    wait_for_message(&ada, bruno_key, Duration::from_secs(90));
    assert_eq!(
        history(&ada, bruno_key),
        [
            (Direction::Sent, planted.to_owned()),
            (Direction::Received, reply.to_owned()),
        ]
    );
}

/// The lock of the profile in `dir` is free: the library opens it, and the
/// open is closed again at once. Any refusal fails, not only `AlreadyOpen`:
/// a profile that does not open proves nothing about its lock.
fn assert_lock_free(dir: &Path) {
    let database = dir.join(PROFILE_DATABASE_FILE);
    match Profile::open_existing_in(
        &database,
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
    ) {
        Ok(again) => drop(again),
        Err(ProfileError::AlreadyOpen) => panic!("the lock of the profile is still held"),
        Err(refused) => panic!("the profile did not open again: {refused:?}"),
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_account_opened_again_by_its_password_and_given_its_node_reads_its_history() {
    let node = node_address();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let bruno_card = card_of(&bruno);
    let _ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let bruno_key = add_by_card(&ada, &bruno_card).contact.account;
    let planted = "written before the quit";
    let sent = block_on(
        ada.chat
            .send(bruno_key, MessageText::new(planted.to_owned())),
    );
    assert!(sent.is_ok(), "{sent:?}");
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
    let checked = match again.first_run.check_node_address(&node) {
        Ok(checked) => checked,
        Err(refusal) => panic!("the node address was refused: {refusal:?}"),
    };
    assert_eq!(
        block_on(again.first_run.open_unlocked(&checked)),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(block_on(again.chat.start()), Err(StartFault::NotOpen));

    // The right password opens it; the node step names the node; the app
    // takes the account and opens it on that node.
    let unlocked = block_on(again.first_run.unlock(
        SecretText::from_field(PASSWORD.to_owned()),
        UnlockPolicy::Checked,
    ));
    assert!(unlocked.is_ok(), "{unlocked:?}");
    assert_eq!(block_on(again.first_run.open_unlocked(&checked)), Ok(()));
    let report = match block_on(again.chat.start()) {
        Ok(report) => report,
        Err(fault) => panic!("the chat runtime did not open the account: {fault:?}"),
    };
    let name = report.me.name.as_ref().map(|name| name.text().to_owned());
    assert_eq!(name.as_deref(), Some("Ada Lovelace"));
    // The list the profile kept shows the contact with the name it signed. It holds no card
    // the contact issued in this run, so a message cannot go to it, and its history is read.
    assert_eq!(report.contacts.unreadable, 0);
    assert_eq!(report.contacts.more, None);
    let reopened: Vec<_> = report
        .contacts
        .rows
        .iter()
        .map(|row| (row.account, row.name.text().to_owned(), row.route))
        .collect();
    assert_eq!(
        reopened,
        [(bruno_key, "Bruno Diaz".to_owned(), Route::HeldOnly)]
    );
    assert_eq!(
        history(&again, bruno_key),
        [(Direction::Sent, planted.to_owned())]
    );
    drop(again);
    assert_lock_free(dir_a.path());
}
