// SPDX-License-Identifier: AGPL-3.0-only
//! The real chat backend, on the account library.
//!
//! Without a node: the runtime starts with no account, refuses a start it has
//! no account for, and its drop returns once its thread has ended.
//!
//! With a node (`#[ignore]`, run with `--ignored`): one account is made by
//! the real first-run backend and its first send is lost; after a restart it
//! opens as not finished, is sent again, handed to the chat runtime by
//! "Open Pigeon Swarm", and opened there; the shell reads its own name back.
//! Two and three accounts add each other by card, by name and by full username,
//! and compare their safety numbers through the account library. An account that
//! wrote a message is closed, opened again by its password, given its node after
//! the unlock, and reads the message back.
//! The address of the node comes from the file named by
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
//! as that script does.
//! The tests that open a profile fail with the `TargetRefused` state on a
//! target the platform gate does not admit.

use std::path::Path;
use std::time::{Duration, Instant};

use pigeon_client::backend::Backends;
use pigeon_client::backend::sdk_first_run::PROFILE_DATABASE_FILE;
use pigeon_client::port::chat::{
    AccountKey, AddFault, Added, AliasFault, ChatEvent, ContactsPort, DeleteFault, Delivery,
    Direction, FindFault, Findable, Found, LinkState, ListFault, LocalNameText, MessageText,
    NodeAnswer, NumberFault, PasteFault, PastedCard, Route, SearchText, SessionPort, StartFault,
    StartReport, TalkPort, Trust, TypedNumber,
};
use pigeon_client::port::devices::DeviceState;
use pigeon_client::port::first_run::{
    AfterPublish, DisplayName, FirstRunBackend, OpenAppFault, ProfileStart, PublishFailure,
    PublishFault, SendAgainFault, Unfinished, UnlockAnswer, UnlockPolicy,
};
use pigeon_client::port::profile::{BioText, PictureState, ProfileEntry, ProfileFault};
use pigeon_client::secret::SecretText;
use pigeon_sdk::handle::{FullHandle, HandleSuffix};
use pigeon_sdk::new_device_draft::ProfileEnvironment;
use pigeon_sdk::{OpenedAccount, ProfileError};
use pigeon_test_support::files;

mod support;

use support::log::{HEX_RUN_LIMIT, Installed, Log, install, leaks};
use support::relay::Relay;
use support::{
    PASSWORD, add_by_card, block_on, block_on_for, card_of, create, folder, fresh_username,
    node_address, open_and_name, opened, start, use_node, wait_for_message,
};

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
    files::read_dir(dir).map_or(usize::MAX, Iterator::count)
}

#[test]
fn starting_and_dropping_the_backends_touches_no_file() {
    let dir = folder();
    drop(start(dir.path()));
    assert_eq!(entry_count(dir.path()), 0);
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
    let kept = create(&first.first_run, relay.address());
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
    assert_eq!(report.me.username.as_deref(), Some(username.as_str()));
    assert_eq!(report.me.findable, Findable::ByName);
    assert_eq!(report.contacts.rows.len(), 0);
    assert_eq!(report.contacts.unreadable, 0);
    // The devices of a new account: this device is the one active key, and its
    // fingerprint is four groups of four symbols apart by a dash.
    let devices = block_on(backends.chat.own_devices()).expect("the devices are read");
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert!(devices[0].this_device, "{devices:?}");
    assert_eq!(devices[0].state, DeviceState::Active);
    let groups: Vec<&str> = devices[0].fingerprint.text().split('-').collect();
    assert_eq!(groups.len(), 4, "{devices:?}");
    assert!(groups.iter().all(|group| group.len() == 4), "{devices:?}");
    // A second start keeps the inbox it has.
    assert!(block_on(backends.chat.start()).is_ok());
    assert_eq!(
        block_on(backends.chat.contacts(None, 0)).map(|page| page.rows.len()),
        Ok(0)
    );

    // The inbox loop runs: for several receive windows the runtime names the
    // own node once, reports no outage and does not end. (A message received
    // end to end is stage 3.)
    let mut own_node = Vec::new();
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match block_on_for(backends.chat.next_event(), left) {
            None => break,
            Some(Some(ChatEvent::Link(LinkState::Connected))) => {}
            Some(Some(ChatEvent::OwnNode { node, answer, .. })) => {
                own_node.push((node, answer));
            }
            Some(event) => panic!("the inbox loop reported {event:?}"),
        }
    }
    assert_eq!(own_node, [(node, NodeAnswer::Itself)]);

    // The quit: the drop stops the inbox loop and the tick, stops the re-check
    // and closes the account before it returns.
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
    block_on(backends.chat.add_found(account))
}

/// Locks the account of `backends` and opens it again on `node`, so nothing
/// of its first session is left: what the shell shows then.
fn locked_and_opened_again(backends: &Backends, node: &str) -> StartReport {
    block_on(backends.chat.lock());
    let _ = block_on(backends.first_run.profile_start());
    let node = use_node(&backends.first_run, node);
    let password = SecretText::from_field(PASSWORD.to_owned());
    let unlocked = block_on(backends.first_run.unlock(password, UnlockPolicy::Checked));
    assert!(unlocked.is_ok(), "{unlocked:?}");
    assert_eq!(block_on(backends.first_run.open_unlocked(&node)), Ok(()));
    match block_on(backends.chat.start()) {
        Ok(report) => report,
        Err(fault) => panic!("the account did not open again: {fault:?}"),
    }
}

/// Checks what `ada`, whose full username is `ada_full`, sees when she adds
/// `cy`, whose signed name draws nothing, by the full username of `cy_name`;
/// the card of the add.
fn cy_is_added_by_full_username(
    ada: &Backends,
    ada_full: &str,
    cy: &Backends,
    cy_name: &str,
    node: &str,
) -> Added {
    let cy_key = own_account(cy);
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
    let expected = [(cy_key, Route::HeldOnly, Trust::NotVerified)];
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
    let expected = [(cy_key, Route::PeerCard, Trust::NotVerified)];
    let again = add_by_full_username(ada, &cy_full.to_lowercase(), cy_key);
    assert_eq!(again.map(|added| added.number), Ok(added.number.clone()));
    assert_eq!(listed(ada), expected);

    // The name of Cy with the part of another account is nobody, and the own
    // full username is the own account, which is no contact.
    let Some((_, ada_part)) = ada_full.split_once('#') else {
        panic!("no full username");
    };
    assert_eq!(search(ada, &format!("{cy_name}#{ada_part}")), []);
    let own = add_by_full_username(ada, ada_full, own_account(ada));
    assert_eq!(own.err(), Some(AddFault::OwnAccount));
    assert_eq!(listed(ada), expected);
    added
}

/// The own account of `backends`.
fn own_account(backends: &Backends) -> AccountKey {
    match block_on(backends.chat.start()) {
        Ok(report) => report.me.account,
        Err(fault) => panic!("the own account was not read: {fault:?}"),
    }
}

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

    // Ada adds Cy by the full username, and computes the same number.
    let ada_full = full_username(one.account, &ada_name);
    let cy_key = own_account(&cy);
    let cy_at_ada = cy_is_added_by_full_username(&ada, &ada_full, &cy, &cy_name, &node);
    assert_eq!(cy_at_ada.number, added.number);

    // The refusals, each typed.
    let padded = format!("a{ada_full}{}", " ".repeat(128));
    let misnamed = ada_full.replacen(&ada_name, "Not A Name", 1);
    for (bad, fault) in [
        ("Not A Name".to_owned(), FindFault::Format),
        (padded, FindFault::Format),
        (misnamed, FindFault::Format),
        (format!("{ada_name}#abcd"), FindFault::Suffix),
        (format!("{ada_full}#"), FindFault::Suffix),
    ] {
        let refused = block_on(cy.chat.search(&SearchText::new(bad.clone())));
        assert_eq!(refused, Err(fault), "{bad:?}");
    }
    let not_card = PastedCard::new("hello".to_owned());
    assert_eq!(
        block_on(cy.chat.read_card(&not_card)),
        Err(PasteFault::NotACard)
    );
    let own = add_by_card_fault(&cy, &card_of(&cy));
    assert_eq!(own, AddFault::OwnAccount);
    // The last search of Ada found another account.
    assert_eq!(
        block_on(ada.chat.add_found(cy_key)).err(),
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

/// The interval at which the inbox loop asks the node again while the notify
/// stream is down (`FALLBACK_POLL_INTERVAL` of the chat runtime, which is not
/// public). A message that reaches an inbox sooner than this was not found by
/// a poll.
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(1);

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
    let first = block_on(
        ada.chat
            .send(bruno_key, MessageText::new("first".to_owned())),
    );
    assert!(first.is_ok(), "{first:?}");
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));

    let second = block_on(
        ada.chat
            .send(bruno_key, MessageText::new("second".to_owned())),
    );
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
    match OpenedAccount::open_in(
        &database,
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
        None,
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
    let checked = use_node(&again.first_run, &node);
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

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_locked_account_is_closed_and_opens_again_on_the_same_runtime_and_receives() {
    let node = node_address();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let bruno_card = card_of(&bruno);
    let ada_key = add_by_card(&bruno, &card_of(&ada)).contact.account;
    let bruno_key = add_by_card(&ada, &bruno_card).contact.account;
    let before = block_on(
        ada.chat
            .send(bruno_key, MessageText::new("before the lock".to_owned())),
    );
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
    let checked = use_node(&ada.first_run, &node);
    let unlocked = block_on(ada.first_run.unlock(
        SecretText::from_field(PASSWORD.to_owned()),
        UnlockPolicy::Checked,
    ));
    assert!(unlocked.is_ok(), "{unlocked:?}");
    assert_eq!(block_on(ada.first_run.open_unlocked(&checked)), Ok(()));
    let report = match block_on(ada.chat.start()) {
        Ok(report) => report,
        Err(fault) => panic!("the chat runtime did not open the account again: {fault:?}"),
    };
    let name = report.me.name.as_ref().map(|name| name.text().to_owned());
    assert_eq!(name.as_deref(), Some("Ada Lovelace"));
    let after = block_on(
        bruno
            .chat
            .send(ada_key, MessageText::new("after the unlock".to_owned())),
    );
    assert!(after.is_ok(), "{after:?}");
    // The new session confirms its held contacts, so the message comes named:
    // the inbox loop of the new session read it from the node and knows Bruno.
    wait_for_message(&ada, bruno_key, Duration::from_secs(90));
    drop(ada);
    assert_lock_free(dir_a.path());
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
/// A full username and a card text that nobody of these tests has.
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
    let sent = block_on(
        ada.chat
            .send(bruno_key, MessageText::new(MESSAGE.to_owned())),
    );
    assert!(sent.is_ok(), "{sent:?}");
    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    let answered = block_on(bruno.chat.send(ada_key, MessageText::new(REPLY.to_owned())));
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

    // A contact added by card reads the profile at the nodes of the card.
    let ada_at_bruno = add_by_card(&bruno, &card_of(&ada));
    let ada_key = ada_at_bruno.contact.account;
    let seen = block_on(bruno.chat.refresh_contact_profile(ada_key))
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
fn a_bio_over_the_limit_is_refused_and_a_damaged_store_is_a_store_fault() {
    let node = node_address();
    let (dir, ada, _) = opened(&node, "Ada Lovelace");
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

    // The file of the open store is overwritten: its pages authenticate no more.
    let database = dir.path().join(PROFILE_DATABASE_FILE);
    let length = files::read(&database).expect("the store is a file").len();
    files::write(&database, vec![0xA5; length]).expect("the store is overwritten");
    assert_eq!(block_on(ada.chat.own_profile()), Err(ProfileFault::Store));
    assert_eq!(
        block_on(ada.chat.publish_profile(&with_bio("Tea.".to_owned()))),
        Err(ProfileFault::Store)
    );
}
