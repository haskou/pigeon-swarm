// SPDX-License-Identifier: AGPL-3.0-only
//! The name a row of the contact list shows, and the new tries of the confirms
//! that failed, on a paused clock.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use tokio::time::{Instant, sleep, timeout};

use super::{
    Confirm, Contact, NewTries, fetch_once, known_by, names_of, record_confirm, shown_name,
};
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::removal::tests::{Idle, hold};
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of, number_of};
use crate::backend::chat::tick::{PERIOD, every};
use crate::backend::settings::LibrarySettings;
use crate::port::chat::ContactName;
use crate::port::doubles::chat::{account_number, key};
use crate::port::first_run::AccountNumber;

fn username() -> ContactName {
    ContactName::chosen("ada".to_owned())
}

/// A name the contact chose.
fn theirs(name: &str) -> ContactName {
    ContactName::of_another(name.to_owned(), false)
}

fn number() -> AccountNumber {
    account_number(1)
}

#[test]
fn the_name_a_contact_signed_comes_first() {
    assert_eq!(
        shown_name(Some("Ada Lovelace"), theirs, Some(&username()), &number()),
        ContactName::chosen("Ada Lovelace".to_owned())
    );
}

#[test]
fn a_contact_found_by_name_that_signed_none_shows_its_username() {
    // It has no signed name on this device: the username of the search
    // stands in.
    assert_eq!(
        shown_name(None, theirs, Some(&username()), &number()),
        username()
    );
    assert_eq!(
        shown_name(Some(""), theirs, Some(&username()), &number()),
        username()
    );
}

#[test]
fn with_no_name_at_all_the_account_number_stands_in() {
    assert_eq!(
        shown_name(None, theirs, None, &number()),
        ContactName::unnamed(&number())
    );
    assert_eq!(
        shown_name(Some(""), theirs, None, &number()),
        ContactName::unnamed(&number())
    );
}

/// The account number of another person, signed as a display name.
const OTHER_NUMBER: &str = "JV6E HKKS AQK6 QR9H";

/// The same number as a username, which the username rules let through.
fn number_as_username() -> ContactName {
    ContactName::chosen("jv6e.hkks.aqk6.qr9h".to_owned())
}

#[test]
fn a_contact_never_shows_a_username_in_the_form_of_an_account_number() {
    let row = shown_name(None, theirs, Some(&number_as_username()), &number());
    assert_eq!(row, ContactName::unnamed(&number()));
    on_a_paused_clock(async {
        let person = account(1);
        let names = own(9).reserved;
        let chat = known_by(None, &names, &person, async || Some(number_as_username())).await;
        assert_eq!(chat, ContactName::unnamed(&number_of(&person)));
        // The control.
        let chat = known_by(None, &names, &person, async || Some(username())).await;
        assert_eq!(chat, username());
    });
}

#[test]
fn a_row_never_shows_a_signed_account_number_as_the_name() {
    let known = username();
    let row = |username| shown_name(Some(OTHER_NUMBER), theirs, username, &number());
    assert_eq!(row(Some(&known)), known);
    assert_eq!(row(None), ContactName::unnamed(&number()));
}

#[test]
fn the_answer_of_an_add_and_a_chat_never_show_a_signed_account_number_as_the_name() {
    on_a_paused_clock(async {
        let person = account(1);
        let reserved = own(9).reserved;
        let named = async |signed, username: Option<ContactName>| {
            known_by(signed, &reserved, &person, async || username).await
        };
        let unnamed = ContactName::unnamed(&number_of(&person));
        assert_eq!(named(Some(OTHER_NUMBER), None).await, unnamed);
        assert_eq!(
            named(Some(OTHER_NUMBER), Some(username())).await,
            username()
        );
        // The control.
        let ada = ContactName::chosen("Ada".to_owned());
        assert_eq!(named(Some("Ada"), Some(username())).await, ada);
    });
}

#[test]
fn a_name_like_the_app_is_marked_when_the_contact_chose_it_and_not_as_an_alias() {
    on_a_paused_clock(async {
        let (person, names) = (account(1), own(9).reserved);
        let app = "Pigeon Swarm";
        let known = known_by(Some(app), &names, &person, async || None).await;
        assert!(known.is_named() && known.imitates());
        let (name, chosen) = names_of(Some(app), known);
        assert!(!name.imitates());
        assert!(chosen.is_some_and(|chosen| chosen.imitates()));
    });
}

#[test]
fn an_alias_in_the_form_of_an_account_number_stays_the_name_the_user_gave() {
    let known = ContactName::chosen("Ada".to_owned());
    let (name, _) = names_of(Some(OTHER_NUMBER), known);
    assert_eq!(name, ContactName::chosen(OTHER_NUMBER.to_owned()));
}

/// Signed names with no character a reader sees: direction controls alone,
/// a zero width joiner, an ideographic space, a mix of them, the blank pattern
/// of Braille and the soft hyphen.
const BLANK: [&str; 8] = [
    "\u{2067}",
    "\u{202e}\u{2069}",
    "\u{200d}",
    "\u{3000}",
    "\u{feff}\u{2060}\u{200b}",
    " \u{2066} ",
    "\u{2800}",
    "\u{00ad}",
];

#[test]
fn a_signed_name_with_nothing_to_see_shows_the_username() {
    for blank in BLANK {
        assert_eq!(
            shown_name(Some(blank), theirs, Some(&username()), &number()),
            username(),
            "{blank:?}"
        );
    }
}

#[test]
fn a_signed_name_with_nothing_to_see_and_no_username_shows_the_account_number() {
    for blank in BLANK {
        assert_eq!(
            shown_name(Some(blank), theirs, None, &number()),
            ContactName::unnamed(&number()),
            "{blank:?}"
        );
    }
}

#[test]
fn a_signed_name_with_a_direction_control_and_a_letter_stays_the_signed_name() {
    assert_eq!(
        shown_name(Some("a\u{2067}"), theirs, Some(&username()), &number()),
        ContactName::chosen("a\u{2067}".to_owned())
    );
}

#[test]
fn the_name_the_user_gave_comes_first_and_the_name_the_contact_chose_stays_beside_it() {
    let known = ContactName::chosen("Ada".to_owned());
    let (name, chosen) = names_of(Some("Mum"), known.clone());
    assert_eq!(name, ContactName::chosen("Mum".to_owned()));
    assert_eq!(chosen, Some(known));
}

#[test]
fn a_contact_with_no_name_of_the_user_shows_the_name_it_is_known_by_and_nothing_beside_it() {
    let unnamed = ContactName::unnamed(&number());
    assert_eq!(names_of(None, unnamed.clone()), (unnamed, None));
}

#[test]
fn a_name_of_the_user_that_draws_nothing_is_no_name() {
    let known = ContactName::chosen("Ada".to_owned());
    for blank in ["", "\u{200b}"] {
        assert_eq!(
            names_of(Some(blank), known.clone()),
            (known.clone(), None),
            "{blank:?}"
        );
    }
}

/// Runs `test` on a runtime of one thread whose clock is paused.
fn on_a_paused_clock<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime for the test")
        .block_on(test)
}

/// A runtime whose session holds the contacts 1 to `contacts`, whose profiles
/// were not asked for yet.
fn holding(contacts: u8) -> SharedState<Idle> {
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let (sender, _events) = tokio::sync::mpsc::unbounded_channel();
    let shared = Shared::<Idle>::new(sender, library);
    let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9));
    for contact in 1..=contacts {
        hold(&mut session, contact);
    }
    session.fetched.clear();
    shared.borrow_mut().session = Some(session);
    shared
}

/// Which contact was tried and at which second, in the first `length` of the
/// ticks. The first confirm of the contacts 1 to `contacts` failed at the
/// start, and each new one takes `takes` and fails.
fn tried(contacts: u8, takes: Duration, length: Duration) -> Vec<(u8, u64)> {
    tried_of(contacts, contacts, takes, length)
}

/// [`tried`] in a session that holds the contacts 1 to `contacts`, of which the
/// first `failed` had a confirm that failed.
fn tried_of(contacts: u8, failed: u8, takes: Duration, length: Duration) -> Vec<(u8, u64)> {
    on_a_paused_clock(async {
        let shared = holding(contacts);
        for contact in 1..=failed {
            record_confirm(&shared, key(contact), Confirm::Failed);
        }

        let tried = RefCell::new(Vec::new());
        let start = Instant::now();
        let ticking = async {
            let mut ticks = every(PERIOD, start);
            let mut confirms = NewTries::default();
            loop {
                ticks.tick().await;
                let ask = async |contact: Contact| {
                    let which = (1..=contacts).find(|byte| account(*byte) == contact.account);
                    let which = which.expect("a contact that waits");
                    tried.borrow_mut().push((which, start.elapsed().as_secs()));
                    sleep(takes).await;
                    Confirm::Failed
                };
                confirms.next(&shared, ask).await;
            }
        };
        assert!(timeout(length, ticking).await.is_err());
        tried.into_inner()
    })
}

#[test]
fn a_confirm_that_failed_after_a_long_time_rests_four_times_as_long() {
    let silent = Duration::from_secs(210);
    // It ends at 240 and rests for 840.
    let first_try_and_rest = tried(1, silent, Duration::from_secs(1079));
    assert_eq!(first_try_and_rest, [(1, 30)]);
    let next = tried(1, silent, Duration::from_secs(1091));
    assert_eq!(next, [(1, 30), (1, 1080)]);
}

#[test]
fn a_confirm_that_fails_at_once_waits_twice_as_long_each_time_up_to_sixteen_minutes() {
    let tries = tried(1, Duration::ZERO, Duration::from_secs(3811));
    let seconds: Vec<u64> = tries.iter().map(|(_, second)| *second).collect();
    assert_eq!(seconds, [30, 90, 210, 450, 930, 1890, 2850, 3810]);
}

#[test]
fn contacts_that_are_only_held_are_never_confirmed_by_themselves() {
    // A session after an open holds its contacts; nobody added one yet.
    let hour = Duration::from_hours(1);
    assert_eq!(tried_of(2, 0, Duration::ZERO, hour), []);
    // The control: the tick asks for the one whose confirm failed, and no other.
    let tries = tried_of(2, 1, Duration::ZERO, hour);
    assert!(!tries.is_empty() && tries.iter().all(|(contact, _)| *contact == 1));
}

#[test]
fn a_new_add_of_a_contact_starts_its_waits_again() {
    on_a_paused_clock(async {
        let shared = holding(1);
        let next = |after: u64| {
            let state = shared.borrow();
            let session = state.session.as_ref().expect("a session");
            let now = Instant::now() + Duration::from_secs(after);
            session.accounts.next_to_confirm(None, now)
        };
        for _ in 0..3 {
            record_confirm(&shared, key(1), Confirm::Failed);
        }
        assert_eq!((next(119), next(120)), (None, Some(key(1))));
        if let Some(session) = shared.borrow_mut().session.as_mut() {
            session.added(key(1), account(1));
        }
        assert_eq!(next(120), None);
        record_confirm(&shared, key(1), Confirm::Failed);
        assert_eq!((next(29), next(30)), (None, Some(key(1))));
    });
}

#[test]
fn the_profile_of_a_contact_is_asked_for_once_in_an_open() {
    on_a_paused_clock(async {
        let shared = holding(2);
        let asked = RefCell::new(Vec::new());
        let fetch = async |contact| {
            fetch_once(&shared, key(contact), async |contact: Contact| {
                assert_eq!(contact.node, "/ip4/127.0.0.1/tcp/4003");
                asked.borrow_mut().push(contact.account);
            })
            .await
        };
        assert!(fetch(1).await);
        assert!(!fetch(1).await);
        assert!(fetch(2).await);
        assert_eq!(*asked.borrow(), [account(1), account(2)]);
        // An add and an accept make a new contact of it, asked for once more.
        let sessions = |change: &dyn Fn(&mut ChatSession<Idle>)| {
            change(shared.borrow_mut().session.as_mut().expect("a session"));
        };
        sessions(&|session| session.added(key(1), account(1)));
        assert!(fetch(1).await && !fetch(1).await);
        sessions(&|session| session.accepted(key(1), account(1)));
        assert!(fetch(1).await && !fetch(1).await);
        assert_eq!(asked.borrow().len(), 4);
    });
}

#[test]
fn an_account_that_is_no_contact_and_an_account_with_no_node_ask_for_no_profile() {
    on_a_paused_clock(async {
        let shared = holding(1);
        let asked = Cell::new(false);
        let ask = async |_contact| asked.set(true);
        assert!(!fetch_once(&shared, key(2), ask).await);
        if let Some(session) = shared.borrow_mut().session.as_mut() {
            session.node = None;
        }
        assert!(!fetch_once(&shared, key(1), ask).await);
        assert!(!asked.get());
    });
}

#[test]
fn an_accepted_person_is_a_contact_at_once_and_no_request() {
    on_a_paused_clock(async {
        let shared = holding(0);
        let mut state = shared.borrow_mut();
        let session = state.session.as_mut().expect("a session");
        let person = account(1);
        session.accepted(key_of(&person), person);
        assert_eq!(session.accounts.get(&key_of(&person)), Some(&person));
        assert!(session.requests.is_empty());
    });
}

#[test]
fn the_contacts_that_wait_are_tried_in_turn_one_on_a_tick() {
    let quick = tried(2, Duration::ZERO, Duration::from_secs(101));
    assert_eq!(quick, [(1, 30), (2, 40), (1, 90), (2, 100)]);
    // The rest after the try of one contact holds for the other one too.
    let slow = tried(2, Duration::from_secs(210), Duration::from_secs(2131));
    assert_eq!(slow, [(1, 30), (2, 1080), (1, 2130)]);
}

#[test]
fn a_late_tick_fires_at_once_and_the_next_one_comes_a_whole_period_later() {
    on_a_paused_clock(async {
        let start = Instant::now();
        let mut ticks = every(PERIOD, start);
        ticks.tick().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        // The work of this tick runs over the time of the next three.
        let late = PERIOD * 3 + Duration::from_secs(5);
        sleep(late).await;
        ticks.tick().await;
        assert_eq!(start.elapsed(), late);
        ticks.tick().await;
        assert_eq!(start.elapsed(), late + PERIOD);
    });
}
