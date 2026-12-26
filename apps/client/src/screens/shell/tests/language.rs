// SPDX-License-Identifier: AGPL-3.0-only
//! Every screen of the shell in the test language: long, from right to left,
//! with no English in it, and every name still inside its isolate.

use pigeon_platform::utc_offset::UtcOffset;

use super::add::{flow, typed};
use super::details::details;
use super::variants::{ADD_FAULTS, CARD_FAULTS, FIND_FAULTS, NUMBER_FAULTS, PASTE_FAULTS, TRUSTS};
use super::{Run, changed, conversation, held, open, open_with, render, requests};
use crate::model::shell::{
    AddPhase, AddStep, Check, Details, Main, Number, Op, OwnCard, Qr, Shell, ShellEvent, UserEvent,
    Way,
};
use crate::port::chat::{Added, CardText, ChatEvent, LinkState, NodesChange, Trust};
use crate::port::doubles::chat::{ChatScript, Waits};
use crate::port::doubles::chat::{added, by_username, card_found, found, key, me, number};
use crate::port::first_run::Tier;
use crate::text::Language;
use crate::text::leftovers::{english_left, still_english};
use crate::text::probe;

/// The states of the add flow, by name.
fn add_states() -> Vec<(String, Shell)> {
    let results = vec![found(1, "ana"), found(2, "ana")];
    let mut states = vec![
        ("add idle".to_owned(), flow(Way::Username, AddPhase::Idle)),
        (
            "add searching".to_owned(),
            flow(Way::Username, AddPhase::Searching(typed("ana"), Op::new(0))),
        ),
        (
            "add results".to_owned(),
            flow(
                Way::Username,
                AddPhase::Results {
                    typed: typed("ana"),
                    found: results.clone(),
                },
            ),
        ),
        (
            "add not found".to_owned(),
            flow(Way::Username, AddPhase::NotFound(typed("ana"))),
        ),
        ("add card idle".to_owned(), flow(Way::Card, AddPhase::Idle)),
        (
            "add reading".to_owned(),
            flow(Way::Card, AddPhase::Reading(Op::new(0))),
        ),
    ];
    for &fault in FIND_FAULTS {
        let phase = AddPhase::FindRefused {
            typed: typed("ana"),
            fault,
        };
        states.push((format!("find {fault:?}"), flow(Way::Username, phase)));
    }
    for step in [AddStep::Preview, AddStep::Adding(Op::new(0))] {
        let state = format!("chosen {step:?}");
        let phase = AddPhase::Chosen {
            typed: typed("ana"),
            found: results.clone(),
            chosen: found(1, "ana"),
            step,
        };
        states.push((state, flow(Way::Username, phase)));
    }
    for &fault in PASTE_FAULTS {
        let phase = AddPhase::PasteRefused(fault);
        states.push((format!("paste {fault:?}"), flow(Way::Card, phase)));
    }
    for &fault in ADD_FAULTS {
        let phase = AddPhase::CardRead {
            card: card_found(7),
            step: AddStep::Refused(fault),
        };
        states.push((format!("card {fault:?}"), flow(Way::Card, phase)));
    }
    for &fault in ADD_FAULTS {
        let phase = AddPhase::Chosen {
            typed: typed("ana"),
            found: results.clone(),
            chosen: found(1, "ana"),
            step: AddStep::Refused(fault),
        };
        states.push((format!("chosen {fault:?}"), flow(Way::Username, phase)));
    }
    states.extend(card_states());
    for (name, check) in checks() {
        let phase = AddPhase::Added {
            added: added(1, "Ada"),
            check,
        };
        states.push((format!("added {name}"), flow(Way::Card, phase)));
    }
    for removed in [1, 2] {
        let phase = AddPhase::Added {
            added: Added {
                removed,
                ..added(1, "Ada")
            },
            check: Check::Idle,
        };
        states.push((format!("added, {removed} deleted"), flow(Way::Card, phase)));
    }
    let phase = AddPhase::Added {
        added: Added {
            nodes_changed: NodesChange::Card,
            ..added(1, "Ada")
        },
        check: Check::Idle,
    };
    states.push(("added, other nodes".to_owned(), flow(Way::Card, phase)));
    states
}

/// The states of a comparison of the number, by name.
fn checks() -> Vec<(String, Check)> {
    let mut checks = vec![
        ("idle".to_owned(), Check::Idle),
        ("typing".to_owned(), Check::Typing),
        ("checking".to_owned(), Check::Checking(Op::new(0))),
        ("done".to_owned(), Check::Done),
    ];
    for &fault in NUMBER_FAULTS {
        checks.push((format!("{fault:?}"), Check::Refused(fault)));
    }
    checks
}

/// The details of a contact, by name.
fn details_states() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    for &trust in TRUSTS {
        states.push((
            format!("details {trust:?}"),
            details(trust, Number::Hidden, Check::Idle),
        ));
        states.push((
            format!("details {trust:?} with the number"),
            details(trust, Number::Shown(number()), Check::Typing),
        ));
    }
    states.push((
        "details loading".to_owned(),
        details(Trust::NotVerified, Number::Loading(Op::new(0)), Check::Idle),
    ));
    for &fault in NUMBER_FAULTS {
        states.push((
            format!("details {fault:?}"),
            details(Trust::NotVerified, Number::Failed(fault), Check::Idle),
        ));
    }
    states.extend(held_details_states());
    states
}

/// The details of a contact that is held and not yet confirmed: the row that
/// confirms it, and the label of its profile.
fn held_details_states() -> Vec<(String, Shell)> {
    let held_details = |number: Number, check: Check| {
        changed(
            open_with(me("Sam", "sam"), vec![by_username(1, "Ada")], 0),
            |shell| {
                *shell.main_mut() = Main::Contact(Details {
                    account: key(1),
                    number,
                    check,
                    ..Details::of(key(1))
                });
            },
        )
    };
    vec![
        (
            "held details".to_owned(),
            held_details(Number::Hidden, Check::Idle),
        ),
        (
            "held details with the number".to_owned(),
            held_details(Number::Shown(number()), Check::Typing),
        ),
    ]
}

/// The own card of the add flow, in each of its states.
fn card_states() -> Vec<(String, Shell)> {
    let mut cards = vec![
        ("own card idle".to_owned(), OwnCard::Idle),
        ("own card loading".to_owned(), OwnCard::Loading),
        (
            "card copied".to_owned(),
            OwnCard::Shown {
                text: CardText::new("02ab".to_owned()),
                qr: Qr::of("02ab"),
                copied: true,
            },
        ),
    ];
    for &fault in CARD_FAULTS {
        cards.push((format!("own card {fault:?}"), OwnCard::Failed(fault)));
    }
    cards
        .into_iter()
        .map(|(name, card)| {
            let mut shell = flow(Way::Username, AddPhase::Idle);
            shell.card = card;
            (name, shell)
        })
        .collect()
}

/// Every state of the shell, by name.
pub(super) fn every_state() -> Vec<(String, Shell)> {
    let mut states = vec![("opening".to_owned(), Shell::new())];
    states.extend(render::every_state());
    states.extend(conversation::every_state());
    states.extend(add_states());
    states.extend(details_states());
    let requests = requests::every_state().into_iter();
    states.extend(requests.map(|(name, shell)| (format!("requests {name}"), shell)));
    states.extend(super::alias::states());
    states.extend(super::delete::states());
    states
}

/// Every state of the shell and the page while the account closes, which takes
/// the place of the shell, by name.
pub(super) fn every_page() -> Vec<(String, Shell)> {
    let lock = ShellEvent::User(UserEvent::LockPressed);
    let locking = changed(Shell::new(), |shell| {
        shell.apply(lock);
    });
    let gone = ShellEvent::Runtime(ChatEvent::Link(LinkState::DeviceRemoved));
    let removed = changed(locking.clone(), |shell| {
        shell.apply(gone);
    });
    let mut pages = every_state();
    pages.push(("locking".to_owned(), locking));
    pages.push(("locking, removed".to_owned(), removed));
    pages
}

/// The runtime keeps running and does not finish the open, so the state
/// `opening` stays what it is.
fn waiting() -> ChatScript {
    ChatScript {
        waits: Waits::Start,
        ..held()
    }
}

/// `shell` drawn in the test language on a device of `tier`.
fn in_test_language(shell: Shell, tier: Tier) -> String {
    Run::in_language(
        shell,
        waiting(),
        Some(tier),
        UtcOffset::UTC,
        probe::catalogue(),
        Language::PROBE,
    )
    .html()
}

#[test]
fn every_screen_of_the_shell_shows_no_english_in_the_test_language() {
    for (name, shell) in every_page() {
        let english = Run::with(shell.clone(), waiting(), Some(Tier::SystemLogin)).html();
        let html = in_test_language(shell, Tier::SystemLogin);
        let left = english_left(&html);
        assert!(left.is_empty(), "{name}: {left:?}");
        assert_ne!(
            html, english,
            "{name}: the page is not in the other language"
        );
    }
}

#[test]
fn the_banner_of_a_device_with_a_password_only_shows_no_english_in_the_test_language() {
    for (name, shell) in [("home", open()), ("talking", conversation::talking())] {
        let html = in_test_language(shell, Tier::PasswordOnly);
        let left = english_left(&html);
        assert!(left.is_empty(), "{name}: {left:?}");
    }
    // The control: that tier draws a banner the system tier does not.
    let with = in_test_language(open(), Tier::PasswordOnly);
    let without = in_test_language(open(), Tier::SystemLogin);
    assert_ne!(with, without);
    assert!(with.len() > without.len());
}

#[test]
fn the_check_for_english_finds_it_in_the_english_shell() {
    // The control of the tests above.
    let html = Run::at(every_state().remove(0).1).html();
    assert_ne!(english_left(&html).len(), 0);
}

#[test]
fn a_name_stays_in_its_isolate_in_the_test_language() {
    let mut count = 0;
    for (name, shell) in every_state() {
        let html = in_test_language(shell, Tier::SystemLogin);
        let left = english_left(&html);
        // A name of the test data shows only inside an isolate, in an element
        // or in the name of an attribute, so `english_left` finds no `Ada`.
        for name_in_data in ["Ada", "ana", "Sam"] {
            let outside = left.iter().any(|text| text.contains(name_in_data));
            assert!(!outside, "{name}: {name_in_data} shows outside its isolate");
            count += html.matches(&format!("<bdi>{name_in_data}</bdi>")).count();
        }
    }
    assert!(count > 20, "{count} names were looked at");
}

// ---- Spanish --------------------------------------------------------------

/// `shell` drawn in Spanish, with the messages of the client, on a device of
/// `tier`.
fn in_spanish(shell: Shell, tier: Tier) -> String {
    Run::in_language(
        shell,
        waiting(),
        Some(tier),
        UtcOffset::UTC,
        crate::test_probes::catalogue().0,
        Language::SPANISH,
    )
    .html()
}

#[test]
fn every_screen_of_the_shell_shows_no_english_in_spanish() {
    for (name, shell) in every_page() {
        let english = Run::with(shell.clone(), waiting(), Some(Tier::SystemLogin)).html();
        let html = in_spanish(shell, Tier::SystemLogin);
        let left = still_english(&html, &english);
        assert!(left.is_empty(), "{name}: {left:?}");
        assert_ne!(
            html, english,
            "{name}: the page is not in the other language"
        );
    }
}

/// The state called `name` among `states`.
fn state_named(states: Vec<(String, Shell)>, name: &str) -> Shell {
    match states.into_iter().find(|(state, _)| state == name) {
        Some((_, shell)) => shell,
        None => panic!("no state called {name}"),
    }
}

#[test]
fn the_account_and_devices_pages_speak_spanish() {
    let account = in_spanish(
        state_named(super::account::states(), "account by name"),
        Tier::SystemLogin,
    );
    assert!(account.contains("El número de tu cuenta"), "{account}");
    assert!(account.contains("Nombre de usuario"), "{account}");
    assert!(
        account.contains("Cualquiera puede encontrarte con este nombre"),
        "{account}"
    );
    let devices = in_spanish(
        state_named(super::devices::states(), "devices listed"),
        Tier::SystemLogin,
    );
    assert!(
        devices.contains("Estos dispositivos pueden usar tu cuenta."),
        "{devices}"
    );
    assert!(devices.contains("Este dispositivo"), "{devices}");
    assert!(devices.contains("Vincular un dispositivo"), "{devices}");
    assert!(devices.contains("Quitar"), "{devices}");
}

#[test]
fn the_banner_of_a_device_with_a_password_only_shows_no_english_in_spanish() {
    let english = Run::with(open(), waiting(), Some(Tier::PasswordOnly)).html();
    let html = in_spanish(open(), Tier::PasswordOnly);
    let left = still_english(&html, &english);
    assert!(left.is_empty(), "{left:?}");
    // The control: that tier draws the banner, and it is the Spanish one.
    assert!(
        html.contains("Tus datos dependen solo de tu contraseña"),
        "{html}"
    );
}

#[test]
fn the_check_for_english_finds_it_when_a_page_is_not_translated() {
    // The control of the tests above: the English page against itself is all English.
    let english = Run::at(every_state().remove(0).1).html();
    assert_ne!(still_english(&english, &english).len(), 0);
}
