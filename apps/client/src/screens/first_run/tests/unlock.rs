// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock gate: one render test per state, the wiring of its controls, and
//! where the typed password goes.

use std::collections::BTreeSet;

use dioxus::html::input_data::keyboard_types::Key;

use super::render::sheet;
use super::{Run, say};
use crate::model::first_run::strings::{self, Notice, node, unlock as text};
use crate::model::first_run::unlock::{Why, offers_restore};
use crate::model::first_run::{
    Finishing, LockNote, NodeFor, NodeForm, NodePhase, NodeStep, PasswordDoubt, Problem, Session,
    Stage, Unlock, UnlockState,
};
use crate::model::shell::strings::nodes::UNREADABLE;
use crate::model::shell::strings::password::UNSURE;
use crate::port::chat::ContactName;
use crate::port::doubles::{Call, Script, account_number, saved_node};
use crate::port::first_run::{
    AccountNode, IdOrigin, MemorySize, NodeEntry, NodeRefusal, OpenAppFault, OpenStop, Tier,
    Unfinished, UnlockAnswer, UnlockFault, UnlockPolicy, Unlocked,
};
use crate::port::notices::Unread;
use crate::screens::first_run::forms;
use crate::screens::first_run::handlers::Control;
use crate::screens::first_run::unlock::{STATUS_ID, UNLOCKING_BODY_ID};
use crate::test_probes::{
    asking_in_dialog, assert_stranger_name_shows_text, catalogue, declarations, english, escaped,
    key_press, rule_body,
};
use crate::text::first_run as keys;
use crate::text::names::cut_name;
use crate::text::{Language, Texts};

/// What the derivation needs and what is free, in a test. Not the sample
/// figures of the design.
const NEEDED: MemorySize = MemorySize::bytes(1_234_000_000);
const AVAILABLE: MemorySize = MemorySize::bytes(456_000_000);

/// A planted password. It must reach the backend once and nothing else.
const PLANTED: &str = "planted-unlock-secret-5Kq";

/// A node address of a test.
const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test";

/// The node step of the account the unlock opened, with `text` in its field.
fn opened_node_step(text: &str, problem: Option<NodeRefusal>) -> Stage {
    Stage::Node(NodeStep {
        form: NodeForm {
            entry: NodeEntry::typed(text.to_owned()),
            phase: NodePhase::Typing { problem },
        },
        purpose: NodeFor::OpenedAccount { unreadable: false },
    })
}

/// The node step of an opened account whose node could not be read.
fn unread_node_step() -> Stage {
    Stage::Node(NodeStep {
        form: NodeForm::empty(),
        purpose: NodeFor::OpenedAccount { unreadable: true },
    })
}

/// The session right after an unlock opened an account of level `tier`.
fn opened_session(tier: Tier) -> Session {
    Session::new()
        .tier_set(tier)
        .account_number_set(account_number("3MY6 0AH1 K2P9 ZZ7Q"))
}

/// Another key store answered.
const ANOTHER_STORE: UnlockState = UnlockState::AnotherKeyStore {
    old_store_gone: false,
};

/// The person confirmed that the old key store is gone.
const OLD_STORE_GONE: UnlockState = UnlockState::AnotherKeyStore {
    old_store_gone: true,
};

/// Every state of the gate.
fn states() -> Vec<UnlockState> {
    vec![
        UnlockState::Form { problem: None },
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockState::Form {
            problem: Some(Problem::WrongPasswordAfterOneAttempt),
        },
        UnlockState::FormAfterSend,
        UnlockState::FormTryAnyway {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::Unlocking,
        UnlockState::UnlockingAnyway,
        UnlockState::Improving,
        UnlockState::ImprovingAnyway,
        UnlockState::Opening,
        UnlockState::OpeningToRead,
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::AllocFailed,
        UnlockState::KeyStoreTemporary,
        UnlockState::AnotherKeyStore {
            old_store_gone: false,
        },
        UnlockState::AskingOldStoreGone,
        UnlockState::AnotherKeyStore {
            old_store_gone: true,
        },
        UnlockState::KeyStoreAdapterFault,
        UnlockState::KeyOfAnotherBuild,
        UnlockState::KeyLost,
        UnlockState::Damaged,
        UnlockState::OpenElsewhere,
        UnlockState::TargetRefused,
        UnlockState::NotOpened(Why::Stopped(OpenStop::Files)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::RecordMissing)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::SelfTest)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::NodeAddress)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::Session)),
        UnlockState::NotOpened(Why::Busy),
        UnlockState::NotOpened(Why::NotKnown),
        UnlockState::HandOverFailed(OpenAppFault::NotOpen),
        UnlockState::HandOverFailed(OpenAppFault::Unclassified),
    ]
}

/// The gate in `state` for a key file that names `tier`.
fn gate(tier: Option<Tier>, state: UnlockState) -> Stage {
    Stage::Unlock(Unlock {
        tier,
        state,
        revealed: false,
    })
}

/// Every state of the gate the render tests of the flow walk: each state for
/// a key file that names no level, and the form for each level.
pub(super) fn every_unlock_state() -> Vec<(String, Stage, Session)> {
    // What cannot be read has a card of its own, with no status region.
    let card = [
        UnlockState::NotRead(Unread::State),
        UnlockState::ReadingAgain(Unread::State),
        UnlockState::NotRead(Unread::Notices),
        UnlockState::ReadingAgain(Unread::Notices),
    ];
    let mut all: Vec<(String, Stage, Session)> = states()
        .into_iter()
        .chain(card)
        .map(|state| {
            (
                format!("unlock {state:?}"),
                gate(None, state),
                Session::new(),
            )
        })
        .collect();
    for tier in [Tier::SystemLogin, Tier::PasswordOnly, Tier::Unrecognised] {
        all.push((
            format!("unlock form at {tier:?}"),
            gate(Some(tier), UnlockState::Form { problem: None }),
            Session::new(),
        ));
        all.push((
            format!("node of the opened account at {tier:?}"),
            opened_node_step("", None),
            opened_session(tier),
        ));
        all.push((
            format!("node of the opened account refused at {tier:?}"),
            opened_node_step("not an address", Some(NodeRefusal::Malformed)),
            opened_session(tier),
        ));
        all.push((
            format!("node of the opened account not read at {tier:?}"),
            unread_node_step(),
            opened_session(tier),
        ));
    }
    all
}

/// The parts the markers of the gate name in `state`.
pub(super) fn parts_of(state: UnlockState) -> BTreeSet<String> {
    match state {
        UnlockState::KeyLost => BTreeSet::from([say(strings::LINK_DEVICE.what)]),
        UnlockState::TargetRefused => {
            BTreeSet::from([say(strings::unlock::OPEN_ON_THIS_SYSTEM.what)])
        }
        UnlockState::Form { .. }
        | UnlockState::FormAfterSend
        | UnlockState::FormTryAnyway { .. }
        | UnlockState::Damaged
        | UnlockState::Unlocking
        | UnlockState::UnlockingAnyway
        | UnlockState::Improving
        | UnlockState::ImprovingAnyway
        | UnlockState::MemoryShort { .. }
        | UnlockState::NotOpened(_)
        | UnlockState::HandOverFailed(_)
        | UnlockState::Opening
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::KeyStoreAdapterFault
        | UnlockState::AnotherKeyStore { .. }
        | UnlockState::AskingOldStoreGone
        | UnlockState::KeyOfAnotherBuild
        | UnlockState::OpenElsewhere
        | UnlockState::Opened
        | UnlockState::NotRead(_)
        | UnlockState::ReadingAgain(_)
        | UnlockState::OpeningToRead
        | UnlockState::OpenedToRead => BTreeSet::new(),
    }
}

/// `true` for a state whose screen draws "Restore from seed": the ones that
/// offer it, and the one behind the open question about the old key store.
fn draws_restore(state: UnlockState) -> bool {
    offers_restore(state) || state == UnlockState::AskingOldStoreGone
}

/// The markup of the flow on the gate.
fn draw(tier: Option<Tier>, state: UnlockState) -> String {
    Run::at(gate(tier, state), Session::new()).html()
}

/// The markup of the password form of `html`, or `None`.
fn password_form(html: &str) -> Option<&str> {
    let start = html.find("<form id=\"unlock-submit\"")?;
    let end = html[start..].find("</form>")?;
    Some(&html[start..start + end])
}

/// The markup of the status region of `html`.
fn status(html: &str) -> &str {
    let start = html
        .find(&format!("id=\"{STATUS_ID}\""))
        .unwrap_or_else(|| panic!("no status region in {html}"));
    let rest = &html[start..];
    let end = rest.find("</div><").unwrap_or(rest.len());
    &rest[..end]
}

/// Asserts that `region` holds the title and the text of `notice`.
#[track_caller]
fn assert_notice_in(region: &str, notice: Notice) {
    let words = english();
    let title = escaped(&say(notice.title));
    let text = escaped(&text_of(&words, notice));
    assert!(region.contains(&title), "{title}: {region}");
    assert!(region.contains(&text), "{text}: {region}");
}

/// The banner of the protection at the top of the window, by its two texts.
fn banner_of(html: &str) -> Option<Notice> {
    let top = html
        .split("<div class=\"stage\">")
        .next()
        .unwrap_or_default();
    let shown = [
        strings::PASSWORD_ONLY_BANNER,
        strings::UNKNOWN_PROTECTION_BANNER,
    ]
    .into_iter()
    .filter(|notice| {
        top.contains(&escaped(&say(notice.title))) && top.contains(&escaped(&say(notice.text)))
    })
    .collect::<Vec<_>>();
    assert_eq!(
        shown.len(),
        top.matches("tier-banner").count(),
        "one banner with the texts of one level: {top}"
    );
    shown.first().copied()
}

#[test]
fn every_state_of_the_gate_has_the_banner_that_its_level_asks_for() {
    let unknown = strings::UNKNOWN_PROTECTION_BANNER;
    for state in states() {
        for (tier, banner) in [
            (None, unknown),
            (Some(Tier::PasswordOnly), strings::PASSWORD_ONLY_BANNER),
            (Some(Tier::Unrecognised), unknown),
        ] {
            let html = draw(tier, state);
            assert_eq!(banner_of(&html), Some(banner), "{state:?} {tier:?}: {html}");
            // Outside the card, with no way to close it.
            let card = html
                .split("<div class=\"stage\">")
                .nth(1)
                .unwrap_or_default();
            assert!(!card.contains(&say(banner.title)), "{state:?}");
            let top = html
                .split("<div class=\"stage\">")
                .next()
                .unwrap_or_default();
            assert!(!top.contains("<button"), "{state:?}: {top}");
        }
    }
}

#[test]
fn a_gate_whose_level_is_not_known_shows_no_chip_and_claims_no_level() {
    for state in states() {
        let html = draw(None, state);
        assert!(!html.contains("class=\"level\""), "{state:?}: {html}");
        assert!(
            !html.contains(&text_of_tier(Tier::PasswordOnly)),
            "{state:?}"
        );
        assert!(
            !html.contains(&text_of_tier(Tier::SystemLogin)),
            "{state:?}"
        );
    }
}

fn text_of_tier(tier: Tier) -> String {
    say(strings::ready::tier(tier))
}

#[test]
fn a_key_file_that_names_the_system_login_shows_its_chip_and_notice_and_no_banner() {
    let html = draw(Some(Tier::SystemLogin), UnlockState::Form { problem: None });
    assert_eq!(banner_of(&html), None, "{html}");
    assert!(html.contains("class=\"level\""), "{html}");
    assert!(html.contains(&text_of_tier(Tier::SystemLogin)), "{html}");
    assert!(
        html.contains(&say(strings::SYSTEM_LOGIN_NOTICE.title)),
        "{html}"
    );
}

#[test]
fn every_state_has_one_status_region_with_no_live_attribute_and_no_control() {
    for state in states() {
        let html = draw(None, state);
        assert_eq!(html.matches("role=\"status\"").count(), 1, "{state:?}");
        assert!(!html.contains("aria-live"), "{state:?}");
        let region = status(&html);
        assert!(region.contains("tabindex=\"-1\""), "{state:?}: {region}");
        for control in ["<button", "<input", "<form", "<summary"] {
            assert!(!region.contains(control), "{state:?}: {region}");
        }
    }
}

#[test]
fn the_status_region_takes_the_focus_where_the_state_replaced_the_form() {
    for state in states() {
        let html = draw(None, state);
        let replaced = password_form(&html).is_none();
        assert_eq!(
            status(&html).contains("autofocus"),
            replaced,
            "{state:?}: {html}"
        );
    }
}

#[test]
fn the_password_form_holds_one_field_and_one_submit_and_nothing_else() {
    for state in states() {
        let html = draw(None, state);
        let Some(form) = password_form(&html) else {
            continue;
        };
        assert_eq!(form.matches("<input").count(), 1, "{state:?}: {form}");
        assert_eq!(form.matches("<button").count(), 1, "{state:?}: {form}");
        assert!(
            form.contains(&format!("name=\"{}\"", forms::PASSWORD)),
            "{state:?}"
        );
        let label = if matches!(state, UnlockState::FormTryAnyway { .. }) {
            "Unlock anyway"
        } else {
            "Unlock"
        };
        assert!(form.contains(&format!(">{label}</button>")), "{state:?}");
        // Every other control names an empty form of its own.
        assert!(!form.contains("form=\""), "{state:?}: {form}");
    }
}

#[test]
fn the_form_is_masked_and_carries_the_opt_outs() {
    let html = draw(None, UnlockState::Form { problem: None });
    let form = password_form(&html).expect("the form");
    assert!(form.contains("type=\"password\""), "{form}");
    for opt_out in [
        "autocomplete=\"off\"",
        "autocorrect=\"off\"",
        "spellcheck=\"false\"",
        "data-1p-ignore=\"true\"",
    ] {
        assert!(form.contains(opt_out), "{opt_out}: {form}");
    }
    assert!(form.contains("aria-label=\"Show password\""), "{form}");
    let shown = Run::at(
        Stage::Unlock(Unlock {
            tier: None,
            state: UnlockState::Form { problem: None },
            revealed: true,
        }),
        Session::new(),
    )
    .html();
    let form = password_form(&shown).expect("the form");
    assert!(form.contains("type=\"text\""), "{form}");
    assert!(form.contains("autocomplete=\"off\""), "{form}");
    assert!(form.contains("aria-label=\"Show password\""), "{form}");
    assert!(form.contains(">Hide</summary>"), "{form}");
}

#[test]
fn the_form_has_its_title_and_offers_the_restore() {
    let html = draw(None, UnlockState::Form { problem: None });
    assert!(html.contains("Unlock Pigeon Swarm"), "{html}");
    assert!(
        html.contains(&escaped(
            "Forgot your password? Your recovery seed can restore your account on this device."
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(">{}</button>", "Restore from seed")),
        "{html}"
    );
    assert!(
        !html.contains(&escaped(
            "Could not unlock. Check your password and try again. Press Show to see what you type."
        )),
        "{html}"
    );
}

#[test]
fn a_refused_password_empties_the_field_and_says_so_under_it() {
    let html = draw(
        None,
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
    );
    let form = password_form(&html).expect("the form");
    assert!(form.contains("aria-invalid=\"true\""), "{form}");
    assert!(
        form.contains("aria-describedby=\"help-password\""),
        "{form}"
    );
    assert!(
        form.contains(&escaped(
            "Could not unlock. Check your password and try again. Press Show to see what you type."
        )),
        "{form}"
    );
    assert!(!form.contains("value="), "{form}");
    // Announced through the status region too.
    assert!(
        status(&html).contains(&escaped(
            "Could not unlock. Check your password and try again. Press Show to see what you type."
        )),
        "{html}"
    );
}

#[test]
fn after_a_wrong_password_the_new_empty_field_has_the_focus_and_before_it_none() {
    let mut run = Run::with(
        gate(None, UnlockState::Form { problem: None }),
        Session::new(),
        Script {
            unlock: Err(UnlockFault::WrongPasswordOrFactor),
            ..Script::all_good()
        },
    );
    assert!(!run.html().contains("autofocus=true"), "{}", run.html());
    let field = "field-password";
    for _ in 0..2 {
        run.page.toggle("Show password");
        assert_eq!(run.page.made_last(field), 0, "Show keeps the field");
        assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
        assert_eq!(run.page.made_last(field), 1);
        let html = run.html();
        let form = password_form(&html).expect("the form");
        let asking: Vec<&str> = html
            .split('<')
            .filter(|tag| tag.contains("autofocus=true"))
            .collect();
        assert_eq!(asking.len(), 1, "{asking:?}");
        assert!(asking[0].starts_with("input id=\"field-password\""));
        assert!(form.contains(" type=\"password\""), "{form}");
        assert!(!html.contains(PLANTED), "{html}");
    }
}

/// The markup from the status region to the password form of `html`: the
/// note of a lock.
fn above_the_form(html: &str) -> &str {
    let start = html
        .find(&format!("id=\"{STATUS_ID}\""))
        .unwrap_or_else(|| panic!("no status region in {html}"));
    let end = html
        .find("<form id=\"unlock-submit\"")
        .unwrap_or(html.len());
    &html[start..end]
}

/// The markup of the gate in `state` after a lock whose note is `note`.
fn draw_after_a_lock(state: UnlockState, note: LockNote) -> String {
    Run::at(gate(None, state), Session::new().locked_set(note)).html()
}

#[test]
fn the_button_of_the_gate_stands_over_everything_that_may_need_a_scroll() {
    let after_a_lock = Session::new().locked_set(LockNote {
        draft_dropped: true,
        send_unanswered: true,
        name: Some(ContactName::chosen("W".repeat(32))),
        ..LockNote::default()
    });
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = Texts::new(catalogue().0, language);
        let [unlock, forgot, restore, gone] = [
            keys::unlock::UNLOCK,
            keys::unlock::FORGOT,
            keys::unlock::RESTORE,
            keys::unlock::ANOTHER_STORE_GONE_ACTION,
        ]
        .map(|key| format!(">{}<", escaped(&words.plain(key).to_string())));
        for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
            let page = |state, session: &Session| {
                let stage = gate(Some(tier), state);
                let script = Script::all_good();
                Run::in_language(stage, session.clone(), script, catalogue().0, language).html()
            };
            // Each part of the card once, from the top to the bottom.
            let in_order = |html: &str, parts: &[&str]| {
                let places: Vec<usize> = parts
                    .iter()
                    .map(|part| {
                        assert_eq!(html.matches(part).count(), 1, "{part}: {html}");
                        html.find(part).expect("counted")
                    })
                    .collect();
                assert!(places.is_sorted(), "{parts:?} at {places:?}: {html}");
            };
            let form = UnlockState::Form { problem: None };
            for (session, note) in [(&Session::new(), false), (&after_a_lock, true)] {
                let html = page(form, session);
                let parts = [
                    "class=\"logo\"",
                    "id=\"unlock-status\"",
                    "type=\"password\"",
                    &unlock,
                    &forgot,
                    &restore,
                ];
                in_order(&html, &parts);
                assert_eq!(takes_the_place_of_the_logo(&html), note, "{html}");
            }
            let html = page(ANOTHER_STORE, &Session::new());
            in_order(&html, &["class=\"logo\"", "id=\"unlock-status\"", &gone]);
            assert!(takes_the_place_of_the_logo(&html), "{html}");
        }
    }
}

/// Whether the status region starts with a note, which hides the logo in a low
/// window.
fn takes_the_place_of_the_logo(html: &str) -> bool {
    let (_, content) = status(html).split_once('>').expect("the region");
    content.starts_with("<div class=\"note ")
}

/// The own display name of the account that was locked.
const LOCKED: &str = "Samantha Rivera";

/// A session after a lock of the account named `name`.
fn after_the_lock_of(name: &str) -> Session {
    Session::new().locked_set(LockNote {
        name: Some(ContactName::chosen(cut_name(name))),
        ..LockNote::default()
    })
}

#[test]
fn the_name_stands_wherever_the_password_is_asked_after_a_lock_and_nowhere_else() {
    for (language, words) in [
        (Language::ENGLISH, "Account that was open"),
        (Language::SPANISH, "Cuenta que estaba abierta"),
    ] {
        let mut asking = 0;
        for state in states() {
            let page = |session| {
                let script = Script::all_good();
                Run::in_language(gate(None, state), session, script, catalogue().0, language).html()
            };
            let html = page(after_the_lock_of(LOCKED));
            let asks = password_form(&html).is_some();
            asking += usize::from(asks);
            assert_eq!(html.contains(words), asks, "{state:?}: {html}");
            assert_eq!(html.contains(LOCKED), asks, "{state:?}: {html}");
            // The start of the app, and a lock that kept no name.
            for session in [
                Session::new(),
                Session::new().locked_set(LockNote::default()),
            ] {
                assert!(!page(session).contains(words), "{state:?}");
            }
        }
        // The control: some states ask and some do not.
        assert!(asking > 0 && asking < states().len());
    }
}

#[test]
fn the_name_stands_once_in_an_element_of_its_own_under_the_title() {
    for state in states() {
        let html = Run::at(gate(None, state), after_the_lock_of(LOCKED)).html();
        if password_form(&html).is_none() {
            continue;
        }
        let drawn = format!("<p class=\"unlock-account-name\"><bdi>{LOCKED}</bdi></p>");
        assert_eq!(html.matches(&drawn).count(), 1, "{state:?}: {html}");
        assert_eq!(html.matches(LOCKED).count(), 1, "{state:?}: {html}");
        let at = html.find(LOCKED).expect("counted");
        let title = html.find("</h1>").expect("the title");
        let region = html
            .find(&format!("id=\"{STATUS_ID}\""))
            .expect("the region");
        let form = html.find("<form").expect("the form");
        assert!(
            title < at && at < region && region < form,
            "{state:?}: {html}"
        );
    }
}

#[test]
fn a_name_with_markup_or_direction_controls_is_drawn_as_text_and_cut() {
    let form = || gate(None, UnlockState::Form { problem: None });
    assert_stranger_name_shows_text(|name| Run::at(form(), after_the_lock_of(name)).html());
    for (name, drawn) in [
        ("Sam\u{2028}Rivera".to_owned(), "Sam Rivera".to_owned()),
        ("a".repeat(200), format!("{}…", "a".repeat(31))),
    ] {
        let html = Run::at(form(), after_the_lock_of(&name)).html();
        assert!(html.contains(&format!("<bdi>{drawn}</bdi>")), "{html}");
    }
    let sheet = sheet();
    let body = rule_body(&sheet, ".unlock-account-name").expect("the rule of the name");
    assert!(
        declarations(&body)
            .iter()
            .any(|one| one == "overflow-wrap: anywhere")
    );
}

#[test]
fn in_a_low_window_the_logo_and_the_spacing_of_the_gate_give_way() {
    let sheet = sheet();
    let (_, low) = sheet
        .split_once("@media (max-height: 780px) {")
        .expect("the rules of a low window");
    for (selector, wanted) in [
        (
            ".gate:has(> .unlock-status)",
            &["gap: var(--space-3)", "padding-block: var(--space-6)"][..],
        ),
        (
            ".gate:has(> .unlock-status) .logo",
            &["width: 48px", "height: 48px"],
        ),
        (
            ".gate:has(> .unlock-status > .note) > .hero",
            &["display: none"],
        ),
    ] {
        let body = rule_body(low, selector).unwrap_or_else(|| panic!("no rule of {selector}"));
        assert_eq!(declarations(&body), wanted, "{selector}");
    }
}

/// Lines that only repeat what the title and the field of the password say.
const SAID_TWICE: [(Language, [&str; 3]); 2] = [
    (
        Language::ENGLISH,
        [
            "Pigeon Swarm is locked",
            "Your account is closed on this device until you unlock it.",
            "Type your password to open your account on this device.",
        ],
    ),
    (
        Language::SPANISH,
        [
            "Pigeon Swarm está bloqueado",
            "Tu cuenta está cerrada en este dispositivo hasta que la desbloquees.",
            "Escribe tu contraseña para abrir tu cuenta en este dispositivo.",
        ],
    ),
];

#[test]
fn no_state_says_what_the_title_and_the_field_say() {
    let cut_short = LockNote {
        draft_dropped: true,
        send_unanswered: true,
        ..LockNote::default()
    };
    for (language, lines) in SAID_TWICE {
        let title = Texts::new(catalogue().0, language).plain(keys::unlock::TITLE);
        for state in states() {
            for session in [
                Session::new(),
                Session::new().locked_set(LockNote::default()),
                Session::new().locked_set(cut_short.clone()),
            ] {
                let script = Script::all_good();
                let run =
                    Run::in_language(gate(None, state), session, script, catalogue().0, language);
                let html = run.html();
                for line in lines {
                    assert!(!html.contains(&escaped(line)), "{state:?}, {line}: {html}");
                }
                if password_form(&html).is_some() {
                    assert!(html.contains(&escaped(title.as_str())), "{state:?}: {html}");
                }
            }
        }
    }
}

#[test]
fn a_lock_with_nothing_new_to_say_draws_the_gate_of_a_start() {
    let form = UnlockState::Form { problem: None };
    let start = draw(None, form);
    assert_eq!(draw_after_a_lock(form, LockNote::default()), start);
    let (_, content) = status(&start).split_once('>').expect("the region");
    assert_eq!(content, "", "{start}");
    // The title is a heading and the field has its label. No part of the page
    // takes the focus by itself.
    let title = say(keys::unlock::TITLE);
    let heading = start.split("</h1>").next().expect("a heading");
    assert!(heading.ends_with(&title), "{start}");
    let field = password_form(&start).expect("the form");
    assert!(field.contains("for=\"field-password\""), "{field}");
    assert!(field.contains("id=\"field-password\""), "{field}");
    assert!(!start.contains("autofocus=true"), "{start}");
}

#[test]
fn a_region_with_nothing_to_see_takes_no_place_and_stays_for_assistive_technology() {
    let sheet = sheet();
    let selector = ".unlock-status:not(:has(> :not(.for-assistive)))";
    let body = rule_body(&sheet, selector).expect("the rule of an empty region");
    assert_eq!(declarations(&body), ["position: absolute", "width: auto"]);
    // After a refused password it holds the announced copy alone.
    let refused = draw(
        None,
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
    );
    let (_, content) = status(&refused).split_once('>').expect("the region");
    assert!(
        content.starts_with("<p class=\"for-assistive\">"),
        "{content}"
    );
    assert_eq!(content.matches("<p").count(), 1, "{content}");
}

#[test]
fn the_note_of_a_lock_says_what_became_of_a_draft_and_of_a_send_without_an_answer() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = Texts::new(catalogue().0, language);
        for row in 0..8 {
            let note = LockNote {
                removed: row & 4 != 0,
                draft_dropped: row & 2 != 0,
                send_unanswered: row & 1 != 0,
                password: PasswordDoubt::Settled,
                name: None,
            };
            let gate = gate(None, UnlockState::Form { problem: None });
            let session = Session::new().locked_set(note.clone());
            let script = Script::all_good();
            let html = Run::in_language(gate, session, script, catalogue().0, language).html();
            let region = above_the_form(&html);
            // Every sentence the note can have, in the order it has them.
            let mut last = 0;
            for (key, told) in [
                (keys::unlock::REMOVED_TITLE, note.removed),
                (keys::unlock::REMOVED_TEXT, note.removed),
                (keys::unlock::LOCKED_DRAFT, note.draft_dropped),
                (keys::unlock::LOCKED_SEND, note.send_unanswered),
            ] {
                let line = escaped(words.plain(key).as_str());
                let at = region.find(&line);
                assert_eq!(at.is_some(), told, "{note:?}, {line:?}: {region}");
                if let Some(at) = at {
                    assert!(at > last, "{note:?}, {line:?}: {region}");
                    last = at;
                }
            }
            // One notice where something is new, and none where nothing is. Only
            // a removal gives it a title.
            assert_eq!(region.matches("role=\"note\"").count(), row.min(1));
            assert_eq!(region.contains("class=\"note-title\""), note.removed);
        }
    }
}

#[test]
fn the_line_about_a_text_that_was_not_kept_says_what_is_still_there() {
    for (language, line) in [
        (
            Language::ENGLISH,
            "Text that was still in a message box was not kept. A message that the chat shows as \
             not sent is still there.",
        ),
        (
            Language::SPANISH,
            "El texto que quedaba en el cuadro de un mensaje no se ha guardado. Un mensaje que el \
             chat muestra como no enviado sigue ahí.",
        ),
    ] {
        for draft_dropped in [true, false] {
            let note = LockNote {
                draft_dropped,
                ..LockNote::default()
            };
            let gate = gate(None, UnlockState::Form { problem: None });
            let session = Session::new().locked_set(note);
            let script = Script::all_good();
            let html = Run::in_language(gate, session, script, catalogue().0, language).html();
            assert_eq!(
                above_the_form(&html).contains(line),
                draft_dropped,
                "{html}"
            );
        }
    }
}

#[test]
fn in_doubt_about_the_password_every_form_says_which_one_to_try_first() {
    let forms = [
        UnlockState::Form { problem: None },
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockState::FormTryAnyway {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::OpenElsewhere,
        UnlockState::NotOpened(Why::NotKnown),
    ];
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = Texts::new(catalogue().0, language);
        let says = |html: &str, key| html.contains(&escaped(words.plain(key).as_str()));
        for state in forms {
            for (password, removed) in [
                (PasswordDoubt::MayHaveChanged, false),
                (PasswordDoubt::MayHaveChanged, true),
                (PasswordDoubt::Settled, false),
            ] {
                let note = LockNote {
                    removed,
                    password,
                    ..LockNote::default()
                };
                let session = Session::new().locked_set(note);
                let script = Script::all_good();
                let run =
                    Run::in_language(gate(None, state), session, script, catalogue().0, language);
                let html = run.html();
                let doubt = password == PasswordDoubt::MayHaveChanged;
                assert_eq!(says(&html, UNSURE.title), doubt, "{state:?}: {html}");
                assert_eq!(says(&html, UNSURE.text), doubt, "{state:?}: {html}");
                if matches!(state, UnlockState::Form { .. }) {
                    // The note of a removal stays with this one.
                    let gone = says(&html, keys::unlock::REMOVED_TITLE);
                    assert_eq!(gone, removed, "{html}");
                }
            }
        }
    }
}

#[test]
fn the_notice_of_a_short_memory_speaks_of_the_check_and_not_of_the_unlock() {
    for (language, check, unlock) in [
        (Language::ENGLISH, "check", "unlock"),
        (Language::SPANISH, "comprobar", "desbloque"),
    ] {
        let words = Texts::new(catalogue().0, language);
        let title = words.plain(keys::unlock::MEMORY_TITLE);
        let text = words.words(keys::unlock::MEMORY_SHORT, &text::memory(NEEDED, AVAILABLE));
        for said in [title.as_str(), text.as_str()] {
            let said = said.to_lowercase();
            assert!(said.contains(check), "{said}");
            assert!(!said.contains(unlock), "{said}");
        }
    }
}

#[test]
fn while_it_unlocks_the_field_is_off_and_unlock_stays_described_and_unavailable() {
    let html = draw(None, UnlockState::Unlocking);
    let form = password_form(&html).expect("the form");
    assert!(
        form.contains("disabled=true") || form.contains("disabled"),
        "{form}"
    );
    assert!(!form.contains("<summary"), "{form}");
    let button = &form[form.find("<button").expect("the button")..];
    assert!(button.contains("aria-disabled=\"true\""), "{button}");
    assert!(
        button.contains(&format!("aria-describedby=\"{UNLOCKING_BODY_ID}\"")),
        "{button}"
    );
    assert!(!button.contains(" disabled"), "{button}");
    let region = status(&html);
    assert!(region.contains("Unlocking"), "{region}");
    assert!(
        region.contains(&escaped(
            "This takes a moment on purpose: it makes your password hard to guess."
        )),
        "{region}"
    );
    assert!(
        region.contains(&format!("id=\"{UNLOCKING_BODY_ID}\"")),
        "{region}"
    );
    assert!(!html.contains("Restore from seed"), "{html}");
}

#[test]
fn a_short_memory_names_both_amounts_and_offers_retry_and_the_markers() {
    let html = draw(
        None,
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
    );
    let region = status(&html);
    assert!(
        region.contains("Not enough free memory to check your password"),
        "{region}"
    );
    assert!(
        region.contains(&escaped(
            english()
                .words(keys::unlock::MEMORY_SHORT, &text::memory(NEEDED, AVAILABLE))
                .as_str()
        )),
        "{region}"
    );
    assert!(region.contains("about 1.2 GB"), "{region}");
    assert!(region.contains("about 456 MB"), "{region}");
    assert!(!html.contains("about 1 GB"), "{html}");
    assert!(!html.contains("about 300 MB"), "{html}");
    assert!(
        html.contains(&escaped(
            "Retry asks for your password again. It is cleared as soon as you send it."
        )),
        "{html}"
    );
    assert!(html.contains(&escaped("Trying anyway may slow your computer down or close other apps. Nothing is changed if it fails.")), "{html}");
    assert!(html.contains(&format!(">{}</button>", "Retry")), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", "Try anyway")),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

#[test]
fn the_raise_of_the_key_says_so_with_no_form_no_button_and_a_bar_with_no_value() {
    let html = draw(None, UnlockState::Improving);
    let region = status(&html);
    assert!(
        region.contains("Improving the protection of your key"),
        "{region}"
    );
    assert!(
        region.contains(&escaped(
            "This happens once and takes a few seconds longer. If you close the app now, nothing is lost and it will try again next time."
        )),
        "{region}"
    );
    assert!(password_form(&html).is_none(), "{html}");
    assert!(!html.contains("<button"), "{html}");
    assert!(!html.contains("<input"), "{html}");
    // A bar that claims no share of the work: it has no value to show.
    let bar = &html[html.find("<progress").expect("the bar")..];
    let bar = &bar[..bar.find('>').expect("the end of the bar")];
    assert!(!bar.contains("value="), "{bar}");
    // The status region holds the focus: the field that had it is gone.
    assert!(region.contains("autofocus"), "{region}");
}

const FORM_TRY_ANYWAY: UnlockState = UnlockState::FormTryAnyway {
    needed: NEEDED,
    available: AVAILABLE,
};

#[test]
fn the_form_after_try_anyway_names_the_one_attempt_and_offers_unlock_anyway_back_and_restore() {
    let html = draw(Some(Tier::Hardware), FORM_TRY_ANYWAY);
    let region = status(&html);
    assert!(
        region.contains("One attempt with the memory you have"),
        "{region}"
    );
    assert!(
        region.contains(&escaped(
            "Unlocking may slow your computer down or close other apps. Nothing is changed if it fails. If your password is wrong, the next attempt checks the memory again."
        )),
        "{region}"
    );
    let form = password_form(&html).expect("the form");
    assert!(form.contains(">Unlock anyway</button>"), "{form}");
    assert!(!form.contains(">Unlock</button>"), "{form}");
    // Back is outside the form and sends nothing; no counter, no remember box.
    assert!(!form.contains(">Back<"), "{form}");
    assert!(html.contains(">Back</button>"), "{html}");
    assert!(html.contains(Control::UnlockBack.form()), "{html}");
    assert!(html.contains(">Restore from seed</button>"), "{html}");
    for word in ["remember", "always", "don't ask"] {
        assert!(!html.to_lowercase().contains(word), "{word}");
    }
    assert!(
        html.contains(&escaped(&say(keys::protect::LEVEL_HARDWARE))),
        "{html}"
    );
}

#[test]
fn the_plain_form_has_no_back_and_no_one_attempt_notice() {
    let html = draw(None, UnlockState::Form { problem: None });
    assert!(!html.contains(">Back</button>"), "{html}");
    assert!(
        !html.contains("One attempt with the memory you have"),
        "{html}"
    );
    assert!(!html.contains(">Unlock anyway<"), "{html}");
}

#[test]
fn a_wrong_password_after_the_one_attempt_adds_its_line_and_keeps_the_restore() {
    let spent =
        "That was your one attempt with less memory. The next attempt checks the memory again.";
    let html = draw(
        None,
        UnlockState::Form {
            problem: Some(Problem::WrongPasswordAfterOneAttempt),
        },
    );
    assert!(html.contains(&escaped(spent)), "{html}");
    assert!(
        html.contains(&escaped(
            "Could not unlock. Check your password and try again. Press Show to see what you type."
        )),
        "{html}"
    );
    // The submit is the plain "Unlock", and Restore is there.
    let form = password_form(&html).expect("the form");
    assert!(form.contains(">Unlock</button>"), "{form}");
    assert!(html.contains(">Restore from seed</button>"), "{html}");
    // The line is on that state only.
    for state in states() {
        let other = draw(None, state);
        let expected = state
            == UnlockState::Form {
                problem: Some(Problem::WrongPasswordAfterOneAttempt),
            };
        assert_eq!(other.contains(&escaped(spent)), expected, "{state:?}");
    }
}

#[test]
fn try_anyway_is_a_real_button_with_no_marker_of_a_missing_part() {
    let html = draw(
        None,
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
    );
    assert!(html.contains(">Try anyway</button>"), "{html}");
    assert!(!html.contains("marker-unlock-try-anyway"), "{html}");
    assert!(
        !html.contains("Trying anyway with less free memory"),
        "{html}"
    );
}

#[test]
fn a_gate_that_cannot_unlock_without_a_password_never_draws_a_presence_unlock() {
    for tier in [
        None,
        Some(Tier::Hardware),
        Some(Tier::SystemLogin),
        Some(Tier::PasswordOnly),
        Some(Tier::Unrecognised),
    ] {
        for state in states() {
            let html = draw(tier, state).to_lowercase();
            for word in ["touch", "presence", "without a password", "no password"] {
                assert!(!html.contains(word), "{tier:?} {state:?}: {word}");
            }
        }
    }
}

#[test]
fn a_key_file_that_names_the_hardware_level_shows_its_chip_on_every_state() {
    for state in states() {
        let html = draw(Some(Tier::Hardware), state);
        if state == UnlockState::KeyLost {
            // The lost-key screen has its own head and no chip.
            continue;
        }
        assert!(
            html.contains(&escaped(&say(keys::protect::LEVEL_HARDWARE))),
            "{state:?}: {html}"
        );
        assert_eq!(banner_of(&html), None, "{state:?}");
    }
}

#[test]
fn memory_amounts_are_rounded_for_reading() {
    let cases = [
        (300_000_000, "300 MB"),
        (999_400_000, "999 MB"),
        (1_000_000_000, "1.0 GB"),
        (2_560_000_000, "2.6 GB"),
    ];
    for (bytes, shown) in cases {
        let said = english().words(
            keys::unlock::MEMORY_SHORT,
            &text::memory(MemorySize::bytes(bytes), MemorySize::bytes(0)),
        );
        let start = format!("Checking your password needs about {shown} of free memory and about ");
        assert!(said.starts_with(&start), "{said}");
    }
}

#[test]
fn each_fault_screen_shows_its_own_words() {
    let cases = [
        (UnlockState::AllocFailed, text::ALLOC_FAILED),
        (UnlockState::KeyStoreTemporary, text::TEMPORARY),
        (ANOTHER_STORE, text::ANOTHER_STORE),
        (UnlockState::AskingOldStoreGone, text::ANOTHER_STORE),
        (OLD_STORE_GONE, text::ANOTHER_STORE),
        (UnlockState::KeyStoreAdapterFault, text::ADAPTER_FAULT),
        (UnlockState::KeyOfAnotherBuild, text::ANOTHER_BUILD),
        (UnlockState::OpenElsewhere, text::OPEN_ELSEWHERE_NOTICE),
    ];
    for (state, notice) in cases {
        let html = draw(None, state);
        let region = status(&html);
        assert!(
            region.contains(&escaped(&say(notice.title))),
            "{state:?}: {region}"
        );
        assert!(
            region.contains(&escaped(&say(notice.text))),
            "{state:?}: {region}"
        );
    }
}

#[test]
fn a_key_store_that_cannot_answer_offers_try_again_and_the_restore_beside_it() {
    let html = draw(None, UnlockState::KeyStoreTemporary);
    assert!(
        html.contains(&format!(">{}</button>", "Try again")),
        "{html}"
    );
    assert!(
        html.contains(&escaped(
            "If it never comes back, you can restore your account from your recovery seed."
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(">{}</button>", "Restore from seed")),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

#[test]
fn a_lost_device_key_says_nothing_was_deleted_and_offers_only_the_ways_back() {
    let html = draw(None, UnlockState::KeyLost);
    assert!(html.contains("The device key is unavailable"), "{html}");
    assert!(!html.contains("Unlock Pigeon Swarm"), "{html}");
    assert!(
        status(&html).contains(&escaped(&say(text::LOST.text))),
        "{html}"
    );
    assert!(html.contains("Nothing was deleted."), "{html}");
    // The restore sentences of the design wait for the restore.
    assert!(!html.contains("Restoring creates a new profile"), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", "Link with another device")),
        "{html}"
    );
    assert!(
        html.contains(&format!(">{}</button>", "Restore from seed")),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

#[test]
fn an_unexpected_answer_of_the_key_store_offers_close_and_the_restore() {
    let html = draw(None, UnlockState::KeyStoreAdapterFault);
    assert!(
        html.contains(&escaped(
            "If it keeps happening, you can restore your account from your recovery seed."
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(">{}</button>", "Close Pigeon Swarm")),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

/// What a person must know about a key of another build: this build cannot
/// read it, the build that made the account can, the folder stays whole, and
/// the seed does not bring everything back.
#[test]
fn a_key_of_another_build_says_in_both_languages_what_opens_the_account_and_what_is_lost() {
    let said = [
        (
            Language::ENGLISH,
            [
                "This build of Pigeon Swarm cannot read the key of your account",
                "the build that made your account still opens it",
                "Leave the account folder as it is, or move it whole.",
                "does not bring back the messages and contacts that are only here",
            ],
            "Unlock it",
        ),
        (
            Language::SPANISH,
            [
                "Esta versión de Pigeon Swarm no puede leer la clave de tu cuenta",
                "la versión que creó tu cuenta todavía la abre",
                "Deja la carpeta de la cuenta como está o muévela entera.",
                "no trae de vuelta los mensajes ni los contactos que solo están aquí",
            ],
            "Desbloquéalo",
        ),
    ];
    for (language, sentences, unlock_it) in said {
        let html = Run::in_language(
            gate(None, UnlockState::KeyOfAnotherBuild),
            Session::new(),
            Script::all_good(),
            crate::test_probes::catalogue().0,
            language,
        )
        .html();
        let region = status(&html);
        for sentence in sentences {
            assert!(region.contains(&escaped(sentence)), "{sentence}: {region}");
        }
        assert!(!html.contains(unlock_it), "{html}");
        assert!(password_form(&html).is_none(), "{html}");
    }
}

#[test]
fn a_cause_that_is_not_told_apart_keeps_the_form_and_says_so() {
    let html = draw(None, UnlockState::NotOpened(Why::NotKnown));
    assert!(password_form(&html).is_some(), "{html}");
    assert_notice_in(status(&html), text::not_opened(Why::NotKnown));
    // No guess at a class: none of the words of a told-apart state.
    for words in [
        "Could not unlock. Check your password and try again. Press Show to see what you type.",
        &say(text::TEMPORARY.title),
        "Not enough free memory to check your password",
        "The device key is unavailable",
    ] {
        assert!(!html.contains(&escaped(words)), "{words}: {html}");
    }
}

/// Every reason of the form that opened nothing, with what the English and the
/// Spanish sentence of it have to name.
const REASONS: [(Why, &str, &str); 7] = [
    (Why::Stopped(OpenStop::Files), "the files", "los archivos"),
    (
        Why::Stopped(OpenStop::RecordMissing),
        "missing",
        "falta algo",
    ),
    (
        Why::Stopped(OpenStop::SelfTest),
        "the test failed",
        "la prueba ha fallado",
    ),
    (
        Why::Stopped(OpenStop::NodeAddress),
        "names a node",
        "indica un nodo",
    ),
    (
        Why::Stopped(OpenStop::Session),
        "could not start",
        "no ha podido iniciar",
    ),
    (
        Why::Busy,
        "already has an account open",
        "ya tiene una cuenta abierta",
    ),
    (Why::NotKnown, "does not know why", "no sabe por qué"),
];

/// The text of `notice` in `words`.
fn text_of(words: &Texts, notice: Notice) -> String {
    words.plain(notice.text).to_string()
}

#[test]
fn every_reason_keeps_the_form_and_says_its_own_cause_in_both_languages() {
    for (language, spanish) in [(Language::ENGLISH, false), (Language::SPANISH, true)] {
        let words = Texts::new(catalogue().0, language);
        let mut told = BTreeSet::new();
        for (why, in_english, in_spanish) in REASONS {
            let state = UnlockState::NotOpened(why);
            let run = Run::in_language(
                gate(None, state),
                Session::new(),
                Script::all_good(),
                catalogue().0,
                language,
            );
            let html = run.html();
            let said = text_of(&words, text::not_opened(why));
            let named = if spanish { in_spanish } else { in_english };
            assert!(said.contains(named), "{why:?}: {said}");
            assert!(status(&html).contains(&escaped(&said)), "{why:?}: {html}");
            assert!(password_form(&html).is_some(), "{why:?}: {html}");
            assert!(told.insert(said), "{why:?} says what another reason says");
        }
    }
}

#[test]
fn no_reason_speaks_of_the_password_that_was_typed() {
    let handed = [OpenAppFault::NotOpen, OpenAppFault::Unclassified];
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = Texts::new(catalogue().0, language);
        let reasons = REASONS.map(|(why, ..)| text::not_opened(why));
        for notice in reasons.into_iter().chain(handed.map(text::not_handed)) {
            let said =
                format!("{} {}", words.plain(notice.title), text_of(&words, notice)).to_lowercase();
            for word in ["password", "contraseña", "passphrase", "right", "correct"] {
                assert!(!said.contains(word), "{word}: {said}");
            }
        }
    }
}

#[test]
fn the_states_after_the_open_are_honest_dead_ends() {
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let html = draw(None, UnlockState::HandOverFailed(fault));
        assert_notice_in(status(&html), text::not_handed(fault));
        assert!(password_form(&html).is_none(), "{html}");
        assert!(!html.contains("Restore from seed"), "{html}");
    }
    let html = draw(None, UnlockState::TargetRefused);
    assert!(
        html.contains(&say(text::OPEN_ON_THIS_SYSTEM.what)),
        "{html}"
    );
    assert!(
        !html.contains("This build does not create accounts"),
        "{html}"
    );
    let html = draw(None, UnlockState::Opening);
    assert!(
        status(&html).contains(&escaped("Opening your account.")),
        "{html}"
    );
}

#[test]
fn restore_is_on_every_state_that_offers_it() {
    for state in states() {
        let html = draw(None, state);
        assert_eq!(
            html.contains(&format!(">{}</button>", "Restore from seed")),
            draws_restore(state),
            "{state:?}"
        );
    }
}

#[test]
fn no_state_shows_a_count_of_attempts_or_a_wait() {
    for state in states() {
        let html = draw(None, state).to_lowercase();
        // The text of the raise says the open is slower, with no figure.
        let own_words = ["attempt", "remaining", "locked out", "seconds", "minutes"];
        // The two screens of the one attempt with less memory say that the
        // attempt is one and that the next one checks the memory: no count.
        let one_attempt = matches!(
            state,
            UnlockState::FormTryAnyway { .. }
                | UnlockState::Form {
                    problem: Some(Problem::WrongPasswordAfterOneAttempt)
                }
        );
        let raising = matches!(state, UnlockState::Improving | UnlockState::ImprovingAnyway);
        let words: Vec<&str> = own_words
            .into_iter()
            .filter(|word| match *word {
                "attempt" => !one_attempt,
                "seconds" => !raising,
                _ => true,
            })
            .collect();
        for word in words {
            assert!(!html.contains(word), "{state:?}: {word}");
        }
    }
}

// ---- wiring and secrets ------------------------------------------------------

/// The flow on the empty form of the gate, over `script`.
pub(super) fn on_the_form(script: Script) -> Run {
    Run::with(
        gate(None, UnlockState::Form { problem: None }),
        Session::new(),
        script,
    )
}

/// `script` with an unlock that answers `answer`.
fn answering(answer: Result<Unlocked, UnlockFault>) -> Script {
    let mut script = Script::all_good();
    script.unlock = answer.map(UnlockAnswer::Opened);
    script
}

#[test]
fn unlock_sends_the_typed_password_once_and_asks_for_the_node_of_the_account() {
    let mut run = on_the_form(Script::all_good());
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.backend.calls(),
        [Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked)]
    );
    assert_eq!(run.stage(), opened_node_step("", None));
    assert!(!run.model().is_finished());
    assert_eq!(run.session().tier(), Some(Tier::PasswordOnly));
    assert!(!run.html().contains(PLANTED));
    assert!(!format!("{:?}", run.model()).contains(PLANTED));
}

/// Goes on from the welcome to the gate of a new account.
fn on_to_the_seed_gate(run: &mut Run) {
    assert!(run.press(Control::WelcomeCreate));
    run.take_node(NODE);
    assert!(run.submit(
        Control::ProtectContinue,
        &[("password", PLANTED), ("password-repeat", PLANTED)]
    ));
}

#[test]
fn a_new_setup_after_an_unfinished_one_tells_nobody_to_throw_a_seed_away() {
    // What the unlock found can be the leftover of a restore, and then the seed
    // on paper is the one of an account that exists.
    let words = [
        (Language::DEFAULT, "throw", "keep its recovery seed"),
        (
            Language::SPANISH,
            "tira",
            "guarda su semilla de recuperación",
        ),
    ];
    for (language, throw_away, keep) in words {
        let mut run = Run::in_language(
            gate(None, UnlockState::Form { problem: None }),
            Session::new(),
            answering(Err(UnlockFault::IncompleteCreation)),
            crate::test_probes::catalogue().0,
            language,
        );
        assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
        on_to_the_seed_gate(&mut run);
        let html = run.html();
        assert!(html.contains(keep), "{html}");
        assert!(!html.to_lowercase().contains(throw_away), "{html}");

        // A stop at the gate changes nothing of it: no seed was shown.
        assert!(run.press(Control::SeedGateCancel));
        assert!(run.press(Control::SeedGateStop));
        on_to_the_seed_gate(&mut run);
        let html = run.html();
        assert!(html.contains(keep), "{html}");
        assert!(!html.to_lowercase().contains(throw_away), "{html}");

        // Nor is the seed that follows said to replace one that is worthless.
        assert!(run.press(Control::SeedShow));
        let html = run.html();
        assert!(matches!(run.stage(), Stage::SeedShown(_)), "{html}");
        assert!(!html.to_lowercase().contains(throw_away), "{html}");
    }
}

#[test]
fn try_anyway_asks_for_the_password_again_and_sends_one_attempt_that_skips_the_check() {
    let short = UnlockState::MemoryShort {
        needed: NEEDED,
        available: AVAILABLE,
    };
    let mut run = Run::at(gate(None, short), Session::new());
    assert!(run.press(Control::UnlockTryAnyway));
    // The press sends nothing: there is no password to send yet.
    assert_eq!(run.backend.calls(), []);
    assert_eq!(run.stage(), gate(None, FORM_TRY_ANYWAY));
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.backend.calls(),
        [Call::Unlock(PLANTED.to_owned(), UnlockPolicy::TryAnyway)]
    );
    assert!(!run.html().contains(PLANTED));
}

#[test]
fn back_on_the_form_after_try_anyway_sends_nothing_and_shows_the_refusal_again() {
    let short = UnlockState::MemoryShort {
        needed: NEEDED,
        available: AVAILABLE,
    };
    let mut run = Run::at(gate(None, FORM_TRY_ANYWAY), Session::new());
    assert!(run.press(Control::UnlockBack));
    assert_eq!(run.backend.calls(), []);
    assert_eq!(run.stage(), gate(None, short));
}

#[test]
fn a_wrong_password_after_try_anyway_shows_its_line_and_the_next_submit_is_checked() {
    let mut script = Script::all_good();
    script.unlock = Err(UnlockFault::WrongPasswordOrFactor);
    let mut run = Run::with(gate(None, FORM_TRY_ANYWAY), Session::new(), script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert!(
        run.html()
            .contains("That was your one attempt with less memory.")
    );
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.backend.calls(),
        [
            Call::Unlock(PLANTED.to_owned(), UnlockPolicy::TryAnyway),
            Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked),
        ]
    );
    assert!(
        !run.html()
            .contains("That was your one attempt with less memory.")
    );
}

#[test]
fn after_a_refusal_for_memory_retry_sends_the_checked_attempt_not_the_try_anyway_one() {
    let short = UnlockState::MemoryShort {
        needed: NEEDED,
        available: AVAILABLE,
    };
    let mut run = Run::at(gate(None, short), Session::new());
    assert!(run.press(Control::UnlockRetry));
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.backend.calls(),
        [Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked)]
    );
}

#[test]
fn an_unlock_that_raises_passes_through_the_improving_screen_and_still_opens() {
    let mut script = Script::all_good();
    script.raises = true;
    let mut run = on_the_form(script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(run.stage(), opened_node_step("", None));
    assert_eq!(run.session().tier(), Some(Tier::PasswordOnly));
}

#[test]
fn the_node_of_the_opened_account_hands_it_to_the_app() {
    let mut run = on_the_form(Script::all_good());
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    run.take_node(NODE);
    assert_eq!(
        run.backend.calls(),
        [
            Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked),
            Call::ReachNode(NODE.to_owned()),
            Call::AccountAt(NODE.to_owned()),
            Call::SaveNode(NODE.to_owned()),
            Call::OpenUnlocked(NODE.to_owned()),
        ]
    );
    assert!(run.model().is_finished());
    assert_eq!(
        run.stage(),
        gate(Some(Tier::PasswordOnly), UnlockState::Opened)
    );
    assert!(!run.html().contains(PLANTED));
}

/// The page after a good unlock of an account with the node `node`.
fn after_an_unlock_with(node: AccountNode) -> Run {
    let mut script = Script::all_good();
    script.unlock = Ok(UnlockAnswer::Opened(Unlocked {
        account_number: account_number("3MY6 0AH1 K2P9 ZZ7Q"),
        tier: Tier::SystemLogin,
        changes: Vec::new(),
        node,
    }));
    let mut run = on_the_form(script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    run
}

#[test]
fn an_account_that_keeps_its_node_opens_with_no_question_about_a_node() {
    let run = after_an_unlock_with(AccountNode::Kept(saved_node(NODE)));
    assert_eq!(
        run.backend.calls()[1..],
        [Call::OpenUnlocked(NODE.to_owned())]
    );
    assert!(run.model().is_finished());
}

#[test]
fn a_node_only_the_settings_file_lists_is_typed_in_the_field_and_shows_its_whole_id() {
    let listed = saved_node(NODE);
    let name = listed.name_and_port().to_owned();
    let mut run = after_an_unlock_with(AccountNode::None {
        listed: Some(listed.clone()),
    });
    // The node is in the field, and nothing asked it.
    assert_eq!(run.stage(), opened_node_step(&name, None));
    assert!(run.html().contains(&format!("value=\"{name}\"")));
    assert_eq!(run.backend.calls().len(), 1);
    // Once it answered, its id is there whole, to be compared.
    assert!(run.submit(Control::NodeConnect, &[(forms::NODE_ADDRESS, &name)]));
    let html = run.html();
    assert!(html.contains(&listed.id().grouped()), "{html}");
    assert!(
        html.contains(&say(node::reached_text(IdOrigin::Learned))),
        "{html}"
    );
    assert!(
        !html.contains(&say(node::reached_text(IdOrigin::Saved))),
        "{html}"
    );
}

#[test]
fn a_node_of_the_account_that_could_not_be_read_is_said_over_an_empty_field() {
    let run = after_an_unlock_with(AccountNode::Unreadable);
    assert_eq!(run.stage(), unread_node_step());
    let html = run.html();
    let said = [UNREADABLE.title, UNREADABLE.text].map(say);
    assert!(said.iter().all(|text| html.contains(text)), "{html}");
    let other = Run::at(
        opened_node_step("", None),
        opened_session(Tier::SystemLogin),
    )
    .html();
    assert!(said.iter().all(|text| !other.contains(text)), "{other}");
}

#[test]
fn a_bad_address_after_an_unlock_is_refused_with_the_words_of_the_first_run() {
    let mut script = Script::all_good();
    script.node = Some(NodeRefusal::Malformed);
    let mut run = on_the_form(script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert!(run.submit(
        Control::NodeConnect,
        &[(forms::NODE_ADDRESS, "not an address")]
    ));
    assert_eq!(
        run.stage(),
        opened_node_step("not an address", Some(NodeRefusal::Malformed))
    );
    assert_eq!(
        run.backend
            .count(|call| matches!(call, Call::OpenUnlocked(_))),
        0
    );
    let html = run.html();
    let help = match node::feedback(&NodeRefusal::Malformed) {
        node::Feedback::Help(key) => say(key),
        node::Feedback::Notice(_) | node::Feedback::Sentence(_) => panic!("a notice"),
    };
    assert!(
        html.contains(&format!(
            "<p class=\"field-help\" id=\"help-node-address\">{help}</p>"
        )),
        "{html}"
    );
    assert!(html.contains("<div class=\"field error\">"), "{html}");
    assert!(!run.model().is_finished());
}

#[test]
fn back_after_an_unlock_closes_the_account_and_asks_for_the_password_again() {
    let mut run = on_the_form(Script::all_good());
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert!(run.press(Control::NodeBack));
    assert_eq!(
        run.backend.calls(),
        [
            Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked),
            Call::CloseUnlocked,
        ]
    );
    assert_eq!(
        run.stage(),
        gate(
            Some(Tier::PasswordOnly),
            UnlockState::Form { problem: None }
        )
    );
    assert_eq!(run.session(), Session::new());
    assert!(password_form(&run.html()).is_some());
}

#[test]
fn a_hand_over_that_fails_after_the_node_is_a_dead_end_that_says_so() {
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let mut script = Script::all_good();
        script.open_unlocked = Err(fault);
        let mut run = on_the_form(script);
        assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
        run.take_node(NODE);
        assert_eq!(
            run.stage(),
            gate(Some(Tier::PasswordOnly), UnlockState::HandOverFailed(fault)),
            "{fault:?}"
        );
        assert_notice_in(status(&run.html()), text::not_handed(fault));
        assert!(!run.model().is_finished());
    }
}

/// The markup of the address field of the node form in `html`.
fn address_field(html: &str) -> &str {
    let start = html
        .find("<form id=\"node-connect\"")
        .unwrap_or_else(|| panic!("no node form in {html}"));
    let rest = &html[start..];
    let end = rest
        .find("</form>")
        .unwrap_or_else(|| panic!("the form is not closed in {rest}"));
    &rest[..end]
}

#[test]
fn the_node_step_after_an_unlock_is_the_node_step_of_the_first_run_with_its_own_head() {
    let first_run = Stage::Node(NodeStep {
        form: NodeForm::empty(),
        purpose: NodeFor::NewAccount,
    });
    let setup = Run::at(first_run, Session::new()).html();
    let opened = Run::at(
        opened_node_step("", None),
        opened_session(Tier::PasswordOnly),
    )
    .html();
    // The same form, field, label, placeholder, help and buttons.
    assert_eq!(address_field(&opened), address_field(&setup));
    for words in [
        "Choose a node",
        "Node name and port",
        "mynode.example.org:2049",
        "The owner of the node can give you the name and port.",
    ] {
        assert!(opened.contains(&escaped(words)), "{words}: {opened}");
    }
    assert!(opened.contains(">Connect</button>"), "{opened}");
    assert!(opened.contains("form=\"node-back\""), "{opened}");
    // Its own head: no line of the setup steps, and the sentence of an open
    // account instead of the one of a new account.
    assert!(!opened.contains("step-line"), "{opened}");
    assert!(
        opened.contains(&escaped(
            "Your account is open. Choose the node to connect it to."
        )),
        "{opened}"
    );
    assert!(
        !opened.contains(&escaped(
            "A node keeps your encrypted messages for you. Your account does not belong to it."
        )),
        "{opened}"
    );
    // The part that is not built is the same on both: finding nodes.
    let discovery = format!(
        "aria-label=\"Not built yet: {}\"",
        say(strings::NODE_DISCOVERY.what)
    );
    assert!(opened.contains(&discovery), "{opened}");
    assert!(setup.contains(&discovery), "{setup}");
}

#[test]
fn a_password_is_sent_as_typed_with_its_spaces() {
    let typed = "  spaced planted  ";
    let mut run = on_the_form(Script::all_good());
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, typed)]));
    assert_eq!(
        run.backend.calls()[0],
        Call::Unlock(typed.to_owned(), UnlockPolicy::Checked)
    );
}

#[test]
fn a_refused_password_replaces_the_form_and_keeps_nothing() {
    let mut run = on_the_form(answering(Err(UnlockFault::WrongPasswordOrFactor)));
    let before = run.model().forms();
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_ne!(run.model().forms(), before);
    assert_eq!(
        run.stage(),
        gate(
            None,
            UnlockState::Form {
                problem: Some(Problem::WrongPassword)
            }
        )
    );
    assert!(!run.html().contains(PLANTED));
    assert!(!format!("{:?}", run.model()).contains(PLANTED));
    // The next submit sends the new text, not the old one.
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, "second-try")]));
    assert_eq!(
        run.backend.count(|call| matches!(call, Call::Unlock(..))),
        2
    );
    assert_eq!(
        run.backend.calls()[1],
        Call::Unlock("second-try".to_owned(), UnlockPolicy::Checked)
    );
}

#[test]
fn a_submit_while_it_unlocks_sends_nothing() {
    let mut run = Run::with(
        gate(None, UnlockState::Unlocking),
        Session::new(),
        Script::all_good(),
    );
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(run.backend.calls(), []);
    assert_eq!(run.stage(), gate(None, UnlockState::Unlocking));
}

#[test]
fn retry_leads_back_to_the_form_without_the_backend() {
    for state in [
        UnlockState::KeyStoreTemporary,
        ANOTHER_STORE,
        OLD_STORE_GONE,
        UnlockState::AllocFailed,
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
    ] {
        let mut run = Run::at(gate(None, state), Session::new());
        assert!(run.press(Control::UnlockRetry));
        assert_eq!(
            run.stage(),
            gate(None, UnlockState::Form { problem: None }),
            "{state:?}"
        );
        assert_eq!(run.backend.calls(), []);
    }
}

#[test]
fn the_link_with_another_device_does_nothing_yet() {
    let gate = gate(None, UnlockState::KeyLost);
    let mut run = Run::at(gate.clone(), Session::new());
    assert!(run.press(Control::UnlockLink));
    assert_eq!(run.stage(), gate);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn close_after_an_unexpected_answer_of_the_key_store_closes_the_window() {
    let gate = gate(None, UnlockState::KeyStoreAdapterFault);
    let mut run = Run::at(gate.clone(), Session::new());
    let html = run.html();
    assert!(!html.contains("todo-"), "{html}");
    assert!(!html.contains("aria-disabled"), "{html}");
    assert!(run.press(Control::UnlockClose));
    assert_eq!(run.closed.get(), 1);
    assert_eq!(run.stage(), gate);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn show_and_hide_carry_nothing_to_the_backend() {
    let mut run = on_the_form(Script::all_good());
    run.page.toggle("Show password");
    let Stage::Unlock(unlock) = run.stage() else {
        panic!("left the gate")
    };
    assert!(unlock.revealed);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn once_open_the_window_shows_the_level_the_opened_account_names() {
    let tiers = [
        (Tier::SystemLogin, None),
        (Tier::PasswordOnly, Some(strings::PASSWORD_ONLY_BANNER)),
        (Tier::Unrecognised, Some(strings::UNKNOWN_PROTECTION_BANNER)),
    ];
    let hand_overs = [OpenAppFault::NotOpen, OpenAppFault::Unclassified];
    for (tier, banner) in tiers {
        for fault in hand_overs {
            let mut script = answering(Ok(Unlocked {
                account_number: account_number("3MY6 0AH1 K2P9 ZZ7Q"),
                tier,
                changes: Vec::new(),
                node: AccountNode::None { listed: None },
            }));
            script.open_unlocked = Err(fault);
            let mut run = on_the_form(script);
            assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
            let label = format!("{tier:?} {fault:?}");
            // The node step keeps the banner of the gate.
            let html = run.html();
            assert_eq!(banner_of(&html), banner, "{label} node step: {html}");
            run.take_node(NODE);
            let html = run.html();
            assert_eq!(banner_of(&html), banner, "{label}: {html}");
            assert!(html.contains("class=\"level\""), "{label}: {html}");
            assert!(html.contains(&text_of_tier(tier)), "{label}: {html}");
            assert_eq!(
                html.contains(&say(strings::SYSTEM_LOGIN_NOTICE.title)),
                tier == Tier::SystemLogin,
                "{label}: {html}"
            );
        }
    }
}

#[test]
fn a_good_unlock_keeps_the_account_number_the_backend_read() {
    let mut script = Script::all_good();
    script.unlock = Ok(UnlockAnswer::Opened(Unlocked {
        account_number: account_number("3MY6 0AH1 K2P9 ZZ7Q"),
        tier: Tier::SystemLogin,
        changes: Vec::new(),
        node: AccountNode::None { listed: None },
    }));
    let mut run = on_the_form(script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.session().account_number(),
        Some(&account_number("3MY6 0AH1 K2P9 ZZ7Q"))
    );
    assert_eq!(run.session().tier(), Some(Tier::SystemLogin));
}

#[test]
fn an_unlock_that_finds_an_unfinished_account_leads_to_its_screen_and_opens_nothing() {
    for (found, stage) in [
        (
            Unfinished::NotConfirmed {
                node: super::node_address(NODE),
            },
            Finishing::NotConfirmed {
                fault: None,
                node: super::node_address(NODE),
                form: None,
            },
        ),
        (Unfinished::NeverSigned, Finishing::NeverSigned),
    ] {
        let mut script = Script::all_good();
        script.unlock = Ok(UnlockAnswer::Unfinished {
            found,
            tier: Tier::PasswordOnly,
        });
        let mut run = on_the_form(script);
        assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
        assert_eq!(run.stage(), Stage::Finishing(stage));
        // The level is the one the opened account names, not the one the key
        // file claimed before the password.
        assert_eq!(run.session().tier(), Some(Tier::PasswordOnly));
        // No session, no node question and no send without a press.
        assert_eq!(
            run.backend.calls(),
            [Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked)]
        );
        assert_eq!(run.session().account_number(), None);
        assert!(!run.html().contains(PLANTED));
    }
}

#[test]
fn an_unfinished_account_that_was_closed_is_at_the_same_step_at_the_next_start() {
    let not_confirmed = Unfinished::NotConfirmed {
        node: super::node_address(NODE),
    };
    for found in [not_confirmed, Unfinished::NeverSigned] {
        let start = || {
            let mut script = Script::all_good();
            script.unlock = Ok(UnlockAnswer::Unfinished {
                found: found.clone(),
                tier: Tier::PasswordOnly,
            });
            let mut run = on_the_form(script);
            assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
            run
        };
        let mut run = start();
        let (stage, html, calls) = (run.stage(), run.html(), run.backend.calls());
        assert!(run.press(Control::FinishingClose));
        assert_eq!(run.closed.get(), 1, "{found:?}");
        // The close asks nothing of the backend, so nothing of the account goes.
        assert_eq!(run.backend.calls(), calls, "{found:?}");

        let again = start();
        assert_eq!((again.stage(), again.html()), (stage, html), "{found:?}");
    }
}

#[test]
fn the_form_after_a_send_says_the_node_confirmed_the_account_and_takes_the_password() {
    let html = draw(None, UnlockState::FormAfterSend);
    assert!(html.contains(&say(text::CONFIRMED.title)), "{html}");
    assert!(html.contains(&say(text::CONFIRMED.text)), "{html}");
    assert!(html.contains("type=\"password\""), "{html}");
    let mut run = Run::at(gate(None, UnlockState::FormAfterSend), Session::new());
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.backend.calls(),
        [Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked)]
    );
}

#[test]
fn a_damaged_account_says_so_and_asks_for_no_password() {
    let html = draw(None, UnlockState::Damaged);
    assert!(html.contains(&say(text::DAMAGED.title)), "{html}");
    assert!(html.contains(&say(text::DAMAGED.text)), "{html}");
    assert!(!html.contains("type=\"password\""), "{html}");
}

// ---- another key store answered ----------------------------------------------

/// The kind and the form of each button of the card in `html`, in their order.
fn choices(html: &str) -> Vec<(&str, &str)> {
    let card = html.split("role=\"dialog\"").next().unwrap_or_default();
    let of = |tag: &'_ str, name: &str| -> Option<(usize, usize)> {
        let start = tag.find(&format!("{name}=\""))? + name.len() + 2;
        Some((start, start + tag[start..].find('"')?))
    };
    card.split("<button")
        .skip(1)
        .filter_map(|tag| {
            let (class, form) = (of(tag, "class")?, of(tag, "form")?);
            let kind = tag[class.0..class.1].split(' ').nth(1)?;
            Some((kind, &tag[form.0..form.1]))
        })
        .collect()
}

#[test]
fn another_key_store_suggests_retry_and_only_the_confirm_suggests_the_restore() {
    let (retry, restore) = (Control::UnlockRetry.form(), Control::UnlockRestore.form());
    let first = [
        ("primary", retry),
        ("neutral", restore),
        ("ghost", Control::UnlockOldStoreGone.form()),
    ];
    let after = [("primary", restore), ("neutral", retry)];
    let mut run = Run::at(gate(Some(Tier::SystemLogin), ANOTHER_STORE), Session::new());
    assert_eq!(choices(&run.html()), first);
    // Cancel, and the Escape key, leave the screen as it was.
    assert!(run.press(Control::UnlockOldStoreGone));
    assert_eq!(choices(&run.html())[..3], first);
    assert!(run.press(Control::UnlockOldStoreCancel));
    assert_eq!(choices(&run.html()), first);
    assert!(run.press(Control::UnlockOldStoreGone));
    run.page.send_last("keydown", key_press(Key::Escape));
    assert_eq!(choices(&run.html()), first);
    // The confirm turns the two round, and Retry stays.
    assert!(run.press(Control::UnlockOldStoreGone));
    assert!(run.press(Control::UnlockOldStoreConfirm));
    assert_eq!(choices(&run.html()), after);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn the_screens_of_another_key_store_say_no_key_is_lost_and_ask_for_no_password() {
    for state in [
        ANOTHER_STORE,
        UnlockState::AskingOldStoreGone,
        OLD_STORE_GONE,
    ] {
        let html = draw(Some(Tier::SystemLogin), state);
        assert!(html.contains(&text_of_tier(Tier::SystemLogin)), "{html}");
        assert!(!html.contains(&say(strings::SYSTEM_LOGIN_NOTICE.title)));
        assert!(password_form(&html).is_none(), "{html}");
        assert!(!html.contains(&escaped(&say(keys::unlock::FORGOT))));
        assert!(!html.contains(&say(keys::unlock::LOST_TITLE)), "{html}");
        assert!(!html.contains(&say(keys::unlock::LINK)), "{html}");
        let gone = state == OLD_STORE_GONE;
        for (key, shown) in [
            (keys::unlock::ANOTHER_STORE_RETRY_LINE, !gone),
            (keys::unlock::ANOTHER_STORE_GONE_LINE, gone),
        ] {
            assert_eq!(html.contains(&escaped(&say(key))), shown, "{state:?}");
        }
    }
}

#[test]
fn after_a_lock_its_note_comes_first_and_another_key_store_has_the_next_screen_alone() {
    let note = LockNote {
        removed: true,
        draft_dropped: true,
        send_unanswered: true,
        password: PasswordDoubt::Settled,
        name: None,
    };
    let of_the_lock = [
        keys::unlock::REMOVED_TITLE,
        keys::unlock::REMOVED_TEXT,
        keys::unlock::LOCKED_DRAFT,
        keys::unlock::LOCKED_SEND,
    ];
    let mut run = Run::with(
        gate(None, UnlockState::Form { problem: None }),
        Session::new().locked_set(note),
        answering(Err(UnlockFault::AnotherKeyStore)),
    );
    // One notice at a time, whole: the one of the lock, or the one of the store.
    let says_the_lock = |run: &mut Run, lock: bool| {
        let html = run.html();
        for key in of_the_lock {
            assert_eq!(html.contains(&escaped(&say(key))), lock, "{key:?}: {html}");
        }
        for key in [text::ANOTHER_STORE.title, text::ANOTHER_STORE.text] {
            assert_eq!(html.contains(&escaped(&say(key))), !lock, "{key:?}: {html}");
        }
    };
    says_the_lock(&mut run, true);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(run.stage(), gate(None, ANOTHER_STORE));
    says_the_lock(&mut run, false);
    assert!(run.press(Control::UnlockOldStoreGone));
    says_the_lock(&mut run, false);
    assert!(run.press(Control::UnlockOldStoreConfirm));
    assert_eq!(run.stage(), gate(None, OLD_STORE_GONE));
    says_the_lock(&mut run, false);
    // No answer but an open account ends the note: the form has it again.
    assert!(run.press(Control::UnlockRetry));
    says_the_lock(&mut run, true);
}

#[test]
fn the_question_about_the_old_store_has_the_focus_on_cancel_and_gives_it_back() {
    let mut run = Run::at(gate(None, ANOTHER_STORE), Session::new());
    assert!(run.press(Control::UnlockOldStoreGone));
    let html = run.html();
    let (asking, closes) = asking_in_dialog(&html);
    assert!(closes, "{asking}");
    for key in [
        keys::unlock::ANOTHER_STORE_GONE_TITLE,
        keys::unlock::ANOTHER_STORE_GONE_TEXT,
        keys::unlock::ANOTHER_STORE_GONE_CONFIRM,
        keys::unlock::ANOTHER_STORE_GONE_CANCEL,
    ] {
        assert!(html.contains(&escaped(&say(key))), "{html}");
    }
    // The elements that ask for the focus under the status region, which asks
    // since the screen appeared and is not new.
    let asking = |run: &mut Run| -> Vec<String> {
        run.page.redraw();
        let html = run.html();
        html.split('<')
            .filter(|tag| tag.contains("autofocus=true") && !tag.contains(STATUS_ID))
            .map(|tag| tag.split('>').next().unwrap_or_default().to_owned())
            .collect()
    };
    assert!(run.press(Control::UnlockOldStoreCancel));
    let opener = asking(&mut run);
    assert_eq!(opener.len(), 1, "{opener:?}");
    assert!(opener[0].contains(Control::UnlockOldStoreGone.form()));
    // After the confirm that button is gone: the line that says so has it.
    assert!(run.press(Control::UnlockOldStoreGone));
    assert!(run.press(Control::UnlockOldStoreConfirm));
    let line = asking(&mut run);
    assert_eq!(line.len(), 1, "{line:?}");
    assert!(line[0].contains("old-store-gone") && line[0].contains("tabindex=\"-1\""));
}
