// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock gate: one render test per state, the wiring of its controls, and
//! where the typed password goes.

use std::collections::BTreeSet;

use super::Run;
use crate::model::first_run::strings::{self, finishing, node, unlock as text};
use crate::model::first_run::unlock::offers_restore;
use crate::model::first_run::{NodeFor, NodeStep, Problem, Session, Stage, Unlock, UnlockState};
use crate::port::doubles::{Call, Script, account_number};
use crate::port::first_run::{
    MemorySize, NodeEntry, NodeRefusal, OpenAppFault, Tier, UnlockFault, UnlockPolicy, Unlocked,
};
use crate::screens::first_run::forms;
use crate::screens::first_run::handlers::Control;
use crate::screens::first_run::unlock::{STATUS_ID, UNLOCKING_BODY_ID};
use crate::test_probes::escaped;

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
        entry: NodeEntry::typed(text.to_owned()),
        problem,
        purpose: NodeFor::OpenedAccount,
    })
}

/// The session right after an unlock opened an account of level `tier`.
fn opened_session(tier: Tier) -> Session {
    Session::new()
        .tier_set(tier)
        .account_number_set(account_number("3MY6 0AH1 K2P9 ZZ7Q"))
}

/// Every state of the gate.
fn states() -> Vec<UnlockState> {
    vec![
        UnlockState::Form { problem: None },
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockState::Unlocking,
        UnlockState::Opening,
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::AllocFailed,
        UnlockState::KeyStoreTemporary,
        UnlockState::KeyStoreAdapterFault,
        UnlockState::KeyLost,
        UnlockState::OpenElsewhere,
        UnlockState::TargetRefused,
        UnlockState::Unclassified,
        UnlockState::HandOverFailed,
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
    let mut all: Vec<(String, Stage, Session)> = states()
        .into_iter()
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
    }
    all
}

/// The parts the markers of the gate name in `state`.
pub(super) fn parts_of(state: UnlockState) -> BTreeSet<&'static str> {
    let mut parts: BTreeSet<&str> = match state {
        UnlockState::MemoryShort { .. } => BTreeSet::from([strings::unlock::TRY_ANYWAY.what]),
        UnlockState::KeyStoreAdapterFault => BTreeSet::from([strings::unlock::CLOSE_APP.what]),
        UnlockState::Unclassified => BTreeSet::from([strings::unlock::WHY_NOT_OPENED.what]),
        UnlockState::HandOverFailed => BTreeSet::from([strings::unlock::WHY_NOT_HANDED.what]),
        UnlockState::KeyLost => BTreeSet::from([strings::LINK_DEVICE.what]),
        UnlockState::TargetRefused => BTreeSet::from([strings::unlock::OPEN_ON_THIS_SYSTEM.what]),
        UnlockState::Form { .. }
        | UnlockState::Unlocking
        | UnlockState::Opening
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::OpenElsewhere
        | UnlockState::Opened => BTreeSet::new(),
    };
    if offers_restore(state) {
        parts.insert(strings::RESTORE_FROM_SEED.what);
    }
    parts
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

/// The banner of a key protected by the password alone, at the top of the
/// window.
fn has_banner(html: &str) -> bool {
    let top = html
        .split("<div class=\"stage\">")
        .next()
        .unwrap_or_default();
    top.contains(strings::PASSWORD_ONLY_BANNER.title)
        && top.contains(&escaped(strings::PASSWORD_ONLY_BANNER.text))
}

#[test]
fn every_state_has_the_banner_of_the_password_alone_while_the_level_is_not_known() {
    for state in states() {
        for tier in [None, Some(Tier::PasswordOnly), Some(Tier::Unrecognised)] {
            let html = draw(tier, state);
            assert!(has_banner(&html), "{state:?} {tier:?}: {html}");
            // Outside the card, with no way to close it.
            let card = html
                .split("<div class=\"stage\">")
                .nth(1)
                .unwrap_or_default();
            assert!(
                !card.contains(strings::PASSWORD_ONLY_BANNER.title),
                "{state:?}"
            );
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
            !html.contains(text_of_tier(Tier::PasswordOnly)),
            "{state:?}"
        );
        assert!(!html.contains(text_of_tier(Tier::SystemLogin)), "{state:?}");
    }
}

fn text_of_tier(tier: Tier) -> &'static str {
    strings::ready::tier(tier)
}

#[test]
fn a_key_file_that_names_the_system_login_shows_its_chip_and_notice_and_no_banner() {
    let html = draw(Some(Tier::SystemLogin), UnlockState::Form { problem: None });
    assert!(!has_banner(&html), "{html}");
    assert!(html.contains("class=\"level\""), "{html}");
    assert!(html.contains(text_of_tier(Tier::SystemLogin)), "{html}");
    assert!(html.contains(strings::SYSTEM_LOGIN_NOTICE.title), "{html}");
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
        assert!(
            form.contains(&format!(">{}</button>", text::UNLOCK)),
            "{state:?}"
        );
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
fn the_form_says_what_to_do_and_offers_the_restore() {
    let html = draw(None, UnlockState::Form { problem: None });
    assert!(html.contains(text::TITLE), "{html}");
    assert!(status(&html).contains(&escaped(text::LEAD)), "{html}");
    assert!(html.contains(&escaped(text::FORGOT)), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", text::RESTORE)),
        "{html}"
    );
    assert!(!html.contains(&escaped(text::WRONG_PASSWORD)), "{html}");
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
    assert!(form.contains(&escaped(text::WRONG_PASSWORD)), "{form}");
    assert!(!form.contains("value="), "{form}");
    // Announced through the status region too.
    assert!(
        status(&html).contains(&escaped(text::WRONG_PASSWORD)),
        "{html}"
    );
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
    assert!(region.contains(text::UNLOCKING), "{region}");
    assert!(region.contains(&escaped(text::UNLOCKING_BODY)), "{region}");
    assert!(
        region.contains(&format!("id=\"{UNLOCKING_BODY_ID}\"")),
        "{region}"
    );
    assert!(!html.contains(text::RESTORE), "{html}");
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
    assert!(region.contains(text::MEMORY_TITLE), "{region}");
    assert!(
        region.contains(&escaped(&text::memory_text(NEEDED, AVAILABLE))),
        "{region}"
    );
    assert!(region.contains("about 1.2 GB"), "{region}");
    assert!(region.contains("about 456 MB"), "{region}");
    assert!(!html.contains("about 1 GB"), "{html}");
    assert!(!html.contains("about 300 MB"), "{html}");
    assert!(html.contains(&escaped(text::RETRY_LINE)), "{html}");
    assert!(html.contains(&escaped(text::TRY_ANYWAY_LINE)), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", text::RETRY)),
        "{html}"
    );
    assert!(
        html.contains(&format!(">{}</button>", text::TRY_ANYWAY_LABEL)),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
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
        assert_eq!(text::memory_size(MemorySize::bytes(bytes)), shown);
    }
}

#[test]
fn each_fault_screen_shows_its_own_words() {
    let cases = [
        (UnlockState::AllocFailed, text::ALLOC_FAILED),
        (UnlockState::KeyStoreTemporary, text::TEMPORARY),
        (UnlockState::KeyStoreAdapterFault, text::ADAPTER_FAULT),
        (UnlockState::OpenElsewhere, text::OPEN_ELSEWHERE_NOTICE),
    ];
    for (state, notice) in cases {
        let html = draw(None, state);
        let region = status(&html);
        assert!(
            region.contains(&escaped(notice.title)),
            "{state:?}: {region}"
        );
        assert!(
            region.contains(&escaped(notice.text)),
            "{state:?}: {region}"
        );
    }
}

#[test]
fn a_key_store_that_cannot_answer_offers_try_again_and_the_restore_beside_it() {
    let html = draw(None, UnlockState::KeyStoreTemporary);
    assert!(
        html.contains(&format!(">{}</button>", strings::TRY_AGAIN)),
        "{html}"
    );
    assert!(html.contains(&escaped(text::TEMPORARY_SUPPORT)), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", text::RESTORE)),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

#[test]
fn a_lost_device_key_says_nothing_was_deleted_and_offers_only_the_ways_back() {
    let html = draw(None, UnlockState::KeyLost);
    assert!(html.contains(text::LOST_TITLE), "{html}");
    assert!(!html.contains(text::TITLE), "{html}");
    assert!(status(&html).contains(&escaped(text::LOST.text)), "{html}");
    assert!(html.contains(text::LOST_BODY), "{html}");
    // The restore sentences of the design wait for the restore.
    assert!(!html.contains("Restoring creates a new profile"), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", text::LINK)),
        "{html}"
    );
    assert!(
        html.contains(&format!(">{}</button>", text::RESTORE)),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

#[test]
fn an_unexpected_answer_of_the_key_store_offers_close_and_the_restore() {
    let html = draw(None, UnlockState::KeyStoreAdapterFault);
    assert!(html.contains(&escaped(text::ADAPTER_SUPPORT)), "{html}");
    assert!(
        html.contains(&format!(">{}</button>", text::CLOSE_APP_LABEL)),
        "{html}"
    );
    assert!(password_form(&html).is_none(), "{html}");
}

#[test]
fn a_cause_that_is_not_told_apart_keeps_the_form_and_names_the_missing_part() {
    let html = draw(None, UnlockState::Unclassified);
    assert!(password_form(&html).is_some(), "{html}");
    assert!(html.contains(text::WHY_NOT_OPENED.what), "{html}");
    // No guess at a class: none of the words of a told-apart state.
    for words in [
        text::WRONG_PASSWORD,
        text::TEMPORARY.title,
        text::MEMORY_TITLE,
        text::LOST_TITLE,
    ] {
        assert!(!html.contains(&escaped(words)), "{words}: {html}");
    }
}

#[test]
fn the_states_after_the_open_are_honest_dead_ends() {
    let html = draw(None, UnlockState::HandOverFailed);
    assert!(html.contains(text::WHY_NOT_HANDED.what), "{html}");
    assert!(password_form(&html).is_none(), "{html}");
    assert!(!html.contains(text::RESTORE), "{html}");
    let html = draw(None, UnlockState::TargetRefused);
    assert!(html.contains(text::OPEN_ON_THIS_SYSTEM.what), "{html}");
    assert!(
        !html.contains("This build does not create accounts"),
        "{html}"
    );
    let html = draw(None, UnlockState::Opening);
    assert!(
        status(&html).contains(&escaped(finishing::OPENING)),
        "{html}"
    );
}

#[test]
fn restore_is_on_every_state_that_offers_it() {
    for state in states() {
        let html = draw(None, state);
        assert_eq!(
            html.contains(&format!(">{}</button>", text::RESTORE)),
            offers_restore(state),
            "{state:?}"
        );
    }
}

#[test]
fn no_state_shows_a_count_of_attempts_or_a_wait() {
    for state in states() {
        let html = draw(None, state).to_lowercase();
        for word in ["attempt", "remaining", "locked out", "seconds", "minutes"] {
            assert!(!html.contains(word), "{state:?}: {word}");
        }
    }
}

// ---- wiring and secrets ------------------------------------------------------

/// The flow on the empty form of the gate, over `script`.
fn on_the_form(script: Script) -> Run {
    Run::with(
        gate(None, UnlockState::Form { problem: None }),
        Session::new(),
        script,
    )
}

/// `script` with an unlock that answers `answer`.
fn answering(answer: Result<Unlocked, UnlockFault>) -> Script {
    let mut script = Script::all_good();
    script.unlock = answer;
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

#[test]
fn the_node_of_the_opened_account_hands_it_to_the_app() {
    let mut run = on_the_form(Script::all_good());
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert!(run.submit(Control::NodeConnect, &[(forms::NODE_ADDRESS, NODE)]));
    assert_eq!(
        run.backend.calls(),
        [
            Call::Unlock(PLANTED.to_owned(), UnlockPolicy::Checked),
            Call::CheckNodeAddress(NODE.to_owned()),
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
    assert!(
        html.contains(&format!(
            "<p class=\"field-help\" id=\"help-node-address\">{}</p>",
            node::refusal(NodeRefusal::Malformed)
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
        assert!(run.submit(Control::NodeConnect, &[(forms::NODE_ADDRESS, NODE)]));
        assert_eq!(
            run.stage(),
            gate(Some(Tier::PasswordOnly), UnlockState::HandOverFailed),
            "{fault:?}"
        );
        assert!(run.html().contains(text::WHY_NOT_HANDED.what), "{fault:?}");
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
        .find("<div class=\"markers\">")
        .unwrap_or_else(|| panic!("no markers in {rest}"));
    &rest[..end]
}

#[test]
fn the_node_step_after_an_unlock_is_the_node_step_of_the_first_run_with_its_own_head() {
    let first_run = Stage::Node(NodeStep {
        entry: NodeEntry::typed(String::new()),
        problem: None,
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
        node::TITLE,
        node::ADDRESS_LABEL,
        node::ADDRESS_PLACEHOLDER,
        node::ADDRESS_HELP,
    ] {
        assert!(opened.contains(&escaped(words)), "{words}: {opened}");
    }
    assert!(opened.contains(">Connect</button>"), "{opened}");
    assert!(opened.contains("form=\"node-back\""), "{opened}");
    // Its own head: no line of the setup steps, and the sentence of an open
    // account instead of the one of a new account.
    assert!(!opened.contains("step-line"), "{opened}");
    assert!(opened.contains(&escaped(node::OPENED_BODY)), "{opened}");
    assert!(!opened.contains(&escaped(node::BODY)), "{opened}");
    assert!(
        opened.contains(strings::NODE_REACH_CHECK_OPENED.what),
        "{opened}"
    );
    assert!(!opened.contains(strings::NODE_REACH_CHECK.what), "{opened}");
    // Back drops the node it was given, so the opened account's marker
    // promises nothing about keeping it until the quit.
    let saved = format!("title=\"{}\"", strings::NODE_SAVED_OPENED.what);
    assert!(opened.contains(&saved), "{opened}");
    assert!(!opened.contains(strings::NODE_SAVED.what), "{opened}");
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
fn the_controls_that_are_not_built_do_nothing() {
    let cases = [
        (UnlockState::Form { problem: None }, Control::UnlockRestore),
        (UnlockState::KeyLost, Control::UnlockLink),
        (UnlockState::KeyStoreAdapterFault, Control::UnlockClose),
        (
            UnlockState::MemoryShort {
                needed: NEEDED,
                available: AVAILABLE,
            },
            Control::UnlockTryAnyway,
        ),
    ];
    for (state, control) in cases {
        let mut run = Run::at(gate(None, state), Session::new());
        assert!(run.press(control));
        assert_eq!(run.stage(), gate(None, state), "{control:?}");
        assert_eq!(run.backend.calls(), [], "{control:?}");
    }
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
    let tiers = [Tier::SystemLogin, Tier::PasswordOnly, Tier::Unrecognised];
    let hand_overs = [OpenAppFault::NotOpen, OpenAppFault::Unclassified];
    for tier in tiers {
        for fault in hand_overs {
            let mut script = answering(Ok(Unlocked {
                account_number: account_number("3MY6 0AH1 K2P9 ZZ7Q"),
                tier,
            }));
            script.open_unlocked = Err(fault);
            let mut run = on_the_form(script);
            assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
            let label = format!("{tier:?} {fault:?}");
            // The node step keeps the banner of the gate, which fails closed:
            // only the system login goes without it.
            let html = run.html();
            assert_eq!(
                has_banner(&html),
                tier != Tier::SystemLogin,
                "{label} node step: {html}"
            );
            assert!(run.submit(Control::NodeConnect, &[(forms::NODE_ADDRESS, NODE)]));
            let html = run.html();
            assert_eq!(
                has_banner(&html),
                tier != Tier::SystemLogin,
                "{label}: {html}"
            );
            assert!(html.contains("class=\"level\""), "{label}: {html}");
            assert!(html.contains(text_of_tier(tier)), "{label}: {html}");
            assert_eq!(
                html.contains(strings::SYSTEM_LOGIN_NOTICE.title),
                tier == Tier::SystemLogin,
                "{label}: {html}"
            );
        }
    }
}

#[test]
fn a_good_unlock_keeps_the_account_number_the_backend_read() {
    let mut script = Script::all_good();
    script.unlock = Ok(Unlocked {
        account_number: account_number("3MY6 0AH1 K2P9 ZZ7Q"),
        tier: Tier::SystemLogin,
    });
    let mut run = on_the_form(script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PLANTED)]));
    assert_eq!(
        run.session().account_number(),
        Some(&account_number("3MY6 0AH1 K2P9 ZZ7Q"))
    );
    assert_eq!(run.session().tier(), Some(Tier::SystemLogin));
}
