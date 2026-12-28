// SPDX-License-Identifier: AGPL-3.0-only
//! The card of the setting that refuses strangers, on the privacy page: the
//! switch shows only what the account library answered, in both languages.

use pigeon_platform::utc_offset::UtcOffset;

use super::history::{loaded, settings_page, space};
use super::{Run, changed, held, say};
use crate::model::shell::{Op, Setting, Shell, Strangers};
use crate::port::chat::StrangersFault;
use crate::port::doubles::chat::{ChatCall, STRANGERS_FAULTS};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{ShellControl, StrangersPress};
use crate::test_probes::{catalogue, english, escaped};
use crate::text::requests::setting as text;
use crate::text::{Key, Language, NoArgs};

/// The privacy page with the setting at `strangers`.
fn page(strangers: Strangers) -> Shell {
    changed(settings_page(loaded(space(50, None))), |shell| {
        shell.strangers = strangers;
    })
}

/// The setting after a read that gave `read`.
fn known(read: Setting) -> Strangers {
    Strangers {
        read,
        ..Strangers::unread()
    }
}

/// Every state of the card, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut reads = vec![
        Setting::NotRead,
        Setting::Known(false),
        Setting::Known(true),
    ];
    reads.extend(STRANGERS_FAULTS.iter().copied().map(Setting::Failed));
    let mut states = Vec::new();
    for read in reads {
        for running in [None, Some(Op::new(900))] {
            for not_saved in [false, true] {
                let strangers = Strangers {
                    running,
                    not_saved,
                    ..known(read)
                };
                let name = format!("strangers {read:?} {running:?} {not_saved}");
                states.push((name, page(strangers)));
            }
        }
    }
    states
}

/// The attributes of the switch of the strangers in `html`, when there is one.
fn switch_of(html: &str) -> Option<&str> {
    switch_named(html, "strangers-title")
}

/// The attributes of the switch that the element `title` names in `html`.
pub(super) fn switch_named<'a>(html: &'a str, title: &str) -> Option<&'a str> {
    let named = format!("aria-labelledby=\"{title}\"");
    html.split("<button")
        .skip(1)
        .filter_map(|rest| rest.split('>').next())
        .find(|tag| tag.contains("role=\"switch\"") && tag.contains(&named))
}

/// Whether the page has the form of `control`.
fn offers(run: &Run, control: ShellControl) -> bool {
    run.page.shows_id(control.form().expect("a fixed form"))
}

#[test]
fn the_switch_shows_the_value_that_was_read_and_no_other() {
    for on in [false, true] {
        let run = Run::at(page(known(Setting::Known(on))));
        let html = run.html();
        let tag = switch_of(&html).expect("the switch");
        assert!(tag.contains(&format!("aria-checked=\"{on}\"")), "{tag}");
        assert!(tag.contains("aria-labelledby=\"strangers-title\""), "{tag}");
        assert!(tag.contains("type=\"submit\""), "{tag}");
        assert!(offers(
            &run,
            ShellControl::Strangers(StrangersPress::Switch)
        ));
        assert!(!offers(&run, ShellControl::Strangers(StrangersPress::On)));
        assert!(!offers(&run, ShellControl::Strangers(StrangersPress::Off)));
        let state = say(if on { text::ON } else { text::OFF });
        assert!(html.contains(&format!("aria-hidden=\"true\">{state}</span>")));
        assert_eq!(html.contains(&escaped(&say(text::ON_NOTE))), on, "{html}");
        assert!(!html.contains(&say(text::NOT_READ)), "{html}");
    }
}

#[test]
fn a_setting_that_is_not_known_shows_no_switch() {
    // Before the answer: the title, and no value.
    let run = Run::at(page(known(Setting::NotRead)));
    let html = run.html();
    assert!(html.contains(&say(text::TITLE)), "{html}");
    assert!(switch_of(&html).is_none(), "{html}");
    assert!(!html.contains(&say(text::NOT_READ)), "{html}");
    // It cannot be read: messages may be dropped, and the person can choose.
    for &fault in STRANGERS_FAULTS {
        let run = Run::at(page(known(Setting::Failed(fault))));
        let html = run.html();
        assert!(switch_of(&html).is_none(), "{fault:?}: {html}");
        assert!(html.contains(&say(text::NOT_READ)), "{fault:?}: {html}");
        assert!(!html.contains(&escaped(&say(text::ON_NOTE))), "{fault:?}");
        assert!(
            offers(&run, ShellControl::Strangers(StrangersPress::On)),
            "{fault:?}"
        );
        assert!(
            offers(&run, ShellControl::Strangers(StrangersPress::Off)),
            "{fault:?}"
        );
    }
}

#[test]
fn a_press_on_the_switch_sets_the_other_value_and_reads_it_again() {
    let mut run = Run::at(page(known(Setting::Known(false))));
    assert!(run.press(ShellControl::Strangers(StrangersPress::Switch)));
    let calls = run.chat.calls();
    let expected = [
        ChatCall::SetRefuseStrangers(true),
        ChatCall::RefusesStrangers,
    ];
    assert!(calls.ends_with(&expected), "{calls:?}");
    let html = run.html();
    let tag = switch_of(&html).expect("the switch");
    assert!(tag.contains("aria-checked=\"true\""), "{tag}");
}

#[test]
fn a_choice_that_was_not_saved_says_so_and_shows_what_the_library_holds() {
    let mut run = Run::at(page(known(Setting::Known(false))));
    run.chat
        .rewrite(|script| script.set_refuse_strangers = Err(StrangersFault::Unclassified));
    assert!(run.press(ShellControl::Strangers(StrangersPress::Switch)));
    let html = run.html();
    assert!(html.contains(&say(text::NOT_SAVED)), "{html}");
    let tag = switch_of(&html).expect("the switch");
    assert!(tag.contains("aria-checked=\"false\""), "{tag}");
    // The next one that works says it no more.
    run.chat
        .rewrite(|script| script.set_refuse_strangers = Ok(()));
    assert!(run.press(ShellControl::Strangers(StrangersPress::Switch)));
    let html = run.html();
    assert!(!html.contains(&say(text::NOT_SAVED)), "{html}");
}

#[test]
fn the_switch_is_off_while_a_call_runs_and_keeps_its_value() {
    let strangers = Strangers {
        running: Some(Op::new(900)),
        ..known(Setting::Known(true))
    };
    let mut run = Run::at(page(strangers));
    let html = run.html();
    let tag = switch_of(&html).expect("the switch");
    assert!(tag.contains("aria-disabled=\"true\""), "{tag}");
    assert!(tag.contains("aria-checked=\"true\""), "{tag}");
    // It belongs to no form, so a press on it does nothing, and it keeps the focus.
    assert!(
        tag.contains("type=\"button\"") && !tag.contains(" form="),
        "{tag}"
    );
    run.press(ShellControl::Strangers(StrangersPress::Switch));
    let calls = run.chat.calls();
    let sets = |call: &ChatCall| matches!(call, ChatCall::SetRefuseStrangers(_));
    assert!(!calls.iter().any(sets), "{calls:?}");
}

/// The words beside the switch, whatever its state.
const BESIDE: [Key<NoArgs>; 9] = [
    text::INTRO,
    text::CARD,
    text::TITLE,
    text::TEXT,
    text::ADDED,
    text::DROPPED_TOO,
    text::LIST,
    text::DEVICE,
    text::NOT_BLOCK,
];

#[test]
fn the_card_says_who_counts_as_a_stranger_in_both_languages() {
    for &language in Language::ALL {
        let words = english().in_language(language);
        for (name, shell) in states() {
            let tier = Some(Tier::SystemLogin);
            let html =
                Run::in_language(shell, held(), tier, UtcOffset::UTC, catalogue().0, language)
                    .html();
            for key in BESIDE {
                let said = escaped(&words.plain(key).to_string());
                assert!(html.contains(&said), "{language:?} {name}: no {said:?}");
            }
        }
    }
}
