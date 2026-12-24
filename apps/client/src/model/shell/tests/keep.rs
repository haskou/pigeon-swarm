// SPDX-License-Identifier: AGPL-3.0-only
//! The settings page and its message history card: the space, the choice, the
//! number, the confirmation of a retention that deletes, and the save.

use super::conversation::{chatting, listed};
use super::{moved, op, refused, user};
use crate::model::shell::keep::{SUGGESTED_KEEP, deletes_now, parse_count};
use crate::model::shell::{
    Choice, Composer, ComposerPhase, Form, Full, KeepPage, Op, Page, PortAnswer, Read, Refusal,
    Save, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::doubles::chat::key;
use crate::port::space::{Fullness, KeepFault, KeepNewest, Space, SpaceFault};

/// `rows` as a retention.
pub(super) fn newest(rows: u32) -> KeepNewest {
    KeepNewest::new(rows).expect("in range")
}

/// The space with the retention `keep`.
fn space(keep: Option<KeepNewest>) -> Space {
    Space {
        fullness: Fullness::of(97, 100),
        keep,
    }
}

/// The operation that waits for the read of the space.
#[track_caller]
fn reading(shell: &Shell) -> Op {
    match shell.settings.as_ref().map(|settings| settings.read) {
        Some(Read::Loading(op)) => op,
        other => panic!("not reading: {other:?}"),
    }
}

/// The settings page opened and its space read with the retention `keep`.
pub(super) fn page(keep: Option<KeepNewest>) -> Shell {
    let mut shell = listed();
    let effect = moved(&mut shell, user(UserEvent::SettingsPressed));
    let read = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadSpace { op: read });
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::SpaceLoaded {
            op: read,
            answer: Ok(space(keep)),
        }),
    );
    shell
}

/// Save with `choice` and `typed`.
pub(super) fn save(choice: Choice, typed: &str) -> ShellEvent {
    user(UserEvent::KeepSubmitted {
        choice,
        typed: typed.to_owned(),
    })
}

/// The state of the saving of `shell`.
#[track_caller]
fn saving(shell: &Shell) -> Save {
    shell.settings.as_ref().expect("the page is open").save
}

/// The answer of the save of `op` that set `keep`.
fn saved(op: Op, keep: Option<KeepNewest>, answer: Result<(), KeepFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::KeepSet { op, keep, answer })
}

#[test]
fn the_page_opens_and_reads_the_space_once() {
    let mut shell = listed();
    let effect = moved(&mut shell, user(UserEvent::SettingsPressed));
    assert!(matches!(effect, ShellEffect::LoadSpace { .. }));
    assert_eq!(saving(&shell), Save::Idle);
    // The setting of the page is read next; no press reads the space again.
    let effect = moved(&mut shell, user(UserEvent::SettingsPressed));
    assert!(matches!(effect, ShellEffect::ReadStrangers { .. }));
    assert_eq!(
        moved(&mut shell, user(UserEvent::SettingsPressed)),
        ShellEffect::None
    );
}

#[test]
fn the_page_does_not_open_over_the_add_flow_or_a_deletion() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::AddPressed));
    assert_eq!(
        refused(&mut shell, user(UserEvent::SettingsPressed)),
        Refusal::Unexpected
    );
    let mut shell = chatting(listed(), 1, crate::port::doubles::chat::slice(vec![]));
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    assert_eq!(
        refused(&mut shell, user(UserEvent::SettingsPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn back_to_chats_closes_the_page_and_a_closed_page_cannot_close() {
    let mut shell = page(None);
    assert_eq!(
        moved(&mut shell, user(UserEvent::SettingsClosed)),
        ShellEffect::None
    );
    assert!(shell.settings.is_none());
    assert_eq!(
        refused(&mut shell, user(UserEvent::SettingsClosed)),
        Refusal::Unexpected
    );
}

#[test]
fn the_space_is_taken_and_a_failed_read_says_so() {
    let shell = page(None);
    let settings = shell.settings.expect("open");
    assert_eq!(settings.read, Read::Loaded(space(None)));
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let read = reading(&shell);
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::SpaceLoaded {
            op: read,
            answer: Err(SpaceFault::Store),
        }),
    );
    assert_eq!(
        shell.settings.expect("open").read,
        Read::Failed(SpaceFault::Store)
    );
}

#[test]
fn the_answer_of_another_read_is_refused() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let answer = ShellEvent::Port(PortAnswer::SpaceLoaded {
        op: op(u64::MAX),
        answer: Ok(space(None)),
    });
    assert_eq!(refused(&mut shell, answer), Refusal::Unexpected);
}

#[test]
fn the_form_starts_with_what_the_library_holds() {
    let none = page(None)
        .settings
        .expect("open")
        .shown_form()
        .expect("a form");
    assert_eq!(none.choice, Choice::All);
    assert_eq!(none.typed, SUGGESTED_KEEP.to_string());
    let some = page(Some(newest(500)))
        .settings
        .expect("open")
        .shown_form()
        .expect("a form");
    assert_eq!(some.choice, Choice::Newest);
    assert_eq!(some.typed, "500");
    assert!(!some.invalid);
}

#[test]
fn save_is_refused_until_the_space_is_read() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    assert_eq!(refused(&mut shell, save(Choice::All, "")), Refusal::Busy);
}

#[test]
fn keeping_every_message_saves_at_once_and_asks_nothing() {
    let mut shell = page(Some(newest(500)));
    let effect = moved(&mut shell, save(Choice::All, "500"));
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("{effect:?}");
    };
    assert_eq!(keep, None);
    assert_eq!(saving(&shell), Save::Saving { op, keep: None });
}

#[test]
fn turning_the_retention_on_asks_first_and_saves_nothing() {
    let mut shell = page(None);
    let effect = moved(&mut shell, save(Choice::Newest, "1,000"));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(saving(&shell), Save::Confirming(newest(1000)));
}

#[test]
fn lowering_the_retention_asks_first() {
    let mut shell = page(Some(newest(2000)));
    let effect = moved(&mut shell, save(Choice::Newest, "1000"));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(saving(&shell), Save::Confirming(newest(1000)));
}

#[test]
fn raising_or_keeping_the_retention_saves_at_once() {
    for typed in ["2000", "5000"] {
        let mut shell = page(Some(newest(2000)));
        let effect = moved(&mut shell, save(Choice::Newest, typed));
        assert!(matches!(effect, ShellEffect::SetKeep { .. }), "{typed}");
    }
}

#[test]
fn only_a_lower_count_or_a_new_retention_deletes() {
    assert!(deletes_now(None, newest(100_000)));
    assert!(deletes_now(Some(newest(200)), newest(199)));
    assert!(!deletes_now(Some(newest(200)), newest(200)));
    assert!(!deletes_now(Some(newest(200)), newest(201)));
}

#[test]
fn the_confirmation_saves_the_retention_and_cancel_saves_nothing() {
    let mut shell = page(None);
    moved(&mut shell, save(Choice::Newest, "300"));
    let effect = moved(&mut shell, user(UserEvent::KeepConfirmed));
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("{effect:?}");
    };
    assert_eq!(keep, Some(newest(300)));
    assert_eq!(
        saving(&shell),
        Save::Saving {
            op,
            keep: Some(newest(300))
        }
    );
    let mut shell = page(None);
    moved(&mut shell, save(Choice::Newest, "300"));
    assert_eq!(
        moved(&mut shell, user(UserEvent::KeepCancelled)),
        ShellEffect::None
    );
    assert_eq!(saving(&shell), Save::Idle);
}

#[test]
fn confirm_and_cancel_with_nothing_to_confirm_are_refused() {
    let mut shell = page(None);
    assert_eq!(
        refused(&mut shell, user(UserEvent::KeepConfirmed)),
        Refusal::Unexpected
    );
    assert_eq!(
        refused(&mut shell, user(UserEvent::KeepCancelled)),
        Refusal::Unexpected
    );
}

#[test]
fn a_number_out_of_range_or_not_a_number_stays_on_the_page_with_its_error() {
    for typed in ["99", "100001", "abc", "", "1 2", "12.5", "-300", "1,00"] {
        let mut shell = page(None);
        let effect = moved(&mut shell, save(Choice::Newest, typed));
        assert_eq!(effect, ShellEffect::None, "{typed}");
        let form = shell.settings.expect("open").shown_form().expect("a form");
        assert!(form.invalid, "{typed}");
        assert_eq!(form.typed, typed);
    }
}

#[test]
fn the_bounds_are_taken() {
    for typed in ["100", "100000", "100,000"] {
        let mut shell = page(None);
        moved(&mut shell, save(Choice::Newest, typed));
        assert!(matches!(saving(&shell), Save::Confirming(_)), "{typed}");
    }
}

#[test]
fn a_save_that_runs_or_waits_for_confirmation_takes_no_second_save() {
    let mut shell = page(None);
    moved(&mut shell, save(Choice::Newest, "300"));
    assert_eq!(refused(&mut shell, save(Choice::All, "")), Refusal::Busy);
    moved(&mut shell, user(UserEvent::KeepConfirmed));
    assert_eq!(refused(&mut shell, save(Choice::All, "")), Refusal::Busy);
}

#[test]
fn a_saved_retention_reads_the_space_again_and_makes_room() {
    let mut shell = page(None);
    moved(&mut shell, save(Choice::Newest, "300"));
    let effect = moved(&mut shell, user(UserEvent::KeepConfirmed));
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("{effect:?}");
    };
    shell.composers.insert(
        key(1),
        Composer {
            phase: ComposerPhase::Full(Full::Chat),
            form: 1,
            refill: None,
            unsent: None,
        },
    );
    let effect = moved(&mut shell, saved(op, keep, Ok(())));
    assert!(matches!(effect, ShellEffect::LoadSpace { .. }));
    assert_eq!(saving(&shell), Save::Saved(Some(newest(300))));
    assert_eq!(shell.composer(key(1)).phase, ComposerPhase::Ready);
}

#[test]
fn a_failed_save_says_so_and_changes_nothing() {
    for fault in [KeepFault::Store, KeepFault::Closed, KeepFault::Unclassified] {
        let mut shell = page(None);
        let effect = moved(&mut shell, save(Choice::All, ""));
        let ShellEffect::SetKeep { op, keep } = effect else {
            panic!("{effect:?}");
        };
        let effect = moved(&mut shell, saved(op, keep, Err(fault)));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(saving(&shell), Save::Failed(fault));
        assert_eq!(
            shell.settings.expect("open").read,
            Read::Loaded(space(None))
        );
    }
}

#[test]
fn a_save_can_be_tried_again_after_it_failed() {
    let mut shell = page(None);
    let effect = moved(&mut shell, save(Choice::All, ""));
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("{effect:?}");
    };
    moved(&mut shell, saved(op, keep, Err(KeepFault::Store)));
    assert!(matches!(
        moved(&mut shell, save(Choice::All, "")),
        ShellEffect::SetKeep { .. }
    ));
}

#[test]
fn the_answer_of_another_save_is_refused() {
    let mut shell = page(None);
    moved(&mut shell, save(Choice::All, ""));
    assert_eq!(
        refused(&mut shell, saved(op(u64::MAX), None, Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn counts_are_read_in_digits_or_in_groups_of_three() {
    assert_eq!(parse_count("1000"), Some(1000));
    assert_eq!(parse_count(" 1000 "), Some(1000));
    assert_eq!(parse_count("1,000"), Some(1000));
    assert_eq!(parse_count("1.000"), Some(1000));
    assert_eq!(parse_count("1 000"), Some(1000));
    assert_eq!(parse_count("1\u{a0}000"), Some(1000));
    assert_eq!(parse_count("100,000"), Some(100_000));
    assert_eq!(parse_count("100.000.000"), Some(100_000_000));
}

#[test]
fn what_is_no_whole_number_is_not_a_count() {
    for typed in [
        "",
        " ",
        "a",
        "1a",
        "1,0",
        "1,0000",
        ",000",
        "1,,000",
        "1,000.000",
        "1.5",
        "+1",
        "-1",
        "١٢٣",
        "99999999999999999999",
    ] {
        assert_eq!(parse_count(typed), None, "{typed:?}");
    }
}

#[test]
fn a_refused_number_clears_the_state_of_the_last_save() {
    for before in [Save::Saved(None), Save::Failed(KeepFault::Store)] {
        let mut shell = page(None);
        if let Some(settings) = shell.settings.as_mut() {
            settings.save = before;
        }
        moved(&mut shell, save(Choice::Newest, "99"));
        assert_eq!(saving(&shell), Save::Idle, "{before:?}");
    }
}

#[test]
fn a_taken_save_keeps_what_was_sent_in_the_form() {
    for (typed, ends_in) in [("300", "confirming"), ("2000", "saving")] {
        let mut shell = page(Some(newest(2000)));
        moved(&mut shell, save(Choice::Newest, typed));
        let settings = shell.settings.expect("open");
        assert_eq!(
            settings.form,
            Some(Form {
                choice: Choice::Newest,
                typed: typed.to_owned(),
                invalid: false,
            }),
            "{ends_in}"
        );
    }
}

#[test]
fn a_saved_answer_puts_the_space_back_to_reading_for_the_new_read() {
    let mut shell = page(None);
    let effect = moved(&mut shell, save(Choice::All, ""));
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("{effect:?}");
    };
    let effect = moved(&mut shell, saved(op, keep, Ok(())));
    let ShellEffect::LoadSpace { op: reading } = effect else {
        panic!("{effect:?}");
    };
    assert_eq!(shell.settings.expect("open").read, Read::Loading(reading));
}

/// Another page of the settings, and the privacy page again: the effect of the
/// way back.
fn away_and_back(shell: &mut Shell) -> ShellEffect {
    moved(shell, user(UserEvent::SettingsPagePressed(Page::Language)));
    moved(shell, user(UserEvent::SettingsPagePressed(Page::Privacy)))
}

/// The answer of the read `op`: the store failed.
fn unread(op: Op) -> ShellEvent {
    ShellEvent::Port(PortAnswer::SpaceLoaded {
        op,
        answer: Err(SpaceFault::Store),
    })
}

/// What the form of `shell` shows.
fn shown_form(shell: &Shell) -> Option<Form> {
    shell.settings.as_ref().and_then(KeepPage::shown_form)
}

#[test]
fn the_privacy_page_reads_again_after_a_failed_read_when_it_is_opened_again() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let first = reading(&shell);
    moved(&mut shell, unread(first));
    // A press on the page that is open reads nothing.
    let stay = user(UserEvent::SettingsPagePressed(Page::Privacy));
    assert_eq!(moved(&mut shell, stay), ShellEffect::None);
    let effect = away_and_back(&mut shell);
    assert_eq!(
        effect,
        ShellEffect::LoadSpace {
            op: reading(&shell)
        }
    );

    // The read after a save failed: what was saved is still in the form.
    let mut shell = page(None);
    moved(&mut shell, save(Choice::Newest, "500"));
    let effect = moved(&mut shell, user(UserEvent::KeepConfirmed));
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("nothing is saved: {effect:?}");
    };
    moved(&mut shell, saved(op, keep, Ok(())));
    let second = reading(&shell);
    moved(&mut shell, unread(second));
    let sent = shown_form(&shell);
    assert_eq!(sent.as_ref().map(|form| form.typed.as_str()), Some("500"));
    assert!(matches!(
        away_and_back(&mut shell),
        ShellEffect::LoadSpace { .. }
    ));
    assert_eq!(shown_form(&shell), sent);
}

#[test]
fn a_choice_that_was_not_saved_is_gone_when_the_privacy_page_is_opened_again() {
    let mut shell = page(None);
    let stored = shown_form(&shell);
    moved(&mut shell, save(Choice::Newest, "500"));
    moved(&mut shell, user(UserEvent::KeepCancelled));
    // While the page stays open, the typed number stays.
    let typed = shown_form(&shell).map(|form| form.typed);
    assert_eq!(typed.as_deref(), Some("500"));
    assert_eq!(away_and_back(&mut shell), ShellEffect::None);
    assert_eq!(shown_form(&shell), stored);
}

/// The privacy page over the retention `before`, with 300 being saved: the
/// shell and the answer it waits for.
fn saving_300(before: Option<KeepNewest>) -> (Shell, Op) {
    let mut shell = page(before);
    moved(&mut shell, save(Choice::Newest, "300"));
    let effect = moved(&mut shell, user(UserEvent::KeepConfirmed));
    let ShellEffect::SetKeep { op, .. } = effect else {
        panic!("nothing is saved: {effect:?}");
    };
    (shell, op)
}

/// The composer of a chat whose message was refused because `full` is full.
fn full(full: Full) -> Composer {
    Composer {
        phase: ComposerPhase::Full(full),
        form: 1,
        refill: None,
        unsent: None,
    }
}

#[test]
fn a_save_that_ends_after_the_page_closed_lifts_the_notices_of_a_full_history() {
    let (mut shell, op) = saving_300(None);
    shell.composers.insert(key(1), full(Full::Device));
    moved(&mut shell, user(UserEvent::SettingsClosed));
    let effect = moved(&mut shell, saved(op, Some(newest(300)), Ok(())));
    // No page is open: nothing is read.
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.composer(key(1)).phase, ComposerPhase::Ready);
    // It ended: the page that opens again shows no save.
    moved(&mut shell, user(UserEvent::SettingsPressed));
    assert_eq!(saving(&shell), Save::Idle);
    assert_eq!(
        refused(&mut shell, saved(op, Some(newest(300)), Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn a_save_that_fails_after_the_page_closed_is_said_when_the_page_opens_again() {
    let (mut shell, op) = saving_300(None);
    shell.composers.insert(key(1), full(Full::Device));
    moved(&mut shell, user(UserEvent::SettingsClosed));
    let failed = saved(op, Some(newest(300)), Err(KeepFault::Store));
    assert_eq!(moved(&mut shell, failed), ShellEffect::None);
    assert_eq!(
        shell.composer(key(1)).phase,
        ComposerPhase::Full(Full::Device),
        "a failure makes no room"
    );
    // Another page of the settings does not use it up.
    moved(&mut shell, user(UserEvent::UsernamePressed));
    moved(&mut shell, user(UserEvent::SettingsClosed));
    moved(&mut shell, user(UserEvent::SettingsPressed));
    assert_eq!(saving(&shell), Save::Failed(KeepFault::Store));
    let form = shown_form(&shell).map(|form| form.typed);
    assert_eq!(form.as_deref(), Some("300"));
    // It was seen: the next opening is a fresh one.
    moved(&mut shell, user(UserEvent::SettingsClosed));
    moved(&mut shell, user(UserEvent::SettingsPressed));
    assert_eq!(saving(&shell), Save::Idle);
}

#[test]
fn a_failure_that_came_while_another_page_was_open_is_not_lost_with_the_settings() {
    let (mut shell, op) = saving_300(None);
    let language = user(UserEvent::SettingsPagePressed(Page::Language));
    moved(&mut shell, language);
    moved(
        &mut shell,
        saved(op, Some(newest(300)), Err(KeepFault::Store)),
    );
    moved(&mut shell, user(UserEvent::SettingsClosed));
    moved(&mut shell, user(UserEvent::SettingsPressed));
    assert_eq!(saving(&shell), Save::Failed(KeepFault::Store));
}

#[test]
fn the_page_that_opens_again_shows_the_save_that_runs_and_takes_no_second_one() {
    let (mut shell, op) = saving_300(None);
    moved(&mut shell, user(UserEvent::SettingsClosed));
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let running = Save::Saving {
        op,
        keep: Some(newest(300)),
    };
    assert_eq!(saving(&shell), running);
    // The read of the new page gives the new setting before the save answers.
    let read = reading(&shell);
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::SpaceLoaded {
            op: read,
            answer: Ok(space(Some(newest(300)))),
        }),
    );
    assert_eq!(refused(&mut shell, save(Choice::All, "")), Refusal::Busy);
    assert_eq!(saving(&shell), running);
    let effect = moved(&mut shell, saved(op, Some(newest(300)), Ok(())));
    assert!(
        matches!(effect, ShellEffect::LoadSpace { .. }),
        "{effect:?}"
    );
    assert_eq!(saving(&shell), Save::Saved(Some(newest(300))));
}
