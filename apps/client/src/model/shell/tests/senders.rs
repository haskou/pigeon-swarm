// SPDX-License-Identifier: AGPL-3.0-only
//! The choice of where a chat names the sender: it changes only after a write
//! that worked, and only on the accessibility page.

use super::keep::page as privacy_page;
use super::{moved, refused, user};
use crate::model::shell::{Page, Refusal, Shell, ShellEffect, ShellEvent, StoredChoice, UserEvent};
use crate::port::senders::SenderPlace;

/// The place that keeps the choice answered for `place`.
fn answered(place: SenderPlace, kept: bool) -> ShellEvent {
    user(UserEvent::SendersKept { place, kept })
}

/// The accessibility page, open.
fn page() -> Shell {
    let mut shell = privacy_page(None);
    let open = UserEvent::SettingsPagePressed(Page::Accessibility);
    moved(&mut shell, user(open));
    shell
}

#[test]
fn a_new_shell_names_the_sender_at_the_last_message_and_takes_the_choice_that_was_kept() {
    assert_eq!(Shell::new().senders, StoredChoice::new(SenderPlace::Last));
    for place in SenderPlace::ALL {
        let shell = Shell::new().with_senders(place);
        assert_eq!(shell.senders, StoredChoice::new(place));
    }
}

#[test]
fn a_choice_that_was_written_is_taken_and_one_that_was_not_changes_nothing() {
    let mut shell = page();
    let first = answered(SenderPlace::First, true);
    assert_eq!(moved(&mut shell, first), ShellEffect::None);
    assert_eq!(shell.senders, StoredChoice::new(SenderPlace::First));

    moved(&mut shell, answered(SenderPlace::Each, false));
    let failed = StoredChoice {
        value: SenderPlace::First,
        not_saved: true,
    };
    assert_eq!(shell.senders, failed);

    // The next one that works says nothing of the failure.
    moved(&mut shell, answered(SenderPlace::Each, true));
    assert_eq!(shell.senders, StoredChoice::new(SenderPlace::Each));
}

#[test]
fn the_line_of_a_failed_write_goes_with_the_page_and_the_choice_stays() {
    for leave in [
        UserEvent::SettingsPagePressed(Page::Language),
        UserEvent::SettingsClosed,
    ] {
        let mut shell = page();
        moved(&mut shell, answered(SenderPlace::First, true));
        moved(&mut shell, answered(SenderPlace::Each, false));
        assert!(shell.senders.not_saved);
        moved(&mut shell, user(leave));
        assert_eq!(shell.senders, StoredChoice::new(SenderPlace::First));
    }
}

#[test]
fn an_answer_on_another_page_is_refused() {
    let mut shell = privacy_page(None);
    let answer = answered(SenderPlace::First, true);
    assert_eq!(refused(&mut shell, answer), Refusal::Unexpected);
    assert_eq!(shell.senders, StoredChoice::new(SenderPlace::Last));
}
