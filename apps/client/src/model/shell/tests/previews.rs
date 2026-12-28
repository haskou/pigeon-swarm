// SPDX-License-Identifier: AGPL-3.0-only
//! The choice of the last messages in the chat list: it changes only after a
//! write that worked, and only on the privacy page.

use super::keep::page;
use super::{moved, refused, user};
use crate::model::shell::{Page, Refusal, Shell, ShellEffect, StoredChoice, UserEvent};

/// The place that keeps the choice answered for `shown`.
fn answered(shown: bool, kept: bool) -> crate::model::shell::ShellEvent {
    user(UserEvent::PreviewsKept { shown, kept })
}

#[test]
fn a_new_shell_shows_the_last_messages_and_takes_the_choice_that_was_kept() {
    assert_eq!(Shell::new().previews, StoredChoice::new(true));
    assert_eq!(
        Shell::new().with_previews(false).previews,
        StoredChoice::new(false)
    );
}

#[test]
fn a_choice_that_was_written_is_shown_and_one_that_was_not_changes_nothing() {
    let mut shell = page(None);
    assert_eq!(moved(&mut shell, answered(false, true)), ShellEffect::None);
    assert_eq!(shell.previews, StoredChoice::new(false));

    moved(&mut shell, answered(true, false));
    let failed = StoredChoice {
        value: false,
        not_saved: true,
    };
    assert_eq!(shell.previews, failed);

    // The next one that works says nothing of the failure.
    moved(&mut shell, answered(true, true));
    assert_eq!(shell.previews, StoredChoice::new(true));
}

#[test]
fn the_line_of_a_failed_write_goes_with_the_page_and_the_choice_stays() {
    for leave in [
        UserEvent::SettingsPagePressed(Page::Language),
        UserEvent::SettingsClosed,
    ] {
        let mut shell = page(None);
        moved(&mut shell, answered(false, true));
        moved(&mut shell, answered(true, false));
        assert!(shell.previews.not_saved);
        moved(&mut shell, user(leave));
        assert_eq!(shell.previews, StoredChoice::new(false));
    }
}

#[test]
fn an_answer_on_another_page_is_refused() {
    let mut shell = page(None);
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Language)),
    );
    assert_eq!(
        refused(&mut shell, answered(false, true)),
        Refusal::Unexpected
    );
    assert_eq!(shell.previews, StoredChoice::new(true));
}
