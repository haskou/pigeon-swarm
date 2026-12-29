// SPDX-License-Identifier: AGPL-3.0-only
//! The card of an unlock whose device state cannot be read: its words, its two
//! answers, and that no answer but a read opens the account.

use super::{Run, say};
use crate::model::first_run::{Session, Stage, Unlock, UnlockState};
use crate::port::doubles::{Call, Script, held, unlocked};
use crate::port::first_run::{UnlockAnswer, UnlockPolicy};
use crate::port::notices::Unread;
use crate::screens::first_run::forms;
use crate::screens::first_run::handlers::Control;
use crate::test_probes::escaped;
use crate::text::removed::state as key;

/// The password of these tests.
const PASSWORD: &str = "planted-state-password";

/// A flow whose unlock could not read the state of this device, and that
/// answers a second read with `again`.
fn not_read(again: UnlockAnswer) -> Run {
    let mut script = Script::all_good();
    script.unlock = Ok(UnlockAnswer::NotRead(held(), Unread::State));
    script.state_again = Ok(again);
    let mut run = Run::with(Stage::Unlock(Unlock::fresh(None)), Session::new(), script);
    assert!(run.submit(Control::UnlockSubmit, &[(forms::PASSWORD, PASSWORD)]));
    run
}

/// The state of the gate of `run`.
fn state_of(run: &Run) -> Option<UnlockState> {
    let Stage::Unlock(unlock) = run.stage() else {
        return None;
    };
    Some(unlock.state)
}

/// The markup of the button of `control` in `html`.
fn button_of(html: &str, control: Control) -> &str {
    let form = format!("form=\"{}\"", control.form());
    let at = html
        .find(&form)
        .unwrap_or_else(|| panic!("no button of {control:?} in {html}"));
    let start = html[..at].rfind("<button").expect("a button");
    let end = html[at..].find("</button>").expect("the end of the button");
    &html[start..at + end]
}

#[test]
fn a_state_that_cannot_be_read_says_so_and_offers_try_again_or_lock() {
    let html = not_read(UnlockAnswer::NotRead(held(), Unread::State)).html();
    assert!(html.contains(&escaped(&say(key::TITLE))), "{html}");
    assert!(html.contains(&escaped(&say(key::TEXT))), "{html}");
    let retry = button_of(&html, Control::UnlockRetry);
    assert!(retry.ends_with(">Try again"), "{retry}");
    assert!(retry.contains("autofocus"), "{retry}");
    let lock = button_of(&html, Control::UnlockLock);
    assert!(lock.ends_with(">Lock Pigeon Swarm"), "{lock}");
    assert!(!lock.contains("autofocus"), "{lock}");
    // Nothing else is offered: no password, no restore, no node.
    assert_eq!(html.matches("<button").count(), 2, "{html}");
    assert!(!html.contains("<input"), "{html}");
}

#[test]
fn while_the_state_is_read_again_both_buttons_are_off_and_keep_their_words() {
    let html = Run::at(
        Stage::Unlock(Unlock {
            state: UnlockState::ReadingAgain(Unread::State),
            ..Unlock::fresh(None)
        }),
        Session::new(),
    )
    .html();
    for (control, label) in [
        (Control::UnlockRetry, ">Try again"),
        (Control::UnlockLock, ">Lock Pigeon Swarm"),
    ] {
        let button = button_of(&html, control);
        assert!(button.contains("disabled"), "{button}");
        assert!(button.ends_with(label), "{button}");
    }
}

#[test]
fn try_again_reads_the_state_and_stays_closed_while_it_cannot_be_read() {
    let mut run = not_read(UnlockAnswer::NotRead(held(), Unread::State));
    assert!(run.press(Control::UnlockRetry));
    assert_eq!(state_of(&run), Some(UnlockState::NotRead(Unread::State)));
    assert_eq!(
        run.backend.calls(),
        [
            Call::Unlock(PASSWORD.to_owned(), UnlockPolicy::Checked),
            Call::ReadStateAgain,
        ]
    );
}

#[test]
fn a_state_read_at_last_asks_for_the_node_or_opens_for_reading() {
    let mut member = not_read(UnlockAnswer::Opened(unlocked()));
    assert!(member.press(Control::UnlockRetry));
    assert!(matches!(member.stage(), Stage::Node(_)));
    let mut removed = not_read(UnlockAnswer::Removed {
        account: held(),
        changes: Ok(Vec::new()),
    });
    assert!(removed.press(Control::UnlockRetry));
    assert_eq!(state_of(&removed), Some(UnlockState::OpenedToRead));
    assert_eq!(removed.backend.calls().last(), Some(&Call::OpenToRead));
}

#[test]
fn lock_closes_the_account_and_asks_for_the_password_again() {
    let mut run = not_read(UnlockAnswer::Opened(unlocked()));
    assert!(run.press(Control::UnlockLock));
    assert_eq!(state_of(&run), Some(UnlockState::Form { problem: None }));
    assert_eq!(run.backend.calls().last(), Some(&Call::CloseUnlocked));
    let html = run.html();
    assert!(html.contains("Unlock Pigeon Swarm"), "{html}");
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
}
