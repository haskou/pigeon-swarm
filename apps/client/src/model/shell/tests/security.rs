// SPDX-License-Identifier: AGPL-3.0-only
//! The Security and recovery page: the check of the paper copy with each of its
//! answers, the new empty field after each of them, the answers it refuses, and
//! that nothing of a check stays once the page is left.

use super::{moved, port, refused, user};
use crate::model::first_run::strings::{Notice, Tone};
use crate::model::shell::strings::security::{Said, not_right};
use crate::model::shell::{
    NotRight, Op, Page, PortAnswer, Refusal, SecurityPage, Shell, ShellEffect, ShellEvent,
    UserEvent,
};
use crate::port::doubles::account_number;
use crate::port::paper::{PaperCopy, PaperFault};
use crate::text::security::answer as words;
use crate::text::shell::notice;

/// Every answer of the port that is no match, with what the form says of it.
fn not_matches() -> [(Result<PaperCopy, PaperFault>, NotRight); 5] {
    [
        (Ok(PaperCopy::NoMatch), NotRight::OtherSeed),
        (
            Ok(PaperCopy::Groups(vec![3, 7])),
            NotRight::Groups(vec![3, 7]),
        ),
        (Ok(PaperCopy::NotASeed), NotRight::NoSeed),
        (Err(PaperFault::NotChecked), NotRight::NotChecked),
        (Err(PaperFault::Closed), NotRight::Closed),
    ]
}

/// The Security and recovery page, opened from the menu.
fn overview() -> Shell {
    let mut shell = Shell::new().with_account_number(Some(account_number("AAAA BBBB CCCC DDDD")));
    moved(&mut shell, user(UserEvent::SettingsPressed));
    moved(&mut shell, to(Page::Security));
    assert_eq!(shell.security, SecurityPage::Overview);
    shell
}

/// The press of the menu item of `page`.
fn to(page: Page) -> ShellEvent {
    user(UserEvent::SettingsPagePressed(page))
}

/// The form of the paper copy, with nothing typed yet.
fn typing() -> Shell {
    let mut shell = overview();
    moved(&mut shell, user(UserEvent::PaperOpenPressed));
    shell
}

/// Sends the form of `shell`, and gives the check that runs.
#[track_caller]
fn send(shell: &mut Shell) -> Op {
    let effect = moved(shell, user(UserEvent::PaperSent));
    let ShellEffect::CheckPaperCopy { op } = effect else {
        panic!("no check in {effect:?}");
    };
    assert_eq!(shell.security, SecurityPage::Checking(op));
    op
}

/// The answer `answer` of the check `op`.
fn checked(op: Op, answer: Result<PaperCopy, PaperFault>) -> ShellEvent {
    port(PortAnswer::PaperChecked { op, answer })
}

/// The form after a check that answered `answer`.
fn after(answer: Result<PaperCopy, PaperFault>) -> Shell {
    let mut shell = typing();
    let op = send(&mut shell);
    assert_eq!(moved(&mut shell, checked(op, answer)), ShellEffect::None);
    shell
}

/// What the form of `shell` says of the last check.
#[track_caller]
fn said(shell: &Shell) -> Said {
    let SecurityPage::Typing {
        last: Some((_, last)),
        revealed: false,
    } = &shell.security
    else {
        panic!("no masked form after a check: {:?}", shell.security);
    };
    not_right(last)
}

#[test]
fn a_right_copy_shows_the_number_of_this_account() {
    let shell = after(Ok(PaperCopy::Match));
    assert_eq!(shell.security, SecurityPage::Right);
    // The answer brings no number: the shell shows the one it holds.
    assert_eq!(
        shell.account_number,
        Some(account_number("AAAA BBBB CCCC DDDD"))
    );
}

#[test]
fn another_seed_does_not_match() {
    assert_eq!(
        said(&after(Ok(PaperCopy::NoMatch))),
        Said::Notice(Notice::danger(words::OTHER_TITLE, words::OTHER_TEXT))
    );
}

#[test]
fn groups_are_named_from_one() {
    for (groups, key) in [
        (vec![1], words::GROUP),
        (vec![7], words::GROUP),
        (vec![1, 16], words::GROUPS_OF_MANY),
        ((1..=16).collect(), words::GROUPS_OF_MANY),
    ] {
        let shell = after(Ok(PaperCopy::Groups(groups.clone())));
        assert_eq!(said(&shell), Said::Groups(Tone::Danger, key, groups));
    }
}

#[test]
fn a_text_that_is_no_seed_says_so_and_compares_nothing() {
    assert_eq!(
        said(&after(Ok(PaperCopy::NotASeed))),
        Said::Line(Tone::Danger, words::NO_SEED)
    );
}

#[test]
fn a_check_that_did_not_run_never_says_no_match() {
    assert_eq!(
        said(&after(Err(PaperFault::NotChecked))),
        Said::Notice(Notice::warn(words::NOT_RUN_TITLE, words::NOT_RUN_TEXT))
    );
    assert_eq!(
        said(&after(Err(PaperFault::Closed))),
        Said::Notice(Notice::danger(
            notice::CLOSED_TITLE,
            notice::START_AGAIN_TEXT
        ))
    );
}

#[test]
fn every_outcome_gives_a_new_empty_field() {
    for (answer, not_right) in not_matches() {
        let mut shell = typing();
        let mut keys = vec![shell.security.form_key()];
        // Twice, so an answer that comes again gives a new field too.
        for _ in 0..2 {
            // Without a submit the field stays, and with it what was typed.
            moved(&mut shell, user(UserEvent::PaperRevealToggled));
            assert_eq!(shell.security.form_key(), keys[keys.len() - 1]);
            let op = send(&mut shell);
            keys.push(shell.security.form_key());
            moved(&mut shell, checked(op, answer.clone()));
            keys.push(shell.security.form_key());
            assert_eq!(
                shell.security,
                SecurityPage::Typing {
                    revealed: false,
                    last: Some((op, not_right.clone())),
                }
            );
        }
        let all = keys.len();
        assert!(keys.iter().all(Option::is_some), "{keys:?}");
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), all, "{keys:?}");
    }
    assert_eq!(after(Ok(PaperCopy::Match)).security.form_key(), None);
}

#[test]
fn show_is_a_flag_of_the_form_and_nothing_else_has_it() {
    let mut shell = typing();
    for revealed in [true, false, true] {
        moved(&mut shell, user(UserEvent::PaperRevealToggled));
        let form = SecurityPage::Typing {
            revealed,
            last: None,
        };
        assert_eq!(shell.security, form);
    }
    send(&mut shell);
    assert_eq!(
        refused(&mut shell, user(UserEvent::PaperRevealToggled)),
        Refusal::Unexpected
    );
}

/// The ways to leave the check: back to the page, to another page, to the same
/// one from the menu, to the nodes from the banner, and to the chats.
fn ways_out() -> [UserEvent; 5] {
    [
        UserEvent::PaperLeft,
        UserEvent::SettingsPagePressed(Page::Privacy),
        UserEvent::SettingsPagePressed(Page::Security),
        UserEvent::NodesPressed,
        UserEvent::SettingsClosed,
    ]
}

#[test]
fn an_answer_after_the_page_was_left_changes_nothing() {
    for way in ways_out() {
        for (answer, _) in not_matches()
            .into_iter()
            .chain([(Ok(PaperCopy::Match), NotRight::OtherSeed)])
        {
            let mut shell = typing();
            let op = send(&mut shell);
            // The control: on the page the same answer is taken.
            moved(&mut shell.clone(), checked(op, answer.clone()));
            moved(&mut shell, user(way.clone()));
            assert_eq!(shell.security, SecurityPage::Overview, "{way:?}");
            let refusal = refused(&mut shell, checked(op, answer));
            assert_eq!(refusal, Refusal::Unexpected, "{way:?}");
        }
    }
}

#[test]
fn no_result_is_there_when_the_page_opens_again() {
    for (answer, _) in not_matches()
        .into_iter()
        .chain([(Ok(PaperCopy::Match), NotRight::OtherSeed)])
    {
        for way in ways_out() {
            let mut shell = after(answer.clone());
            let closes = way == UserEvent::SettingsClosed;
            moved(&mut shell, user(way));
            if closes {
                moved(&mut shell, user(UserEvent::SettingsPressed));
            }
            moved(&mut shell, to(Page::Security));
            assert_eq!(shell.security, SecurityPage::Overview);
        }
    }
}

#[test]
fn an_answer_of_an_earlier_check_does_not_land_in_the_next() {
    let mut shell = typing();
    let first = send(&mut shell);
    moved(&mut shell, user(UserEvent::PaperLeft));
    moved(&mut shell, user(UserEvent::PaperOpenPressed));
    let second = send(&mut shell);
    assert_ne!(first, second);
    refused(&mut shell, checked(first, Ok(PaperCopy::Match)));
    moved(&mut shell, checked(second, Ok(PaperCopy::NoMatch)));
    assert_ne!(shell.security, SecurityPage::Right);
}

#[test]
fn a_form_is_sent_once_and_only_where_there_is_one() {
    let mut shell = typing();
    send(&mut shell);
    assert_eq!(
        refused(&mut shell, user(UserEvent::PaperSent)),
        Refusal::Busy
    );
    let mut elsewhere = overview();
    moved(&mut elsewhere, to(Page::Devices));
    for mut shell in [
        Shell::new(),
        overview(),
        after(Ok(PaperCopy::Match)),
        elsewhere,
    ] {
        assert_eq!(
            refused(&mut shell, user(UserEvent::PaperSent)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn a_press_that_the_page_does_not_offer_is_refused() {
    for event in [UserEvent::PaperLeft, UserEvent::PaperRevealToggled] {
        assert_eq!(refused(&mut overview(), user(event)), Refusal::Unexpected);
    }
    for mut shell in [Shell::new(), typing(), after(Ok(PaperCopy::Match))] {
        assert_eq!(
            refused(&mut shell, user(UserEvent::PaperOpenPressed)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn lock_during_a_check_leaves_no_state() {
    let mut shell = typing();
    let op = send(&mut shell);
    assert_eq!(
        moved(&mut shell, user(UserEvent::LockPressed)),
        ShellEffect::Lock
    );
    assert_eq!(shell.security, SecurityPage::Overview);
    assert_eq!(shell.settings, None);
    refused(&mut shell, checked(op, Ok(PaperCopy::Match)));
}
