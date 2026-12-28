// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password: its three ends, what is told of each and where,
//! that it does not end with its page, and the line for the unlock screen.

use super::{moved, port, refused, user};
use crate::model::first_run::PasswordDoubt;
use crate::model::first_run::strings::unlock;
use crate::model::shell::strings::password::{Said, UNSURE, again, card, not_done};
use crate::model::shell::{
    ChangeState, NotDone, Op, Opener, Page, PasswordField, PortAnswer, Refusal, Revealed,
    SecurityPage, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::first_run::{CharacterPlace, MemorySize, ProtectRefusal, UnlockFault};
use crate::port::password::{BrokenRule, ChangeFault, PasswordChanged};
use crate::secret::{PasswordRefusal, PasswordVerdict};
use crate::text::common::words::TRY_AGAIN;
use crate::text::first_run::{protect as protect_key, unlock as unlock_key};
use crate::text::password::{busy, end, form as key};
use std::num::NonZeroUsize;

/// An answer of the port.
type Answer = Result<PasswordChanged, ChangeFault>;

const CONFIRMED: Answer = Ok(PasswordChanged::Confirmed);
const NOT_CONFIRMED: Answer = Ok(PasswordChanged::NotConfirmed);
const CLOSED: Answer = Err(ChangeFault::Closed);
const WRONG: Answer = Err(ChangeFault::Current(UnlockFault::WrongPasswordOrFactor));

/// Two amounts of memory.
const SHORT: UnlockFault = UnlockFault::MemoryShort {
    needed: MemorySize::bytes(1_500_000_000),
    available: MemorySize::bytes(250_000_000),
};

/// The place of a character of a new password.
fn place() -> CharacterPlace {
    CharacterPlace::new(NonZeroUsize::new(11).expect("not zero"))
}

/// Every answer that changed nothing, with what the form says of it.
fn refusals() -> Vec<(Answer, Said)> {
    let current = |fault, notice| (Err(ChangeFault::Current(fault)), Said::Notice(notice));
    let new = |refusal, said| (Err(ChangeFault::New(refusal)), said);
    let under = |help| Said::Under(PasswordField::New, help);
    let other = not_done(NotDone::Other);
    vec![
        (
            WRONG,
            Said::Under(PasswordField::Current, unlock_key::WRONG_PASSWORD),
        ),
        (
            Err(ChangeFault::Current(SHORT)),
            Said::Memory(unlock::memory(
                MemorySize::bytes(1_500_000_000),
                MemorySize::bytes(250_000_000),
            )),
        ),
        current(UnlockFault::AllocFailed, unlock::ALLOC_FAILED),
        current(UnlockFault::KeyStoreTemporary, unlock::TEMPORARY),
        current(UnlockFault::AnotherKeyStore, unlock::ANOTHER_STORE),
        current(UnlockFault::KeyStoreAdapterFault, unlock::ADAPTER_FAULT),
        current(UnlockFault::KeyOfAnotherBuild, unlock::ANOTHER_BUILD),
        current(UnlockFault::KeyLost, unlock::LOST),
        new(
            ProtectRefusal::PasswordTooShort,
            under(protect_key::PASSWORD_SHORT_HELP),
        ),
        new(
            ProtectRefusal::PasswordRefused,
            under(protect_key::PASSWORD_REFUSED_HELP),
        ),
        new(
            ProtectRefusal::PasswordCharacter(place()),
            Said::Character(place()),
        ),
        (Err(ChangeFault::NotChanged), other),
        (Err(ChangeFault::Current(UnlockFault::Unclassified)), other),
        (Err(ChangeFault::New(ProtectRefusal::Unclassified)), other),
    ]
}

/// The press of the menu item of `page`.
fn to(page: Page) -> ShellEvent {
    user(UserEvent::SettingsPagePressed(page))
}

/// The Security and recovery page.
fn overview() -> Shell {
    let mut shell = Shell::new();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    moved(&mut shell, to(Page::Security));
    shell
}

/// The form, with nothing typed yet.
fn typing() -> Shell {
    let mut shell = overview();
    moved(&mut shell, user(UserEvent::PasswordOpenPressed));
    shell
}

/// Sends the form of `shell` with `verdict`, which must be sent on.
#[track_caller]
fn send(shell: &mut Shell, verdict: PasswordVerdict) -> Op {
    let effect = moved(shell, user(UserEvent::PasswordSent(verdict)));
    let ShellEffect::ChangePassword { op } = effect else {
        panic!("no change in {effect:?}");
    };
    op
}

/// The answer `answer` of the change `op`.
fn answered(op: Op, answer: Answer) -> ShellEvent {
    port(PortAnswer::PasswordAnswered { op, answer })
}

/// Sends a form that is ready and gives it `answer`.
fn change(shell: &mut Shell, answer: Answer) {
    let op = send(shell, PasswordVerdict::Ready);
    assert_eq!(moved(shell, answered(op, answer)), ShellEffect::None);
}

/// The shell after a change that ended with `answer`, on its page.
fn after(answer: Answer) -> Shell {
    let mut shell = typing();
    change(&mut shell, answer);
    shell
}

/// Why the last submit changed nothing, if the form is shown and masked.
fn last(shell: &Shell) -> Option<NotDone> {
    match &shell.password.state {
        ChangeState::Form { revealed, last, .. } if *revealed == Revealed::default() => {
            last.map(|(_, why)| why)
        }
        ChangeState::Form { .. }
        | ChangeState::Working { .. }
        | ChangeState::Done
        | ChangeState::Unsure { .. } => None,
    }
}

/// What the unlock screen is told of the password when `shell` locks now.
#[track_caller]
fn told_after_a_lock(shell: &Shell) -> PasswordDoubt {
    let mut shell = shell.clone();
    assert_eq!(
        moved(&mut shell, user(UserEvent::LockPressed)),
        ShellEffect::Lock
    );
    // Nothing else of the change outlives the press.
    let locking = Shell::new().password;
    assert_eq!(shell.password.state, locking.state);
    let effect = moved(&mut shell, port(PortAnswer::Locked));
    assert_eq!(shell, Shell::new());
    let ShellEffect::ReturnToUnlock { password, .. } = effect else {
        panic!("no way back in {effect:?}");
    };
    password
}

// ---- the three ends --------------------------------------------------------

#[test]
fn each_answer_has_its_own_state() {
    let done = after(CONFIRMED);
    assert_eq!(done.password.state, ChangeState::Done);
    for (answer, closed) in [(NOT_CONFIRMED, false), (CLOSED, true)] {
        let state = after(answer).password.state;
        assert_eq!(state, ChangeState::Unsure { closed }, "{answer:?}");
    }
    for (answer, said) in refusals() {
        let shell = after(answer);
        let why = last(&shell).expect("the masked form says why");
        assert_eq!(not_done(why), said, "{answer:?}");
        assert_eq!(shell.security, SecurityPage::Password);
    }
}

#[test]
fn a_change_that_is_not_confirmed_never_reads_as_a_failure_or_a_success() {
    for answer in [NOT_CONFIRMED, CLOSED] {
        let line = card(&after(answer).password.state);
        assert_eq!(line, Some(end::UNSURE_TITLE), "{answer:?}");
    }
    // The control: each of the other two does.
    let line = |answer| card(&after(answer).password.state);
    assert_eq!(line(CONFIRMED), Some(end::DONE_TITLE));
    assert_eq!(
        line(Err(ChangeFault::NotChanged)),
        Some(end::NOT_CHANGED_TITLE)
    );
    assert_eq!(card(&typing().password.state), None);
}

#[test]
fn an_answer_that_never_came_does_not_say_nothing_was_changed() {
    let mut shell = typing();
    send(&mut shell, PasswordVerdict::Ready);
    assert_eq!(card(&shell.password.state), Some(busy::CARD));
    assert_eq!(told_after_a_lock(&shell), PasswordDoubt::MayHaveChanged);
    // The control: a refusal of the library does say so.
    let shell = after(Err(ChangeFault::NotChanged));
    assert_eq!(last(&shell), Some(NotDone::Other));
    assert_eq!(told_after_a_lock(&shell), PasswordDoubt::Settled);
}

#[test]
fn the_main_button_asks_for_the_same_again_only_after_a_notice_of_a_cause() {
    assert_eq!(again(None), key::TITLE);
    for why in [
        NotDone::NotSent(PasswordRefusal::Mismatch),
        NotDone::NotSent(PasswordRefusal::EdgeSpace),
        NotDone::NotSent(PasswordRefusal::Breaks(BrokenRule::TooShort)),
        NotDone::Current(UnlockFault::WrongPasswordOrFactor),
        NotDone::New(ProtectRefusal::PasswordTooShort),
        NotDone::New(ProtectRefusal::PasswordCharacter(place())),
    ] {
        assert_eq!(again(Some(why)), key::TITLE, "{why:?}");
    }
    assert_eq!(again(Some(NotDone::Current(SHORT))), unlock_key::RETRY);
    for why in [
        NotDone::Current(UnlockFault::KeyStoreTemporary),
        NotDone::Current(UnlockFault::KeyLost),
        NotDone::Other,
    ] {
        assert_eq!(again(Some(why)), TRY_AGAIN, "{why:?}");
    }
}

// ---- the form --------------------------------------------------------------

#[test]
fn two_different_new_passwords_send_nothing() {
    let mut shell = typing();
    let sent = user(UserEvent::PasswordSent(PasswordVerdict::Mismatch));
    assert_eq!(moved(&mut shell, sent), ShellEffect::None);
    assert_eq!(
        last(&shell),
        Some(NotDone::NotSent(PasswordRefusal::Mismatch))
    );
    assert_eq!(told_after_a_lock(&shell), PasswordDoubt::Settled);
    // The control: equal ones are sent.
    send(&mut shell, PasswordVerdict::Ready);
}

#[test]
fn a_new_password_that_breaks_a_rule_sends_nothing_and_has_the_words_of_the_port() {
    for rule in [
        BrokenRule::TooShort,
        BrokenRule::Character(place()),
        BrokenRule::Refused,
    ] {
        let mut shell = typing();
        let sent = user(UserEvent::PasswordSent(PasswordVerdict::Breaks(rule)));
        assert_eq!(moved(&mut shell, sent), ShellEffect::None);
        assert_eq!(
            last(&shell),
            Some(NotDone::NotSent(PasswordRefusal::Breaks(rule)))
        );
        let of_the_port = not_done(NotDone::New(rule.refusal()));
        assert_eq!(
            not_done(NotDone::NotSent(PasswordRefusal::Breaks(rule))),
            of_the_port
        );
        assert_eq!(told_after_a_lock(&shell), PasswordDoubt::Settled);
    }
}

#[test]
fn a_space_at_an_end_is_told_once() {
    let mut shell = typing();
    let sent = user(UserEvent::PasswordSent(PasswordVerdict::EdgeSpace));
    assert_eq!(moved(&mut shell, sent.clone()), ShellEffect::None);
    assert_eq!(
        last(&shell),
        Some(NotDone::NotSent(PasswordRefusal::EdgeSpace))
    );
    // The next one is taken as typed, also after a refusal.
    for answer in [WRONG, Err(ChangeFault::NotChanged)] {
        let op = send(&mut shell, PasswordVerdict::EdgeSpace);
        moved(&mut shell, answered(op, answer));
    }
    // A form that is opened anew tells it again.
    moved(&mut shell, user(UserEvent::PasswordLeft));
    moved(&mut shell, user(UserEvent::PasswordOpenPressed));
    assert_eq!(moved(&mut shell, sent), ShellEffect::None);
}

#[test]
fn only_a_submit_that_was_sent_gives_a_new_form_and_each_one_masks_it() {
    let local = [
        PasswordVerdict::Mismatch,
        PasswordVerdict::Breaks(BrokenRule::TooShort),
        PasswordVerdict::EdgeSpace,
        PasswordVerdict::Mismatch,
    ];
    let mut shell = typing();
    let mut keys = vec![shell.password.state.form_key()];
    let mut next = |shell: &mut Shell, keeps: bool, submit: &dyn Fn(&mut Shell)| {
        for field in [
            PasswordField::Current,
            PasswordField::New,
            PasswordField::Repeat,
        ] {
            moved(shell, user(UserEvent::PasswordRevealToggled(field)));
        }
        // Show keeps the form, and with it what was typed.
        assert_eq!(Some(&shell.password.state.form_key()), keys.last());
        submit(shell);
        assert!(last(shell).is_some(), "{shell:?}");
        let key = shell.password.state.form_key();
        if keeps {
            assert_eq!(Some(&key), keys.last(), "{shell:?}");
        } else {
            keys.push(key);
        }
    };
    let refuse = |shell: &mut Shell, verdict| {
        moved(shell, user(UserEvent::PasswordSent(verdict)));
    };
    for verdict in local {
        next(&mut shell, true, &|shell| refuse(shell, verdict));
    }
    for (answer, _) in refusals() {
        for _ in 0..2 {
            next(&mut shell, false, &|shell| change(shell, answer));
        }
        // Also in a form that a change gave.
        next(&mut shell, true, &|shell| {
            refuse(shell, PasswordVerdict::Mismatch);
        });
    }
    let all = keys.len();
    assert!(keys.iter().all(Option::is_some), "{keys:?}");
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), all, "{keys:?}");
}

#[test]
fn show_is_of_one_field() {
    let mut shell = typing();
    for (field, revealed) in [
        (PasswordField::Current, [true, false, false]),
        (PasswordField::New, [true, true, false]),
        (PasswordField::Repeat, [true, true, true]),
        (PasswordField::New, [true, false, true]),
    ] {
        moved(&mut shell, user(UserEvent::PasswordRevealToggled(field)));
        let ChangeState::Form { revealed: seen, .. } = &shell.password.state else {
            panic!("no form");
        };
        assert_eq!([seen.current, seen.new, seen.repeat], revealed);
    }
}

#[test]
fn a_second_submit_during_the_work_is_refused() {
    let mut shell = typing();
    let sent = user(UserEvent::PasswordSent(PasswordVerdict::Ready));
    let op = send(&mut shell, PasswordVerdict::Ready);
    assert_eq!(refused(&mut shell, sent.clone()), Refusal::Busy);
    // Nor is it taken from a page without the form, or for an earlier change.
    for mut elsewhere in [Shell::new(), overview(), after(CONFIRMED)] {
        assert_eq!(refused(&mut elsewhere, sent.clone()), Refusal::Unexpected);
    }
    moved(&mut shell, answered(op, WRONG));
    let second = send(&mut shell, PasswordVerdict::Ready);
    assert_ne!(op, second);
    refused(&mut shell, answered(op, CONFIRMED));
    moved(&mut shell, answered(second, CONFIRMED));
}

/// Each state of the page with the presses that it does not offer.
fn not_offered() -> Vec<(Shell, Vec<UserEvent>)> {
    let toggle = UserEvent::PasswordRevealToggled(PasswordField::New);
    let mut working = typing();
    send(&mut working, PasswordVerdict::Ready);
    vec![
        (
            overview(),
            vec![
                UserEvent::PasswordLeft,
                UserEvent::PasswordEndRead,
                UserEvent::CompromisedLeft,
                UserEvent::PaperLeft,
                toggle.clone(),
            ],
        ),
        (
            typing(),
            vec![
                UserEvent::PasswordEndRead,
                UserEvent::PaperOpenPressed,
                UserEvent::PaperLeft,
                UserEvent::PaperSent,
            ],
        ),
        (
            working,
            vec![
                UserEvent::PasswordEndRead,
                UserEvent::CompromisedPressed,
                toggle,
            ],
        ),
        (after(CLOSED), vec![UserEvent::PasswordEndRead]),
        (Shell::new(), vec![UserEvent::PasswordOpenPressed]),
    ]
}

#[test]
fn a_press_that_the_page_does_not_offer_is_refused() {
    for (shell, events) in not_offered() {
        for event in events {
            let mut shell = shell.clone();
            let name = format!("{event:?}");
            let refusal = refused(&mut shell, user(event));
            assert_eq!(refusal, Refusal::Unexpected, "{name}");
        }
    }
}

// ---- the change and its page -----------------------------------------------

/// The ways to leave the page while the change runs.
fn ways_out() -> [UserEvent; 5] {
    [
        UserEvent::PasswordLeft,
        UserEvent::SettingsPagePressed(Page::Privacy),
        UserEvent::SettingsPagePressed(Page::Security),
        UserEvent::NodesPressed,
        UserEvent::SettingsClosed,
    ]
}

/// Opens the Security and recovery page of `shell` again.
fn back_to_security(shell: &mut Shell) {
    if shell.settings.is_none() {
        moved(shell, user(UserEvent::SettingsPressed));
    }
    moved(shell, to(Page::Security));
}

#[test]
fn leaving_the_page_keeps_the_change_and_coming_back_shows_it() {
    let refusal = |why| ChangeState::Form {
        revealed: Revealed::default(),
        since: Some(Op::new(0)),
        last: Some((Op::new(0), why)),
    };
    for way in ways_out() {
        for (answer, end) in [
            (CONFIRMED, ChangeState::Done),
            (NOT_CONFIRMED, ChangeState::Unsure { closed: false }),
            (CLOSED, ChangeState::Unsure { closed: true }),
            (
                WRONG,
                refusal(NotDone::Current(UnlockFault::WrongPasswordOrFactor)),
            ),
        ] {
            let mut shell = typing();
            let op = send(&mut shell, PasswordVerdict::Ready);
            let working = shell.password.clone();
            moved(&mut shell, user(way.clone()));
            assert_eq!(shell.password, working, "{way:?}");
            assert_eq!(shell.security, SecurityPage::Overview, "{way:?}");
            moved(&mut shell, answered(op, answer));
            back_to_security(&mut shell);
            // The card says how it ended, and its button opens it.
            assert_eq!(card(&shell.password.state), card(&end), "{way:?}");
            moved(&mut shell, user(UserEvent::PasswordOpenPressed));
            match last(&shell) {
                // The number of the change is no matter of this test.
                Some(why) => assert_eq!(refusal(why), end, "{way:?}"),
                None => assert_eq!(shell.password.state, end, "{way:?}"),
            }
        }
    }
}

#[test]
fn a_result_waits_until_done() {
    for answer in [CONFIRMED, NOT_CONFIRMED] {
        let mut shell = after(answer);
        let end = shell.password.state.clone();
        for _ in 0..2 {
            moved(&mut shell, user(UserEvent::SettingsClosed));
            back_to_security(&mut shell);
            moved(&mut shell, user(UserEvent::PasswordOpenPressed));
            assert_eq!(shell.password.state, end);
        }
        moved(&mut shell, user(UserEvent::PasswordEndRead));
        assert_eq!(shell.security, SecurityPage::Overview);
        assert_eq!(card(&shell.password.state), None);
    }
    // A refusal that was on screen ends with its form.
    let mut shell = after(WRONG);
    moved(&mut shell, user(UserEvent::PasswordLeft));
    assert_eq!(card(&shell.password.state), None);
}

#[test]
fn done_over_the_chats_closes_the_notice_and_nothing_else() {
    let mut shell = after(NOT_CONFIRMED);
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert_eq!(UNSURE.title, end::UNSURE_TITLE);
    moved(&mut shell, user(UserEvent::PasswordEndRead));
    assert_eq!(shell.settings, None);
    assert_eq!(card(&shell.password.state), None);
    // A change that is done has its page, and no notice elsewhere.
    let mut shell = after(CONFIRMED);
    moved(&mut shell, user(UserEvent::SettingsClosed));
    refused(&mut shell, user(UserEvent::PasswordEndRead));
}

// ---- the line for the unlock screen ----------------------------------------

#[test]
fn lock_during_the_work_is_accepted() {
    let mut shell = typing();
    let op = send(&mut shell, PasswordVerdict::Ready);
    assert_eq!(
        moved(&mut shell, user(UserEvent::LockPressed)),
        ShellEffect::Lock
    );
    refused(&mut shell, answered(op, CONFIRMED));
    refused(&mut shell, answered(op, WRONG));
}

#[test]
fn the_unlock_line_after_a_lock() {
    let mut working = typing();
    send(&mut working, PasswordVerdict::Ready);
    for (shell, told) in [
        (working, PasswordDoubt::MayHaveChanged),
        (after(NOT_CONFIRMED), PasswordDoubt::MayHaveChanged),
        (after(CLOSED), PasswordDoubt::MayHaveChanged),
        // The control: these have none.
        (typing(), PasswordDoubt::Settled),
        (after(CONFIRMED), PasswordDoubt::Settled),
    ] {
        let state = shell.password.state.clone();
        assert_eq!(told_after_a_lock(&shell), told, "{state:?}");
    }
    for (answer, _) in refusals() {
        let told = told_after_a_lock(&after(answer));
        assert_eq!(told, PasswordDoubt::Settled, "{answer:?}");
    }
}

#[test]
fn done_on_a_change_that_is_not_confirmed_keeps_the_unlock_line() {
    for (answer, told) in [
        (NOT_CONFIRMED, PasswordDoubt::MayHaveChanged),
        // The control: a confirmed change has no line.
        (CONFIRMED, PasswordDoubt::Settled),
    ] {
        let mut shell = after(answer);
        moved(&mut shell, user(UserEvent::PasswordEndRead));
        assert_eq!(told_after_a_lock(&shell), told, "{answer:?}");
    }
}

#[test]
fn only_a_confirmed_change_settles_an_earlier_doubt() {
    let mut shell = after(NOT_CONFIRMED);
    moved(&mut shell, user(UserEvent::PasswordEndRead));
    for (answer, _) in refusals() {
        moved(&mut shell, user(UserEvent::PasswordOpenPressed));
        change(&mut shell, answer);
        moved(&mut shell, user(UserEvent::PasswordLeft));
        let told = told_after_a_lock(&shell);
        assert_eq!(told, PasswordDoubt::MayHaveChanged, "{answer:?}");
    }
    moved(&mut shell, user(UserEvent::PasswordOpenPressed));
    change(&mut shell, CONFIRMED);
    assert_eq!(told_after_a_lock(&shell), PasswordDoubt::Settled);
}

// ---- the page for an account that may be compromised -----------------------

#[test]
fn back_from_the_compromised_page_returns_to_its_opener() {
    for (start, opener, page) in [
        (overview(), Opener::Overview, SecurityPage::Overview),
        (typing(), Opener::Password, SecurityPage::Password),
    ] {
        let mut shell = start;
        if opener == Opener::Password {
            let toggle = UserEvent::PasswordRevealToggled(PasswordField::New);
            moved(&mut shell, user(toggle));
        }
        moved(&mut shell, user(UserEvent::CompromisedPressed));
        assert_eq!(shell.security, SecurityPage::Compromised(opener));
        refused(&mut shell, user(UserEvent::CompromisedPressed));
        moved(&mut shell, user(UserEvent::CompromisedLeft));
        assert_eq!(shell.security, page);
        // The fields went with the form: the next one is masked.
        let state = &shell.password.state;
        assert_eq!(state, &typing().password.state, "{opener:?}");
    }
}

#[test]
fn what_was_said_of_a_kept_text_ends_when_another_page_covers_the_form() {
    let covered = |shell: &mut Shell| {
        moved(shell, user(UserEvent::CompromisedPressed));
        moved(shell, user(UserEvent::CompromisedLeft));
        last(shell)
    };
    for verdict in [
        PasswordVerdict::Mismatch,
        PasswordVerdict::Breaks(BrokenRule::TooShort),
        PasswordVerdict::EdgeSpace,
    ] {
        let mut shell = typing();
        moved(&mut shell, user(UserEvent::PasswordSent(verdict)));
        assert!(last(&shell).is_some(), "{verdict:?}");
        assert_eq!(covered(&mut shell), None, "{verdict:?}");
        // Nothing was sent, so no password is in doubt.
        assert_eq!(told_after_a_lock(&shell), PasswordDoubt::Settled);
    }
    // The control: what the port said of a change stays.
    let wrong = NotDone::Current(UnlockFault::WrongPasswordOrFactor);
    assert_eq!(covered(&mut after(WRONG)), Some(wrong));
}

#[test]
fn the_compromised_page_leaves_a_running_change_and_its_result_alone() {
    let ends = [CONFIRMED, NOT_CONFIRMED, CLOSED, WRONG];
    for answer in ends {
        let mut without = typing();
        let op = send(&mut without, PasswordVerdict::Ready);
        moved(&mut without, user(UserEvent::PasswordLeft));
        // The change runs while the page opens, and ends while it is open.
        let mut with = without.clone();
        moved(&mut with, user(UserEvent::CompromisedPressed));
        assert_eq!(with.password, without.password);
        assert_eq!(told_after_a_lock(&with), told_after_a_lock(&without));
        for shell in [&mut with, &mut without] {
            moved(shell, answered(op, answer));
        }
        assert_eq!(with.password, without.password, "{answer:?}");
        assert_eq!(told_after_a_lock(&with), told_after_a_lock(&without));
        moved(&mut with, user(UserEvent::CompromisedLeft));
        assert_eq!(with, without, "{answer:?}");
        // The result waits while the page opens and closes once more.
        moved(&mut with, user(UserEvent::CompromisedPressed));
        moved(&mut with, user(UserEvent::CompromisedLeft));
        assert_eq!(with, without, "{answer:?}");
    }
}

#[test]
fn a_change_that_is_not_confirmed_is_told_on_the_compromised_page() {
    let mut shell = typing();
    let op = send(&mut shell, PasswordVerdict::Ready);
    moved(&mut shell, user(UserEvent::PasswordLeft));
    moved(&mut shell, user(UserEvent::CompromisedPressed));
    moved(&mut shell, answered(op, NOT_CONFIRMED));
    let page = SecurityPage::Compromised(Opener::Overview);
    assert_eq!(shell.security, page);
    let unsure = ChangeState::Unsure { closed: false };
    assert_eq!(shell.password.state, unsure);
    // "Done" ends the notice, not the page and not the doubt.
    moved(&mut shell, user(UserEvent::PasswordEndRead));
    assert_eq!(shell.security, page);
    assert_eq!(card(&shell.password.state), None);
    assert_eq!(told_after_a_lock(&shell), PasswordDoubt::MayHaveChanged);
}
