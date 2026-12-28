// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses strangers: only what the account library answers is
//! shown, and it is read again after every set.

use super::keep::page;
use super::{moved, op, port, refused, report, user};
use crate::model::shell::{Op, PortAnswer, Refusal, Setting, Shell, ShellEffect, UserEvent};
use crate::port::chat::StrangersFault;
use crate::port::doubles::chat::STRANGERS_FAULTS;

/// The call on the setting that runs.
#[track_caller]
fn running(shell: &Shell) -> Op {
    shell.strangers.running.expect("a call on the setting runs")
}

/// Answers the read that runs with `answer`.
#[track_caller]
fn read(shell: &mut Shell, answer: Result<bool, StrangersFault>) -> ShellEffect {
    let op = running(shell);
    moved(shell, port(PortAnswer::StrangersRead { op, answer }))
}

/// Answers the set that runs with `answer`.
#[track_caller]
fn set(shell: &mut Shell, answer: Result<(), StrangersFault>) -> ShellEffect {
    let op = running(shell);
    moved(shell, port(PortAnswer::StrangersSet { op, answer }))
}

/// The privacy page with the setting read as `answer`.
fn on_page(answer: Result<bool, StrangersFault>) -> Shell {
    let mut shell = page(None);
    read(&mut shell, answer);
    shell
}

/// `shell` after a press on the switch, and the value that was asked for.
#[track_caller]
fn switched(shell: &mut Shell) -> bool {
    let effect = moved(shell, user(UserEvent::StrangersSwitched));
    let ShellEffect::SetStrangers { op, on } = effect else {
        panic!("nothing is set: {effect:?}");
    };
    assert_eq!(op, running(shell));
    on
}

#[test]
fn the_page_reads_the_setting_and_shows_no_value_before_the_answer() {
    let mut shell = page(None);
    assert_eq!(shell.strangers.read, Setting::NotRead);
    assert!(shell.strangers.busy());
    for press in [
        UserEvent::StrangersSwitched,
        UserEvent::StrangersChosen(true),
    ] {
        assert_eq!(refused(&mut shell, user(press)), Refusal::Busy);
    }
    for on in [false, true] {
        let shell = on_page(Ok(on));
        assert_eq!(shell.strangers.read, Setting::Known(on));
        assert_eq!(shell.strangers.refuses(), on);
        assert!(!shell.strangers.busy());
    }
}

#[test]
fn the_switch_shows_the_new_value_only_when_the_library_gave_it() {
    for before in [false, true] {
        let mut shell = on_page(Ok(before));
        assert_eq!(switched(&mut shell), !before);
        // The old value stays while the call runs, and no second press goes.
        assert_eq!(shell.strangers.read, Setting::Known(before));
        assert_eq!(
            refused(&mut shell, user(UserEvent::StrangersSwitched)),
            Refusal::Busy
        );
        let effect = set(&mut shell, Ok(()));
        let op = running(&shell);
        assert_eq!(effect, ShellEffect::ReadStrangers { op });
        assert_eq!(shell.strangers.read, Setting::Known(before));
        read(&mut shell, Ok(!before));
        assert_eq!(shell.strangers.read, Setting::Known(!before));
        assert!(!shell.strangers.not_saved);
    }
}

#[test]
fn a_set_that_failed_says_so_and_the_value_is_read_again() {
    for &fault in STRANGERS_FAULTS {
        let mut shell = on_page(Ok(false));
        switched(&mut shell);
        let effect = set(&mut shell, Err(fault));
        let op = running(&shell);
        assert_eq!(effect, ShellEffect::ReadStrangers { op }, "{fault:?}");
        assert!(shell.strangers.not_saved, "{fault:?}");
        // What the library holds now is shown, whatever was asked for.
        let mut other = shell.clone();
        read(&mut other, Ok(true));
        assert_eq!(other.strangers.read, Setting::Known(true));
        read(&mut shell, Err(fault));
        assert_eq!(shell.strangers.read, Setting::Failed(fault));
        assert!(shell.strangers.not_saved, "{fault:?}");
    }
}

#[test]
fn a_setting_that_cannot_be_read_has_no_value_and_takes_a_choice() {
    for &fault in STRANGERS_FAULTS {
        for on in [false, true] {
            let mut shell = on_page(Err(fault));
            assert_eq!(shell.strangers.read, Setting::Failed(fault));
            assert!(!shell.strangers.refuses());
            assert_eq!(
                refused(&mut shell, user(UserEvent::StrangersSwitched)),
                Refusal::Unexpected
            );
            let effect = moved(&mut shell, user(UserEvent::StrangersChosen(on)));
            assert!(
                matches!(effect, ShellEffect::SetStrangers { on: asked, .. } if asked == on),
                "{effect:?}"
            );
        }
    }
    // The control: a value that was read has the switch, and not the two buttons.
    let mut shell = on_page(Ok(false));
    assert_eq!(
        refused(&mut shell, user(UserEvent::StrangersChosen(true))),
        Refusal::Unexpected
    );
    switched(&mut shell);
}

#[test]
fn the_setting_is_pressed_only_on_its_page() {
    let mut shell = on_page(Ok(false));
    moved(&mut shell, user(UserEvent::SettingsClosed));
    for press in [
        UserEvent::StrangersSwitched,
        UserEvent::StrangersChosen(true),
    ] {
        assert_eq!(refused(&mut shell, user(press)), Refusal::Unexpected);
    }
}

#[test]
fn an_answer_of_another_call_is_refused() {
    let mut shell = on_page(Ok(false));
    let late = op(9999);
    let answer = Ok(true);
    let event = port(PortAnswer::StrangersRead { op: late, answer });
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
    let event = port(PortAnswer::StrangersSet {
        op: late,
        answer: Ok(()),
    });
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
    assert_eq!(shell.strangers.read, Setting::Known(false));
}

#[test]
fn the_setting_is_read_anew_after_a_lock() {
    let mut shell = on_page(Ok(true));
    moved(&mut shell, user(UserEvent::LockPressed));
    moved(&mut shell, port(PortAnswer::Locked));
    assert_eq!(shell.strangers.read, Setting::NotRead);
    moved(&mut shell, port(PortAnswer::Started(Ok(report()))));
    let op = shell.requests.loading.expect("the requests are read");
    let answer = Ok(crate::port::doubles::chat::request_list(vec![]));
    moved(&mut shell, port(PortAnswer::RequestsLoaded { op, answer }));
    // The page of the requests reads it as well: an empty list says when it is on.
    let effect = moved(&mut shell, user(UserEvent::RequestsPressed));
    let op = running(&shell);
    assert_eq!(effect, ShellEffect::ReadStrangers { op });
    read(&mut shell, Ok(true));
    assert_eq!(shell.strangers.read, Setting::Known(true));
}

#[test]
fn what_was_not_saved_is_said_until_the_next_press() {
    let mut shell = on_page(Ok(false));
    switched(&mut shell);
    set(&mut shell, Err(StrangersFault::Unclassified));
    read(&mut shell, Ok(false));
    assert!(shell.strangers.not_saved);
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert!(!shell.strangers.not_saved);
}
