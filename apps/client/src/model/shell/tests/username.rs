// SPDX-License-Identifier: AGPL-3.0-only
//! The page of the own username: the way in and out, the change each form
//! makes, the questions, how a change ends, and that what is shown is what the
//! account library holds and never the outcome of a call.

mod chips;
mod refused;
mod words;

use super::conversation::listed;
use super::{moved, port, refused, user};
use crate::model::shell::strings::username::held_chip;
use crate::model::shell::username::{Change, Ended, NameForm};
use crate::model::shell::{
    EditState, NameEdit, NameRead, Op, Page, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent,
    UserEvent, WayOn,
};
use crate::port::chat::{ChatEvent, Findable};
use crate::port::doubles::chat::own_name;
use crate::port::username::{
    HeldNow, KeptStep, NameRefused, NodeFault, OwnName, Standing, TypedName, UsernameFault,
    UsernameWrite, Written,
};
use crate::text::shell::account::HANDLE_WITHDRAWN;

/// The name `text`, as typed.
fn typed(text: &str) -> TypedName {
    TypedName::new(text.to_owned())
}

/// The form with the name `text`, found as `findable` says.
fn form(text: &str, findable: Findable) -> NameForm {
    NameForm {
        typed: typed(text),
        findable,
    }
}

/// The submit of the form with `text` and `findable`.
fn submit(text: &str, findable: Findable) -> ShellEvent {
    user(UserEvent::UsernameSubmitted {
        typed: typed(text),
        findable: Some(findable),
    })
}

/// The username `name`, found as `findable` says, whose state of confirmation
/// is `standing`.
fn standing_name(name: &str, findable: Findable, standing: Standing) -> OwnName {
    OwnName {
        standing,
        kept: (standing == Standing::Waiting).then_some(KeptStep::Change),
        ..own_name(name, findable)
    }
}

/// The operation of the read that `effect` asks for.
#[track_caller]
fn read_op(effect: &ShellEffect) -> Op {
    let ShellEffect::LoadUsername { op } = effect else {
        panic!("no read of the username in {effect:?}");
    };
    *op
}

/// The change that `effect` asks for, and its operation.
#[track_caller]
fn write_of(effect: ShellEffect) -> (Op, UsernameWrite) {
    let ShellEffect::WriteUsername { op, write } = effect else {
        panic!("no change of the username in {effect:?}");
    };
    (op, write)
}

/// The page, opened over the account `held` of the username, and read.
fn page(held: Option<OwnName>) -> Shell {
    let mut shell = listed();
    let effect = moved(&mut shell, user(UserEvent::UsernamePressed));
    let op = read_op(&effect);
    moved(
        &mut shell,
        port(PortAnswer::UsernameLoaded {
            op,
            answer: Ok(held),
        }),
    );
    shell
}

/// The page of "sam", published as `findable` says.
fn page_of_sam(findable: Findable) -> Shell {
    page(Some(own_name("sam", findable)))
}

/// `shell` after the submit of `text` and `findable`, and after the yes to the
/// question when there is one: the shell, the operation and the change.
fn sent(mut shell: Shell, text: &str, findable: Findable) -> (Shell, Op, UsernameWrite) {
    let mut effect = moved(&mut shell, submit(text, findable));
    if shell.username.dialog_open() {
        effect = moved(&mut shell, user(UserEvent::UsernameConfirmed));
    }
    let (op, write) = write_of(effect);
    (shell, op, write)
}

/// `shell` after the answer of the change `op`: `outcome`, with `held` after it.
fn answered(
    mut shell: Shell,
    op: Op,
    outcome: Result<(), UsernameFault>,
    held: Option<OwnName>,
) -> Shell {
    let answer = Written {
        outcome: outcome.map_err(NameRefused::from),
        held: HeldNow::Read(held),
    };
    moved(&mut shell, port(PortAnswer::UsernameWritten { op, answer }));
    shell
}

/// The username the user bar and the Account page show.
fn shown(shell: &Shell) -> Option<OwnName> {
    shell.me.as_ref().and_then(|me| me.username.clone())
}

#[test]
fn the_page_opens_over_the_account_page_and_reads_the_username() {
    // From the home, where the settings are closed, and from the Account page.
    let mut on_account = listed();
    moved(&mut on_account, user(UserEvent::SettingsPressed));
    moved(
        &mut on_account,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    for mut shell in [listed(), on_account] {
        let effect = moved(&mut shell, user(UserEvent::UsernamePressed));
        assert_eq!(shell.username.asked, Some(read_op(&effect)));
        assert_eq!(shell.username.read, NameRead::Loading);
        assert!(shell.username.open);
        assert_eq!(
            shell.settings.as_ref().map(|settings| settings.page),
            Some(Page::Account)
        );
    }
}

#[test]
fn the_page_opened_from_the_form_of_the_profile_closes_that_form() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Account)),
    );
    shell.profile.edit = EditState::Editing {
        typed: None,
        problem: None,
    };
    moved(&mut shell, user(UserEvent::UsernamePressed));
    assert_eq!(shell.profile.edit, EditState::Closed);
}

#[test]
fn the_page_does_not_open_over_another_page_or_behind_a_dialog() {
    let mut nodes = listed();
    moved(&mut nodes, user(UserEvent::SettingsPressed));
    moved(
        &mut nodes,
        user(UserEvent::SettingsPagePressed(Page::Nodes)),
    );
    let mut adding = listed();
    moved(&mut adding, user(UserEvent::AddPressed));
    for mut shell in [nodes, adding] {
        assert_eq!(
            refused(&mut shell, user(UserEvent::UsernamePressed)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn nothing_of_the_page_is_taken_while_it_is_not_open() {
    for event in [
        submit("sam", Findable::ByName),
        user(UserEvent::UsernameLeft),
        user(UserEvent::UsernameRetryPressed),
        user(UserEvent::UsernameConfirmed),
        user(UserEvent::UsernameDismissed),
        user(UserEvent::UsernameWayPressed(WayOn::Again)),
    ] {
        assert_eq!(refused(&mut listed(), event), Refusal::Unexpected);
    }
}

#[test]
fn what_is_read_is_shown_on_the_page_and_in_the_user_bar() {
    for held in [None, Some(own_name("ana", Findable::FullUsernameOnly))] {
        let shell = page(held.clone());
        assert_eq!(shell.username.read, NameRead::Loaded(held.clone()));
        assert_eq!(shown(&shell), held);
    }
}

#[test]
fn a_first_read_that_failed_says_so_and_try_again_reads_again() {
    let mut shell = listed();
    let op = read_op(&moved(&mut shell, user(UserEvent::UsernamePressed)));
    let answer = Err(UsernameFault::Store);
    moved(&mut shell, port(PortAnswer::UsernameLoaded { op, answer }));
    assert_eq!(shell.username.read, NameRead::Failed(UsernameFault::Store));
    // Nothing can be sent over what is not known.
    assert_eq!(
        refused(&mut shell, submit("sam", Findable::ByName)),
        Refusal::Busy
    );
    let again = read_op(&moved(&mut shell, user(UserEvent::UsernameRetryPressed)));
    assert_ne!(again, op);
    assert_eq!(shell.username.read, NameRead::Loading);
    assert_eq!(
        refused(&mut shell, user(UserEvent::UsernameRetryPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_of_an_older_read_is_refused() {
    let mut shell = listed();
    let old = read_op(&moved(&mut shell, user(UserEvent::UsernamePressed)));
    let event = ShellEvent::Runtime(ChatEvent::UsernameChanged);
    let new = read_op(&moved(&mut shell, event));
    let answer = |op| {
        port(PortAnswer::UsernameLoaded {
            op,
            answer: Ok(None),
        })
    };
    assert_eq!(refused(&mut shell, answer(old)), Refusal::Unexpected);
    moved(&mut shell, answer(new));
    assert_eq!(shell.username.read, NameRead::Loaded(None));
}

#[test]
fn each_form_makes_its_change_with_the_text_as_typed() {
    let publish = |text, findable| UsernameWrite::Publish {
        typed: typed(text),
        findable,
    };
    let by_name = Some(Findable::ByName);
    for (held, text, choice, change, write) in [
        (
            None,
            " Sam ",
            Findable::ByName,
            Change::Publish,
            publish(" Sam ", Findable::ByName),
        ),
        // A withdrawn name is published again like a first one.
        (
            Some(Findable::NotPublished),
            "sam",
            Findable::FullUsernameOnly,
            Change::Publish,
            publish("sam", Findable::FullUsernameOnly),
        ),
        (
            by_name,
            "SAM",
            Findable::FullUsernameOnly,
            Change::Publish,
            publish("SAM", Findable::FullUsernameOnly),
        ),
        (
            by_name,
            "Ana",
            Findable::ByName,
            Change::Rename,
            publish("Ana", Findable::ByName),
        ),
        (
            by_name,
            "ana",
            Findable::FullUsernameOnly,
            Change::Rename,
            publish("ana", Findable::FullUsernameOnly),
        ),
        (
            by_name,
            "",
            Findable::NotPublished,
            Change::Withdraw,
            UsernameWrite::Withdraw,
        ),
    ] {
        let shell = held.map_or_else(|| page(None), page_of_sam);
        let (shell, op, asked) = sent(shell, text, choice);
        assert_eq!(asked, write, "{text} {choice:?}");
        let NameEdit::Sending {
            op: waiting,
            change: made,
            form: sent,
            ..
        } = &shell.username.edit
        else {
            panic!("not sending: {:?}", shell.username.edit);
        };
        assert_eq!((*waiting, *made), (op, change));
        assert_eq!(sent, &form(text, choice));
    }
}

/// The account library refuses a rename that names no choice while the held
/// name is being withdrawn, so the choice always goes with the name.
#[test]
fn another_name_is_sent_with_the_choice_of_the_form() {
    for held in [Findable::ByName, Findable::FullUsernameOnly] {
        for standing in [Standing::Confirmed, Standing::Waiting] {
            for choice in [Findable::ByName, Findable::FullUsernameOnly] {
                let shell = page(Some(standing_name("sam", held, standing)));
                let (_, _, write) = sent(shell, "ana", choice);
                let publish = UsernameWrite::Publish {
                    typed: typed("ana"),
                    findable: choice,
                };
                assert_eq!(write, publish, "{held:?} {standing:?}");
            }
        }
    }
}

#[test]
fn only_a_change_that_takes_the_name_away_asks_first() {
    for (text, choice, asks) in [
        ("sam", Findable::ByName, None),
        ("sam", Findable::FullUsernameOnly, None),
        ("ana", Findable::ByName, Some(Change::Rename)),
        ("sam", Findable::NotPublished, Some(Change::Withdraw)),
        // The library reads wide letters and other letter case as the same name.
        ("\u{ff33}am", Findable::ByName, None),
    ] {
        let mut shell = page_of_sam(Findable::ByName);
        let effect = moved(&mut shell, submit(text, choice));
        assert_eq!(effect == ShellEffect::None, asks.is_some(), "{text}");
        assert_eq!(shell.dialog_open(), asks.is_some(), "{text}");
        if let Some(asks) = asks {
            assert_eq!(
                shell.username.edit,
                NameEdit::Asking {
                    form: form(text, choice),
                    change: asks,
                    held: "sam".to_owned(),
                }
            );
        }
    }
}

#[test]
fn the_safe_answer_sends_nothing_and_keeps_what_was_typed() {
    let mut shell = page_of_sam(Findable::ByName);
    moved(&mut shell, submit("ana", Findable::ByName));
    let effect = moved(&mut shell, user(UserEvent::UsernameDismissed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.username.edit,
        NameEdit::Typing {
            form: Some(form("ana", Findable::ByName)),
            problem: None,
        }
    );
}

#[test]
fn a_form_with_no_choice_or_no_name_sends_nothing() {
    let mut shell = page(None);
    let no_choice = user(UserEvent::UsernameSubmitted {
        typed: typed("sam"),
        findable: None,
    });
    assert_eq!(refused(&mut shell, no_choice), Refusal::Empty);
    assert_eq!(
        refused(&mut shell, submit("  ", Findable::ByName)),
        Refusal::Empty
    );
    // The page does not offer it: nothing is published that could be withdrawn.
    assert_eq!(
        refused(&mut shell, submit("sam", Findable::NotPublished)),
        Refusal::Unexpected
    );
}

#[test]
fn one_change_runs_at_a_time_and_a_late_answer_is_refused() {
    let (shell, first, _) = sent(page(None), "sam", Findable::ByName);
    let mut busy = shell.clone();
    assert_eq!(
        refused(&mut busy, submit("ana", Findable::ByName)),
        Refusal::Busy
    );
    let mut ended = answered(
        shell,
        first,
        Err(UsernameFault::Unreachable),
        Some(own_name("sam", Findable::NotPublished)),
    );
    let late = |op| {
        port(PortAnswer::UsernameWritten {
            op,
            answer: Written {
                outcome: Ok(()),
                held: HeldNow::Read(Some(own_name("sam", Findable::ByName))),
            },
        })
    };
    assert_eq!(refused(&mut ended, late(first)), Refusal::Unexpected);
    let (mut second, op, _) = sent(ended, "sam", Findable::ByName);
    assert_ne!(op, first);
    assert_eq!(refused(&mut second, late(first)), Refusal::Unexpected);
}

#[test]
fn a_change_the_node_confirmed_ends_with_its_own_dialog() {
    let by_name = || page_of_sam(Findable::ByName);
    for (shell, text, choice, end) in [
        (
            page(None),
            "sam",
            Findable::ByName,
            Ended::Published(Findable::ByName),
        ),
        (
            by_name(),
            "sam",
            Findable::FullUsernameOnly,
            Ended::Published(Findable::FullUsernameOnly),
        ),
        (by_name(), "ana", Findable::ByName, Ended::Renamed),
        (by_name(), "sam", Findable::NotPublished, Ended::Withdrawn),
    ] {
        let (shell, op, _) = sent(shell, text, choice);
        let held = Some(own_name(text, choice));
        let mut shell = answered(shell, op, Ok(()), held.clone());
        assert_eq!(shell.username.edit, NameEdit::Ended(end));
        assert_eq!(shown(&shell), held);
        // "Done" gives the form of what is held, and sends nothing.
        let effect = moved(&mut shell, user(UserEvent::UsernameDismissed));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(
            shell.username.edit,
            NameEdit::Typing {
                form: None,
                problem: None
            }
        );
    }
}

#[test]
fn how_a_change_ended_is_read_from_what_is_held_and_not_from_the_typed_text() {
    // The library reads the wide letter as the letter of "sam".
    for (before, end) in [
        (None, Ended::Published(Findable::ByName)),
        (
            Some(own_name("ana", Findable::NotPublished)),
            Ended::Published(Findable::ByName),
        ),
        (
            Some(own_name("sam", Findable::ByName)),
            Ended::Published(Findable::ByName),
        ),
        (Some(own_name("ana", Findable::ByName)), Ended::Renamed),
    ] {
        let (shell, op, _) = sent(page(before.clone()), "\u{ff53}am", Findable::ByName);
        let held = Some(own_name("sam", Findable::ByName));
        let shell = answered(shell, op, Ok(()), held);
        assert_eq!(shell.username.edit, NameEdit::Ended(end), "{before:?}");
    }
}

#[test]
fn a_change_the_node_has_not_confirmed_is_never_shown_as_done() {
    for standing in [
        Standing::Waiting,
        Standing::Renewing,
        Standing::RenewalRefused,
    ] {
        let (shell, op, _) = sent(page(None), "sam", Findable::ByName);
        let held = standing_name("sam", Findable::ByName, standing);
        let shell = answered(shell, op, Ok(()), Some(held.clone()));
        assert!(!shell.dialog_open(), "{standing:?}");
        assert_eq!(shell.username.held(), Some(&held));
    }
}

#[test]
fn a_call_that_reports_success_does_not_say_that_the_name_is_published() {
    // The library sent the change of an earlier call first: the call worked, and
    // the name of this form went nowhere.
    let old = own_name("sam", Findable::NotPublished);
    for (text, choice) in [("ana", Findable::ByName), ("sam", Findable::ByName)] {
        let (shell, op, _) = sent(page_of_sam(Findable::FullUsernameOnly), text, choice);
        let shell = answered(shell, op, Ok(()), Some(old.clone()));
        assert!(!shell.dialog_open(), "{text}: {:?}", shell.username.edit);
        assert_eq!(shown(&shell), Some(old.clone()));
        assert!(!old.is_published());
    }
}

#[test]
fn a_renewal_that_reports_success_after_a_rename_that_stopped_does_not_publish_the_name() {
    // The withdrawal of the old name had no answer, so the rename stopped.
    let (shell, op, _) = sent(page_of_sam(Findable::ByName), "ana", Findable::ByName);
    let waiting = standing_name("sam", Findable::ByName, Standing::Waiting);
    let mut shell = answered(
        shell,
        op,
        Err(UsernameFault::Unreachable),
        Some(waiting.clone()),
    );
    assert_eq!(shown(&shell), Some(waiting));
    // The daily renewal sent that withdrawal and reports success. The new name
    // went nowhere, and the event alone changes nothing that is shown.
    let before = (shell.username.read.clone(), shown(&shell));
    let event = ShellEvent::Runtime(ChatEvent::UsernameChanged);
    let read = read_op(&moved(&mut shell, event));
    assert_eq!((shell.username.read.clone(), shown(&shell)), before);
    // Only the username that is read then is shown: the old one, withdrawn.
    let held = own_name("sam", Findable::NotPublished);
    moved(
        &mut shell,
        port(PortAnswer::UsernameLoaded {
            op: read,
            answer: Ok(Some(held.clone())),
        }),
    );
    assert_eq!(shown(&shell), Some(held.clone()));
    assert_eq!(shell.username.read, NameRead::Loaded(Some(held.clone())));
    assert!(!held.is_published());
    assert!(!shell.dialog_open());
}

#[test]
fn a_change_whose_result_was_not_read_keeps_what_is_shown_and_says_why() {
    let held = own_name("sam", Findable::ByName);
    let (mut shell, op, _) = sent(page(Some(held.clone())), "sam", Findable::FullUsernameOnly);
    moved(
        &mut shell,
        port(PortAnswer::UsernameWritten {
            op,
            answer: Written {
                outcome: Err(UsernameFault::Store.into()),
                held: HeldNow::NotRead,
            },
        }),
    );
    assert_eq!(shell.username.held(), Some(&held));
    assert_eq!(shell.username.problem(), Some(UsernameFault::Store));
    // The state of what is shown is not known, so no chip says one.
    assert!(!shell.username.state_known());
}

#[test]
fn a_fault_of_the_form_is_shown_with_what_was_typed() {
    let (shell, op, _) = sent(page(None), "s", Findable::ByName);
    let shell = answered(shell, op, Err(UsernameFault::TooShort), None);
    assert_eq!(
        shell.username.edit,
        NameEdit::Typing {
            form: Some(form("s", Findable::ByName)),
            problem: Some(UsernameFault::TooShort),
        }
    );
    assert!(shell.username.state_known());
}

#[test]
fn an_answer_after_the_page_closed_changes_what_is_held_and_opens_no_dialog() {
    let held = Some(own_name("sam", Findable::ByName));
    for outcome in [
        Ok(()),
        Err(UsernameFault::Node(NodeFault::NotAccepted)),
        Err(UsernameFault::TooShort),
    ] {
        let (mut shell, op, _) = sent(page(None), "sam", Findable::ByName);
        moved(&mut shell, user(UserEvent::UsernameLeft));
        let shell = answered(shell, op, outcome, held.clone());
        assert!(!shell.dialog_open());
        assert_eq!(shown(&shell), held);
        assert_eq!(
            shell.username.edit,
            NameEdit::Typing {
                form: None,
                problem: None
            }
        );
    }
}

#[test]
fn a_page_opened_again_while_a_change_runs_shows_that_it_runs() {
    let (mut shell, op, _) = sent(page(None), "sam", Findable::ByName);
    moved(&mut shell, user(UserEvent::UsernameLeft));
    let effect = moved(&mut shell, user(UserEvent::UsernamePressed));
    assert_eq!(effect, ShellEffect::None);
    let shell = answered(shell, op, Ok(()), Some(own_name("sam", Findable::ByName)));
    assert!(shell.dialog_open());
}

#[test]
fn a_renewal_is_not_read_while_a_change_runs() {
    let (mut shell, op, _) = sent(page(None), "sam", Findable::ByName);
    let event = ShellEvent::Runtime(ChatEvent::UsernameChanged);
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
    let held = Some(own_name("sam", Findable::ByName));
    assert_eq!(shown(&answered(shell, op, Ok(()), held.clone())), held);
}

#[test]
fn a_renewal_is_read_with_the_page_closed_and_a_failed_read_keeps_what_is_shown() {
    let mut shell = listed();
    let held = shown(&shell);
    let event = ShellEvent::Runtime(ChatEvent::UsernameChanged);
    let op = read_op(&moved(&mut shell, event));
    let answer = Err(UsernameFault::Store);
    moved(&mut shell, port(PortAnswer::UsernameLoaded { op, answer }));
    assert_eq!(shown(&shell), held);
    assert!(!shell.username.open);
}

#[test]
fn every_way_back_to_the_account_page_reads_the_profile_again() {
    for event in [
        UserEvent::UsernameLeft,
        UserEvent::SettingsPagePressed(Page::Account),
    ] {
        let mut shell = page_of_sam(Findable::ByName);
        let effect = moved(&mut shell, user(event));
        assert!(matches!(effect, ShellEffect::LoadProfile { .. }));
        assert!(!shell.username.open);
        assert_eq!(
            shell.settings.as_ref().map(|settings| settings.page),
            Some(Page::Account)
        );
    }
}

#[test]
fn another_page_and_the_end_of_the_settings_close_the_page() {
    for event in [
        UserEvent::SettingsPagePressed(Page::Devices),
        UserEvent::SettingsClosed,
    ] {
        let mut shell = page_of_sam(Findable::ByName);
        moved(&mut shell, user(event));
        assert!(!shell.username.open);
    }
}

#[test]
fn the_form_starts_with_the_published_username_else_the_typed_one_else_the_held_one() {
    let typed_first = || Some(typed("sam.rivera"));
    let none_held = page(None).with_typed_username(typed_first());
    assert_eq!(none_held.username.first_name(), Some("sam.rivera"));
    assert_eq!(page(None).username.first_name(), None);
    let published = page_of_sam(Findable::ByName).with_typed_username(typed_first());
    assert_eq!(published.username.first_name(), Some("sam"));
    // A name that is not published was replaced by the one typed after it.
    let replaced = page_of_sam(Findable::NotPublished).with_typed_username(typed_first());
    assert_eq!(replaced.username.first_name(), Some("sam.rivera"));
    let alone = page_of_sam(Findable::NotPublished);
    assert_eq!(alone.username.first_name(), Some("sam"));
}

#[test]
fn a_name_published_and_withdrawn_later_is_offered_and_not_the_one_of_the_first_run() {
    let shell = page(None).with_typed_username(Some(typed("sam.rivera")));
    let (shell, op, _) = sent(shell, "kim", Findable::ByName);
    let held = own_name("kim", Findable::ByName);
    let mut shell = answered(shell, op, Ok(()), Some(held));
    moved(&mut shell, user(UserEvent::UsernameDismissed));
    let (shell, op, _) = sent(shell, "kim", Findable::NotPublished);
    let held = own_name("kim", Findable::NotPublished);
    let shell = answered(shell, op, Ok(()), Some(held));
    assert_eq!(shell.username.first_name(), Some("kim"));
}

#[test]
fn a_change_that_failed_keeps_the_name_of_the_first_run_on_offer() {
    let shell = page(None).with_typed_username(Some(typed("sam.rivera")));
    let (shell, op, _) = sent(shell, "kim", Findable::ByName);
    let shell = answered(shell, op, Err(UsernameFault::Unreachable), None);
    assert_eq!(shell.username.first_name(), Some("sam.rivera"));
}

#[test]
fn the_username_typed_for_the_account_stays_until_the_lock_and_is_in_no_debug_print() {
    let mut shell = Shell::new().with_typed_username(Some(typed("sam.rivera")));
    assert!(!format!("{shell:?}").contains("rivera"), "{shell:?}");

    // The page opens and closes, and the name is still offered.
    shell = Shell {
        username: shell.username,
        ..listed()
    };
    moved(&mut shell, user(UserEvent::UsernamePressed));
    moved(&mut shell, user(UserEvent::UsernameLeft));
    assert_eq!(shell.username.first_name(), Some("sam.rivera"));

    moved(&mut shell, user(UserEvent::LockPressed));
    moved(&mut shell, port(PortAnswer::Locked));
    assert_eq!(shell.username.first_name(), None);
    assert_eq!(shell.username.offered, None);
}

#[test]
fn after_a_rename_that_a_lock_cut_the_page_publishes_the_new_name_and_renames_nothing() {
    let (mut shell, _, write) = sent(page_of_sam(Findable::ByName), "kim", Findable::ByName);
    let publish = write.clone();
    assert!(matches!(write, UsernameWrite::Publish { .. }));
    moved(&mut shell, user(UserEvent::LockPressed));
    moved(&mut shell, port(PortAnswer::Locked));

    // After the unlock the withdrawal of the old name may still wait for the
    // node: people may find the person by it, so the page says that it waits.
    let waiting = standing_name("sam", Findable::ByName, Standing::Waiting);
    let mut shell = page(Some(waiting));
    assert!(held_chip(shell.username.held()).waiting);

    // The app sends it by itself. Then no name is published, whichever way the
    // page gets to know it.
    let withdrawn = || Some(own_name("sam", Findable::NotPublished));
    let event = ShellEvent::Runtime(ChatEvent::UsernameChanged);
    let op = read_op(&moved(&mut shell, event));
    let answer = Ok(withdrawn());
    moved(&mut shell, port(PortAnswer::UsernameLoaded { op, answer }));
    for mut shell in [shell, page(withdrawn())] {
        let held = shell.username.held().expect("the name that was held");
        assert!(!held.is_published());
        assert_eq!(held.full, None);
        assert_eq!(held_chip(Some(held)).words.id(), HANDLE_WITHDRAWN.id());
        // The new name is published at once, with no question about the old
        // one: the account library refuses a rename while no name is published.
        let effect = moved(&mut shell, submit("kim", Findable::ByName));
        let (_, write) = write_of(effect);
        assert_eq!(write, publish);
        assert!(matches!(
            shell.username.edit,
            NameEdit::Sending {
                change: Change::Publish,
                ..
            }
        ));
    }
}
