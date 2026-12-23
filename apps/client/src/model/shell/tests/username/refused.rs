// SPDX-License-Identifier: AGPL-3.0-only
//! A change that the node did not take all of: what the dialog says, and the
//! ways on that it offers.

use super::*;
use crate::model::shell::username::Stopped;

/// Every way on.
const WAYS: [WayOn; 4] = [
    WayOn::Again,
    WayOn::FullOnly,
    WayOn::OtherName,
    WayOn::TakeBack,
];

/// The page after the first publication of "sam" by name, which the node
/// refused with `fault`; `held` is what is held then.
fn first_refused(fault: NodeFault, held: Option<OwnName>) -> Shell {
    let (shell, op, _) = sent(page(None), "sam", Findable::ByName);
    answered(shell, op, Err(UsernameFault::Node(fault)), held)
}

/// The page after a rename from "sam" to "ana" that stopped halfway; another
/// name can be published now when `allowed`.
fn halfway(allowed: bool, held: &str) -> Shell {
    let (shell, op, _) = sent(page_of_sam(Findable::ByName), "ana", Findable::ByName);
    let held = OwnName {
        rename_allowed: allowed,
        ..own_name(held, Findable::NotPublished)
    };
    let fault = UsernameFault::RenameStopped(NodeFault::KeyFull);
    answered(shell, op, Err(fault), Some(held))
}

/// The press of `way`.
fn press(way: WayOn) -> ShellEvent {
    user(UserEvent::UsernameWayPressed(way))
}

/// The ways on that `shell` takes.
fn taken(shell: &Shell) -> Vec<WayOn> {
    WAYS.into_iter()
        .filter(|way| {
            matches!(
                shell.clone().apply(press(*way)),
                crate::model::shell::Outcome::Moved(_)
            )
        })
        .collect()
}

#[test]
fn each_refusal_of_the_node_offers_its_own_ways_on_and_takes_no_other() {
    for (fault, ways) in [
        (NodeFault::NewerHeld, vec![WayOn::Again]),
        (NodeFault::NotAccepted, vec![WayOn::Again]),
        (NodeFault::AccountCap, vec![]),
        (NodeFault::NodeLimit, vec![WayOn::Again]),
        (NodeFault::NetworkFull, vec![WayOn::Again]),
        (NodeFault::KeyFull, vec![WayOn::FullOnly, WayOn::OtherName]),
    ] {
        let shell = first_refused(fault, None);
        assert_eq!(
            shell.username.edit,
            NameEdit::Refused {
                form: form("sam", Findable::ByName),
                named: "sam".to_owned(),
                why: Stopped::Node(fault),
            }
        );
        assert_eq!(taken(&shell), ways, "{fault:?}");
        let offered: Vec<WayOn> = WAYS
            .into_iter()
            .filter(|way| Stopped::Node(fault).offers(*way))
            .collect();
        assert_eq!(offered, ways, "{fault:?}");
    }
}

#[test]
fn try_again_sends_the_same_change_without_a_question() {
    let (shell, op, write) = sent(page_of_sam(Findable::ByName), "ana", Findable::ByName);
    let fault = UsernameFault::Node(NodeFault::NetworkFull);
    let held = Some(own_name("sam", Findable::ByName));
    let mut shell = answered(shell, op, Err(fault), held);
    let effect = moved(&mut shell, press(WayOn::Again));
    assert_eq!(write_of(effect).1, write);
}

#[test]
fn only_the_full_username_sends_nothing_when_it_is_held_already() {
    // The node took the full username before it had no room for the name.
    let held = own_name("sam", Findable::FullUsernameOnly);
    let mut shell = first_refused(NodeFault::KeyFull, Some(held.clone()));
    let effect = moved(&mut shell, press(WayOn::FullOnly));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.username.edit,
        NameEdit::Ended(Ended::Published(Findable::FullUsernameOnly))
    );
    assert_eq!(shell.username.held(), Some(&held));
}

#[test]
fn only_the_full_username_is_sent_when_it_is_not_held_or_not_confirmed() {
    let full_only = |standing| standing_name("sam", Findable::FullUsernameOnly, standing);
    for held in [
        None,
        Some(own_name("sam", Findable::NotPublished)),
        Some(full_only(Standing::Waiting)),
        Some(full_only(Standing::RenewalRefused)),
    ] {
        let mut shell = first_refused(NodeFault::KeyFull, held.clone());
        let effect = moved(&mut shell, press(WayOn::FullOnly));
        assert_eq!(
            write_of(effect).1,
            UsernameWrite::Publish {
                typed: typed("sam"),
                findable: Findable::FullUsernameOnly,
            },
            "{held:?}"
        );
    }
}

#[test]
fn another_name_gives_the_form_back_with_an_empty_name() {
    for mut shell in [
        first_refused(NodeFault::KeyFull, None),
        halfway(true, "sam"),
    ] {
        let effect = moved(&mut shell, press(WayOn::OtherName));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(
            shell.username.edit,
            NameEdit::Typing {
                form: Some(form("", Findable::ByName)),
                problem: None,
            }
        );
    }
}

#[test]
fn close_gives_the_form_back_with_what_was_typed() {
    let mut shell = first_refused(NodeFault::AccountCap, None);
    moved(&mut shell, user(UserEvent::UsernameDismissed));
    assert_eq!(
        shell.username.edit,
        NameEdit::Typing {
            form: Some(form("sam", Findable::ByName)),
            problem: None,
        }
    );
}

#[test]
fn the_old_name_can_be_taken_back_only_when_the_library_allows_it() {
    // The old name is still the last one, or the wait for another name is over.
    for (allowed, held, back) in [
        (false, "sam", true),
        (true, "ana", true),
        (false, "ana", false),
    ] {
        let mut shell = halfway(allowed, held);
        let NameEdit::Refused {
            why: Stopped::Halfway { old, take_back },
            ..
        } = shell.username.edit.clone()
        else {
            panic!("not halfway: {:?}", shell.username.edit);
        };
        assert_eq!(old, form("sam", Findable::ByName));
        assert_eq!(take_back, back, "{allowed} {held}");
        if back {
            let effect = moved(&mut shell, press(WayOn::TakeBack));
            assert_eq!(
                write_of(effect).1,
                UsernameWrite::Publish {
                    typed: typed("sam"),
                    findable: Findable::ByName,
                }
            );
        } else {
            assert_eq!(
                refused(&mut shell, press(WayOn::TakeBack)),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn the_answer_to_an_earlier_change_is_not_told_as_one_of_this_change() {
    // A change of "sam" was kept, and the library sends it first; it can be
    // kept while the renewal is due too.
    for standing in [Standing::Waiting, Standing::Renewing] {
        let kept = OwnName {
            kept: true,
            ..standing_name("sam", Findable::ByName, standing)
        };
        for (fault, why) in [
            (
                UsernameFault::RenameStopped(NodeFault::AccountCap),
                NodeFault::AccountCap,
            ),
            (UsernameFault::Node(NodeFault::KeyFull), NodeFault::KeyFull),
        ] {
            let start = page(Some(kept.clone()));
            let (shell, op, _) = sent(start, "ana", Findable::ByName);
            let shell = answered(shell, op, Err(fault), Some(kept.clone()));
            assert_eq!(
                shell.username.edit,
                NameEdit::Refused {
                    form: form("ana", Findable::ByName),
                    named: "sam".to_owned(),
                    why: Stopped::Node(why),
                },
                "{standing:?}"
            );
        }
    }
}

#[test]
fn a_name_refused_after_another_was_withdrawn_says_the_reason_of_the_node() {
    // The library calls it a rename; the person published a name and lost none.
    for (fault, ways) in [
        (NodeFault::NewerHeld, vec![WayOn::Again]),
        (NodeFault::NotAccepted, vec![WayOn::Again]),
        (NodeFault::AccountCap, vec![]),
        (NodeFault::NodeLimit, vec![WayOn::Again]),
        (NodeFault::NetworkFull, vec![WayOn::Again]),
        (NodeFault::KeyFull, vec![WayOn::FullOnly, WayOn::OtherName]),
    ] {
        let (shell, op, _) = sent(page_of_sam(Findable::NotPublished), "ana", Findable::ByName);
        let held = own_name("ana", Findable::NotPublished);
        let shell = answered(
            shell,
            op,
            Err(UsernameFault::RenameStopped(fault)),
            Some(held),
        );
        assert_eq!(
            shell.username.edit,
            NameEdit::Refused {
                form: form("ana", Findable::ByName),
                named: "ana".to_owned(),
                why: Stopped::Node(fault),
            }
        );
        assert_eq!(taken(&shell), ways, "{fault:?}");
    }
}
