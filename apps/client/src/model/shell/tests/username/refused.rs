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
        (NodeFault::TimeRefused, vec![WayOn::Again]),
        (NodeFault::NotAdmitted, vec![WayOn::Again]),
        (NodeFault::NameKept, vec![WayOn::OtherName]),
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
fn close_gives_the_form_back_with_what_was_typed_and_sends_nothing() {
    let mut refusals: Vec<(Shell, &str)> = [
        NodeFault::NewerHeld,
        NodeFault::NotAccepted,
        NodeFault::AccountCap,
        NodeFault::NodeLimit,
        NodeFault::NetworkFull,
        NodeFault::KeyFull,
    ]
    .map(|fault| (first_refused(fault, None), "sam"))
    .into();
    refusals.extend([true, false].map(|allowed| (halfway(allowed, "sam"), "ana")));
    for (mut shell, typed) in refusals {
        let why = shell.username.edit.clone();
        assert!(matches!(why, NameEdit::Refused { .. }), "{why:?}");
        let effect = moved(&mut shell, user(UserEvent::UsernameDismissed));
        assert_eq!(effect, ShellEffect::None, "{why:?}");
        assert_eq!(
            shell.username.edit,
            NameEdit::Typing {
                form: Some(form(typed, Findable::ByName)),
                problem: None,
            },
            "{why:?}"
        );
    }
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
            kept: Some(KeptStep::Change),
            ..standing_name("sam", Findable::ByName, standing)
        };
        for (fault, why) in [
            (
                NameRefused::from(UsernameFault::RenameStopped(NodeFault::AccountCap)),
                NodeFault::AccountCap,
            ),
            (of(NodeFault::KeyFull, "sam"), NodeFault::KeyFull),
        ] {
            let start = page(Some(kept.clone()));
            let (shell, op, _) = sent(start, "ana", Findable::ByName);
            let shell = answered_with(shell, op, fault, HeldNow::Read(Some(kept.clone())));
            assert_eq!(
                shell.username.edit,
                NameEdit::Refused {
                    form: form("ana", Findable::ByName),
                    named: "sam".to_owned(),
                    why: Stopped::Earlier(why),
                },
                "{standing:?}"
            );
        }
    }
}

/// The refusal `fault` of the step of the username `name`.
fn of(fault: NodeFault, name: &str) -> NameRefused<UsernameFault> {
    NameRefused {
        fault: UsernameFault::Node(fault),
        name: Some(typed(name)),
    }
}

/// `shell` after the change `op` was refused as `refused` says, with `held` after
/// it.
fn answered_with(
    mut shell: Shell,
    op: Op,
    refused: NameRefused<UsernameFault>,
    held: HeldNow,
) -> Shell {
    let answer = Written {
        outcome: Err(refused),
        held,
    };
    moved(&mut shell, port(PortAnswer::UsernameWritten { op, answer }));
    shell
}

#[test]
fn a_name_with_no_room_is_the_one_of_the_refused_step_and_never_the_one_read_before() {
    // A change of "sam" is kept and goes first; the form asks for "ana".
    let before = || sam_with(Findable::ByName, Some(KeptStep::Change));
    let ana = own_name("ana", Findable::FullUsernameOnly);
    let new = Stopped::Node(NodeFault::KeyFull);
    let old = Stopped::Earlier(NodeFault::KeyFull);
    let own_ways = vec![WayOn::FullOnly, WayOn::OtherName];
    for (name, held, why, ways) in [
        // The kept step passed, and the node has no room for the new name.
        ("ana", HeldNow::Read(Some(ana)), &new, &own_ways),
        ("ana", HeldNow::NotRead, &new, &own_ways),
        // The kept step itself is refused: no way takes "ana" for the full name.
        ("sam", HeldNow::Read(Some(before())), &old, &vec![]),
        ("sam", HeldNow::NotRead, &old, &vec![]),
    ] {
        let (shell, op, _) = sent(page(Some(before())), "ana", Findable::ByName);
        let shown = format!("{name} {held:?}");
        let shell = answered_with(shell, op, of(NodeFault::KeyFull, name), held);
        assert_eq!(
            shell.username.edit,
            NameEdit::Refused {
                form: form("ana", Findable::ByName),
                named: name.to_owned(),
                why: why.clone(),
            },
            "{shown}"
        );
        assert_eq!(&taken(&shell), ways, "{shown}");
    }
}

#[test]
fn a_refused_name_is_in_no_debug_text() {
    let shown = format!("{:?}", of(NodeFault::KeyFull, "ana.lovelace"));
    assert!(shown.contains("KeyFull"), "{shown}");
    assert!(!shown.contains("ana.lovelace"), "{shown}");
}

#[test]
fn a_new_name_refused_after_a_kept_withdrawal_passed_is_told_as_the_new_name() {
    // The kept withdrawal of "sam" goes first and passes; then "ana" is refused.
    for refusal in [NodeFault::NameKept, NodeFault::KeyFull] {
        let before = sam_with(Findable::ByName, Some(KeptStep::Change));
        let (shell, op, _) = sent(page(Some(before)), "ana", Findable::ByName);
        let held = own_name("ana", Findable::NotPublished);
        let fault = UsernameFault::RenameStopped(refusal);
        let shell = answered(shell, op, Err(fault), Some(held));
        assert_eq!(
            shell.username.edit,
            NameEdit::Refused {
                form: form("ana", Findable::ByName),
                named: "ana".to_owned(),
                why: Stopped::Node(refusal),
            }
        );
    }
}

#[test]
fn a_name_refused_after_another_was_withdrawn_says_the_reason_of_the_node() {
    // The library calls it a rename; the person published a name and lost none.
    for (fault, ways) in [
        (NodeFault::NewerHeld, vec![WayOn::Again]),
        (NodeFault::TimeRefused, vec![WayOn::Again]),
        (NodeFault::NotAdmitted, vec![WayOn::Again]),
        (NodeFault::NameKept, vec![WayOn::OtherName]),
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

/// The page of `before` after the change to `text` and `findable`, which the
/// node refused for its name; `held` is what is read then.
fn name_refused(before: OwnName, text: &str, findable: Findable, held: HeldNow) -> Shell {
    let (mut shell, op, _) = sent(page(Some(before)), text, findable);
    let answer = Written {
        outcome: Err(UsernameFault::Node(NodeFault::NameKept).into()),
        held,
    };
    moved(&mut shell, port(PortAnswer::UsernameWritten { op, answer }));
    shell
}

/// "sam", found as `findable` says, with the step `kept`.
fn sam_with(findable: Findable, kept: Option<KeptStep>) -> OwnName {
    OwnName {
        kept,
        ..own_name("sam", findable)
    }
}

#[test]
fn a_name_that_the_node_does_not_take_back_may_still_be_found() {
    let by_name = sam_with(Findable::ByName, None);
    // A kept withdrawal leaves the name found until a node takes it.
    let withdrawing = sam_with(Findable::ByName, Some(KeptStep::Change));
    let publish = |text, findable| UsernameWrite::Publish {
        typed: typed(text),
        findable,
    };
    let full_only = publish("sam", Findable::FullUsernameOnly);
    let rename = publish("ana", Findable::ByName);
    for (before, text, findable, again) in [
        (
            &by_name,
            "sam",
            Findable::NotPublished,
            &UsernameWrite::Withdraw,
        ),
        (&by_name, "ana", Findable::ByName, &rename),
        (&by_name, "sam", Findable::FullUsernameOnly, &full_only),
        // The withdrawal of an earlier change is sent first.
        (&withdrawing, "ana", Findable::ByName, &rename),
    ] {
        for held in [HeldNow::Read(Some(withdrawing.clone())), HeldNow::NotRead] {
            let shown = format!("{text} {findable:?} {held:?}");
            let mut shell = name_refused(before.clone(), text, findable, held);
            assert_eq!(
                shell.username.edit,
                NameEdit::Refused {
                    form: form(text, findable),
                    named: "sam".to_owned(),
                    why: Stopped::NotTakenBack,
                },
                "{shown}"
            );
            assert_eq!(taken(&shell), [WayOn::Again], "{shown}");
            let effect = moved(&mut shell, press(WayOn::Again));
            assert_eq!(&write_of(effect).1, again, "{shown}");
        }
    }
}

#[test]
fn a_new_name_that_the_node_does_not_allow_is_told_as_that_name() {
    // A refused publication leaves no change kept.
    let full_only = sam_with(Findable::FullUsernameOnly, None);
    let withdrawn = sam_with(Findable::NotPublished, None);
    let renewal = sam_with(Findable::FullUsernameOnly, Some(KeptStep::Renewal));
    for (before, held) in [
        (&full_only, HeldNow::Read(Some(full_only.clone()))),
        (&full_only, HeldNow::Read(Some(renewal))),
        (&withdrawn, HeldNow::Read(None)),
        (&withdrawn, HeldNow::NotRead),
    ] {
        let shown = format!("{held:?}");
        let shell = name_refused(before.clone(), "sam", Findable::ByName, held);
        assert_eq!(
            shell.username.edit,
            NameEdit::Refused {
                form: form("sam", Findable::ByName),
                named: "sam".to_owned(),
                why: Stopped::Node(NodeFault::NameKept),
            },
            "{shown}"
        );
        assert_eq!(taken(&shell), [WayOn::OtherName], "{shown}");
    }
}
