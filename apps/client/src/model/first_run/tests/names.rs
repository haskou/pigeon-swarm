// SPDX-License-Identifier: AGPL-3.0-only
//! How people see you, and the last screen.

use super::{
    NAMES_FAULTS, NODE, NUMBER, flow_with, full_session, moved, names_entry, refused, with_node,
};
use crate::model::first_run::{
    Effect, Event, FirstRun, LockNote, Names, NamesEntry, NamesEvent, NamesPhase, NamesProgress,
    Ready, ReadyEvent, ReadyFor, ReadyPhase, Refusal, Session, Stage,
};
use crate::port::chat::Findable;
use crate::port::doubles::{account_number, node_address};
use crate::port::first_run::{DisplayName, NamesFault, OpenAppFault, Tier, UsernameText};
use crate::port::username::{NameRefused, NodeFault, TypedName, UsernameFault};

/// What the person of these tests typed.
fn entry() -> NamesEntry {
    names_entry("Sam Rivera", "sam", Findable::FullUsernameOnly)
}

/// The display name of [`entry`].
fn display_name() -> DisplayName {
    DisplayName::typed("Sam Rivera".to_owned())
}

/// The form, with what the last submit left.
fn editing(
    fault: Option<NamesFault>,
    last: Option<NamesEntry>,
    published_name: Option<DisplayName>,
) -> Stage {
    Stage::Names(Names {
        phase: NamesPhase::Editing {
            fault: fault.map(Into::into),
            last,
        },
        published_name,
    })
}

/// The publication of [`entry`], at `progress`.
fn publishing(progress: NamesProgress, published_name: Option<DisplayName>) -> Stage {
    Stage::Names(Names {
        phase: NamesPhase::Publishing {
            progress,
            entry: entry(),
        },
        published_name,
    })
}

#[test]
fn a_submit_publishes_the_display_name_first() {
    let mut flow = flow_with(editing(None, None, None), full_session());
    let effect = moved(
        &mut flow,
        Event::Names(NamesEvent::Submitted(Some(entry()))),
    );
    assert_eq!(effect, Effect::PublishDisplayName(display_name()));
    assert_eq!(flow.stage(), &publishing(NamesProgress::DisplayName, None));
}

#[test]
fn a_published_display_name_is_remembered_and_the_username_follows() {
    let mut flow = flow_with(publishing(NamesProgress::DisplayName, None), full_session());
    let effect = moved(
        &mut flow,
        Event::Names(NamesEvent::DisplayNamePublished(Ok(()))),
    );
    assert_eq!(
        effect,
        Effect::PublishUsername(
            UsernameText::typed("sam".to_owned()),
            Findable::FullUsernameOnly
        )
    );
    assert_eq!(
        flow.stage(),
        &publishing(NamesProgress::Username, Some(display_name()))
    );
}

#[test]
fn the_username_is_published_in_the_state_the_person_chose() {
    for findable in [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ] {
        let typed = names_entry("Sam Rivera", "sam", findable);
        let stage = Stage::Names(Names {
            phase: NamesPhase::Publishing {
                progress: NamesProgress::DisplayName,
                entry: typed,
            },
            published_name: None,
        });
        let mut flow = flow_with(stage, full_session());
        let effect = moved(
            &mut flow,
            Event::Names(NamesEvent::DisplayNamePublished(Ok(()))),
        );
        assert_eq!(
            effect,
            Effect::PublishUsername(UsernameText::typed("sam".to_owned()), findable)
        );
    }
}

/// The last screen of [`full_session`], at `phase`.
fn ready_at(phase: ReadyPhase) -> Stage {
    Stage::Ready(Ready {
        node: node_address(NODE),
        tier: Tier::PasswordOnly,
        account_number: account_number(NUMBER),
        username: None,
        account: ReadyFor::NewAccount,
        phase,
    })
}

#[test]
fn a_published_username_is_ready_with_what_the_session_holds() {
    let mut flow = flow_with(
        publishing(NamesProgress::Username, Some(display_name())),
        full_session(),
    );
    let effect = moved(
        &mut flow,
        Event::Names(NamesEvent::UsernamePublished(Ok(None))),
    );
    // The account stays open: "Open Pigeon Swarm" hands it to the app.
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &ready_at(ReadyPhase::Shown));
    assert!(!flow.is_finished());
}

#[test]
fn the_username_typed_for_the_account_is_kept_once_its_step_ended_and_a_lock_forgets_it() {
    for findable in [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ] {
        let stage = Stage::Names(Names {
            phase: NamesPhase::Publishing {
                progress: NamesProgress::Username,
                entry: names_entry("Sam Rivera", "sam.rivera", findable),
            },
            published_name: Some(display_name()),
        });
        let mut flow = flow_with(stage, full_session());
        assert_eq!(flow.session().typed_username(), None);
        moved(
            &mut flow,
            Event::Names(NamesEvent::UsernamePublished(Ok(None))),
        );
        let kept = flow.session().typed_username().map(TypedName::text);
        assert_eq!(kept, Some("sam.rivera"), "{findable:?}");
        let shown = format!("{:?}", flow.session());
        assert!(!shown.contains("rivera"), "{shown}");
    }
    let locked = FirstRun::after_lock(LockNote::default());
    assert_eq!(locked.session().typed_username(), None);
}

#[test]
fn a_protection_nobody_read_is_shown_as_not_known_and_never_guessed() {
    let session = with_node().account_number_set(account_number(NUMBER));
    let mut flow = flow_with(publishing(NamesProgress::Username, None), session);
    moved(
        &mut flow,
        Event::Names(NamesEvent::UsernamePublished(Ok(None))),
    );
    let Stage::Ready(ready) = flow.stage() else {
        panic!("the account is ready");
    };
    assert_eq!(ready.tier, Tier::Unrecognised);
}

#[test]
fn no_last_screen_is_drawn_from_values_nobody_gave() {
    let without_number = with_node();
    let without_node = Session::new().account_number_set(account_number(NUMBER));
    for session in [Session::new(), without_number, without_node] {
        let mut flow = flow_with(publishing(NamesProgress::Username, None), session);
        assert_eq!(
            refused(
                &mut flow,
                Event::Names(NamesEvent::UsernamePublished(Ok(None)))
            ),
            Refusal::Unexpected
        );
    }
}

#[test]
fn a_fault_of_the_display_name_brings_the_form_back_with_what_was_typed() {
    for fault in NAMES_FAULTS {
        let mut flow = flow_with(publishing(NamesProgress::DisplayName, None), full_session());
        let effect = moved(
            &mut flow,
            Event::Names(NamesEvent::DisplayNamePublished(Err(fault))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &editing(Some(fault), Some(entry()), None));
    }
}

#[test]
fn a_fault_of_the_username_brings_the_form_back_and_keeps_the_published_name() {
    for fault in NAMES_FAULTS {
        let mut flow = flow_with(
            publishing(NamesProgress::Username, Some(display_name())),
            full_session(),
        );
        let effect = moved(
            &mut flow,
            Event::Names(NamesEvent::UsernamePublished(Err(fault.into()))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &editing(Some(fault), Some(entry()), Some(display_name()))
        );
    }
}

#[test]
fn the_name_that_the_node_refused_is_kept_beside_the_one_that_was_typed() {
    let refused = NameRefused {
        fault: NamesFault::Username(UsernameFault::Node(NodeFault::KeyFull)),
        name: Some(TypedName::new("the.name.before".to_owned())),
    };
    let mut flow = flow_with(publishing(NamesProgress::Username, None), full_session());
    moved(
        &mut flow,
        Event::Names(NamesEvent::UsernamePublished(Err(refused.clone()))),
    );
    let Stage::Names(names) = flow.stage() else {
        panic!("{:?}", flow.stage());
    };
    assert_eq!(
        names.phase,
        NamesPhase::Editing {
            fault: Some(refused),
            last: Some(entry()),
        }
    );
}

#[test]
fn a_second_submit_with_the_published_name_goes_straight_to_the_username() {
    let mut flow = flow_with(
        editing(
            Some(NamesFault::Username(UsernameFault::Unreachable)),
            Some(entry()),
            Some(display_name()),
        ),
        full_session(),
    );
    let again = names_entry("Sam Rivera", "sam.rivera", Findable::ByName);
    let effect = moved(&mut flow, Event::Names(NamesEvent::Submitted(Some(again))));
    assert_eq!(
        effect,
        Effect::PublishUsername(
            UsernameText::typed("sam.rivera".to_owned()),
            Findable::ByName
        )
    );
    let Stage::Names(names) = flow.stage() else {
        panic!("the names stay");
    };
    assert!(matches!(
        names.phase,
        NamesPhase::Publishing {
            progress: NamesProgress::Username,
            ..
        }
    ));
}

#[test]
fn a_second_submit_with_another_name_publishes_the_name_again() {
    let mut flow = flow_with(
        editing(
            Some(NamesFault::Username(UsernameFault::Unreachable)),
            Some(entry()),
            Some(display_name()),
        ),
        full_session(),
    );
    let again = names_entry("Sam R.", "sam", Findable::FullUsernameOnly);
    let effect = moved(&mut flow, Event::Names(NamesEvent::Submitted(Some(again))));
    assert_eq!(
        effect,
        Effect::PublishDisplayName(DisplayName::typed("Sam R.".to_owned()))
    );
}

#[test]
fn a_submit_waits_while_the_names_are_published() {
    for progress in [NamesProgress::DisplayName, NamesProgress::Username] {
        let mut flow = flow_with(publishing(progress, None), full_session());
        assert_eq!(
            refused(
                &mut flow,
                Event::Names(NamesEvent::Submitted(Some(entry())))
            ),
            Refusal::Busy
        );
    }
}

#[test]
fn a_call_takes_only_its_own_answer() {
    let answers = || {
        [
            NamesEvent::DisplayNamePublished(Ok(())),
            NamesEvent::DisplayNamePublished(Err(NamesFault::Refused)),
            NamesEvent::UsernamePublished(Ok(None)),
            NamesEvent::UsernamePublished(Err(NamesFault::Username(UsernameFault::Busy).into())),
        ]
    };
    let own = |progress, event: &NamesEvent| {
        matches!(
            (progress, event),
            (
                NamesProgress::DisplayName,
                NamesEvent::DisplayNamePublished(_)
            ) | (NamesProgress::Username, NamesEvent::UsernamePublished(_))
        )
    };
    for progress in [NamesProgress::DisplayName, NamesProgress::Username] {
        for answer in answers() {
            if own(progress, &answer) {
                continue;
            }
            let mut flow = flow_with(publishing(progress, None), full_session());
            assert_eq!(
                refused(&mut flow, Event::Names(answer)),
                Refusal::Unexpected
            );
        }
    }
    for answer in answers() {
        let mut flow = flow_with(editing(None, None, None), full_session());
        assert_eq!(
            refused(&mut flow, Event::Names(answer)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn open_hands_the_account_to_the_app() {
    for phase in [
        ReadyPhase::Shown,
        ReadyPhase::Failed(OpenAppFault::NotOpen),
        ReadyPhase::Failed(OpenAppFault::Unclassified),
    ] {
        let mut flow = flow_with(ready_at(phase), full_session());
        let effect = moved(&mut flow, Event::Ready(ReadyEvent::OpenPressed));
        assert_eq!(effect, Effect::OpenApp);
        assert_eq!(flow.stage(), &ready_at(ReadyPhase::Opening));
        assert!(!flow.is_finished());
    }
}

#[test]
fn a_second_open_waits_for_the_first() {
    for phase in [ReadyPhase::Opening, ReadyPhase::Opened] {
        let mut flow = flow_with(ready_at(phase), full_session());
        assert_eq!(
            refused(&mut flow, Event::Ready(ReadyEvent::OpenPressed)),
            Refusal::Busy
        );
    }
}

#[test]
fn the_flow_is_finished_once_the_app_holds_the_account() {
    let mut flow = flow_with(ready_at(ReadyPhase::Opening), full_session());
    let effect = moved(&mut flow, Event::Ready(ReadyEvent::AppOpened(Ok(()))));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &ready_at(ReadyPhase::Opened));
    assert!(flow.is_finished());
}

#[test]
fn an_open_that_failed_says_why_and_can_be_tried_again() {
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let mut flow = flow_with(ready_at(ReadyPhase::Opening), full_session());
        let effect = moved(&mut flow, Event::Ready(ReadyEvent::AppOpened(Err(fault))));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &ready_at(ReadyPhase::Failed(fault)));
        assert!(!flow.is_finished());
    }
}

#[test]
fn an_answer_of_the_open_nobody_waits_for_is_refused() {
    let answers = [
        ReadyEvent::AppOpened(Ok(())),
        ReadyEvent::AppOpened(Err(OpenAppFault::NotOpen)),
    ];
    for phase in [
        ReadyPhase::Shown,
        ReadyPhase::Opened,
        ReadyPhase::Failed(OpenAppFault::Unclassified),
    ] {
        for answer in answers {
            let mut flow = flow_with(ready_at(phase), full_session());
            assert_eq!(
                refused(&mut flow, Event::Ready(answer)),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn no_stage_before_the_last_is_finished() {
    let flow = flow_with(publishing(NamesProgress::Username, None), full_session());
    assert!(!flow.is_finished());
    assert!(!crate::model::first_run::FirstRun::new().is_finished());
}
