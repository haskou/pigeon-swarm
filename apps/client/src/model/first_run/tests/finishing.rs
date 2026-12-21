// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing: the creation, the publication and the open.

use super::{
    CREATE_FAULTS, MEMORY_FAULTS, NODE, NUMBER, OTHER_NODE, PUBLISH_FAULTS, SESSION_FAULTS, flow,
    flow_with, moved, node_form, refused, with_node,
};
use crate::model::first_run::strings;
use crate::model::first_run::{
    Effect, Event, Finishing, FinishingEvent, Names, NamesPhase, NodeForm, NodeFormEvent,
    NodePhase, NodeSite, Protect, ProtectForm, Refusal, Reveal, SeedGate, SeedHistory, Stage,
    Welcome,
    finishing::{Offered, can_start_again, offered_after},
};
use crate::port::doubles::{account_number, node_address, reached_node};
use crate::port::first_run::{
    CreateFault, FirstRecords, LowerTierChoice, NodeEntry, NodeRefusal, PublishFailure,
    PublishFault, SessionFault, Tier,
};

/// The finishing stage in `state`.
const fn at(state: Finishing) -> Stage {
    Stage::Finishing(state)
}

/// The creation that failed with `fault`.
const fn create_failed(fault: CreateFault, dialog: bool) -> Stage {
    at(Finishing::CreateFailed { fault, dialog })
}

/// The publication that failed, with `text` in the address field.
fn node_fault(fault: PublishFault, text: &str, problem: Option<NodeRefusal>) -> Stage {
    at(Finishing::NodeFault {
        fault,
        form: node_form(text, problem),
    })
}

/// The publication that ended in `fault` and left `records`.
const fn published_with(fault: PublishFault, records: FirstRecords) -> Event {
    Event::Finishing(FinishingEvent::Published(Err(PublishFailure {
        fault,
        records,
    })))
}

/// The publication that ended with the first records signed.
const fn not_publishable(fault: PublishFault) -> Stage {
    at(Finishing::NotPublishable { fault })
}

/// Every event a person can cause on the finishing stage.
fn person_events() -> Vec<FinishingEvent> {
    vec![
        FinishingEvent::NewSeedPressed,
        FinishingEvent::RetryPressed,
        FinishingEvent::LowerTierAsked,
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
        FinishingEvent::BackToStartPressed,
        FinishingEvent::ClosePressed,
        FinishingEvent::Node(NodeFormEvent::Submitted(NodeEntry::typed(
            OTHER_NODE.to_owned(),
        ))),
    ]
}

/// Every answer of the backend the finishing stage can get.
fn answers() -> Vec<FinishingEvent> {
    vec![
        FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly)),
        FinishingEvent::ProfileCreated(Err(CreateFault::Unclassified)),
        FinishingEvent::Published(Ok(())),
        FinishingEvent::Published(Err(PublishFailure {
            fault: PublishFault::Unreachable,
            records: FirstRecords::NotSigned,
        })),
        FinishingEvent::SessionOpened(Ok(account_number(NUMBER))),
        FinishingEvent::SessionOpened(Err(SessionFault::Unclassified)),
        FinishingEvent::Node(NodeFormEvent::Reached(Ok(reached_node(OTHER_NODE)))),
        FinishingEvent::Node(NodeFormEvent::Reached(Err(NodeRefusal::Malformed))),
    ]
}

/// `true` when the busy state `state` waits for `event`.
const fn waits_for(state: &Finishing, event: &FinishingEvent) -> bool {
    matches!(
        (state, event),
        (Finishing::Creating, FinishingEvent::ProfileCreated(_))
            | (Finishing::Publishing, FinishingEvent::Published(_))
            | (Finishing::Opening, FinishingEvent::SessionOpened(_))
    )
}

#[test]
fn a_made_profile_keeps_its_protection_and_is_published_on_the_node() {
    for tier in [Tier::SystemLogin, Tier::PasswordOnly, Tier::Unrecognised] {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Ok(tier))),
        );
        assert_eq!(effect, Effect::Publish(node_address(NODE)));
        assert_eq!(flow.stage(), &at(Finishing::Publishing));
        assert_eq!(flow.session().tier(), Some(tier));
    }
}

#[test]
fn a_made_profile_without_a_node_asks_for_an_address_and_publishes_nowhere() {
    let mut flow = flow(at(Finishing::Creating));
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &node_fault(PublishFault::AddressRefused, "", None)
    );
}

#[test]
fn every_fault_of_the_creation_is_its_own_state() {
    for fault in CREATE_FAULTS {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Err(fault))),
        );
        // A fault no new seed gets past ends the setup: the backend drops
        // the password at once, not when the program ends.
        let expected = if can_start_again(fault) {
            Effect::None
        } else {
            Effect::CancelSetup
        };
        assert_eq!(effect, expected, "{fault:?}");
        assert_eq!(flow.stage(), &create_failed(fault, false));
        assert_eq!(flow.session().tier(), None);
    }
}

#[test]
fn a_creation_without_memory_goes_back_to_the_password_step_and_drops_the_password() {
    for (fault, notice) in MEMORY_FAULTS {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Err(fault))),
        );
        // The backend drops the password at once: Retry asks for it again.
        assert_eq!(effect, Effect::CancelSetup, "{fault:?}");
        assert_eq!(
            flow.stage(),
            &Stage::Protect(Protect::Editing(ProtectForm {
                notice: Some(notice),
                reveal: Reveal {
                    password: false,
                    repeat: false,
                },
                dialog: false,
            })),
            "{fault:?}"
        );
        // The seed of the attempt is used up; the node stays; no tier was set.
        assert_eq!(
            flow.session(),
            &with_node().seed_history_set(SeedHistory::Discarded),
            "{fault:?}"
        );
    }
}

#[test]
fn the_password_is_kept_only_after_a_fault_that_a_new_seed_can_get_past() {
    let kept = [
        CreateFault::NotConfirmed,
        CreateFault::ProfileOpenElsewhere,
        CreateFault::KeyStoreTemporary,
        CreateFault::Unclassified,
    ];
    for fault in CREATE_FAULTS {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Err(fault))),
        );
        assert_eq!(effect == Effect::None, kept.contains(&fault), "{fault:?}");
        assert_eq!(
            effect == Effect::CancelSetup,
            !kept.contains(&fault),
            "{fault:?}"
        );
    }
}

#[test]
fn the_way_back_to_the_start_follows_only_a_fault_that_ends_the_setup() {
    for fault in CREATE_FAULTS {
        let chosen = with_node().lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer);
        let mut flow = flow_with(create_failed(fault, false), chosen);
        let event = Event::Finishing(FinishingEvent::BackToStartPressed);
        if can_start_again(fault) {
            assert_eq!(refused(&mut flow, event), Refusal::Unexpected, "{fault:?}");
        } else {
            // The stop of the setup: the backend drops what it holds, the
            // node stays, and the next gate says that the seed is gone.
            assert_eq!(moved(&mut flow, event), Effect::CancelSetup, "{fault:?}");
            assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
            assert_eq!(
                flow.session(),
                &with_node().seed_history_set(SeedHistory::Discarded)
            );
        }
    }
}

#[test]
fn every_failed_creation_has_a_way_on() {
    // No state of a failed creation is a dead end: a new seed, or the start.
    for fault in CREATE_FAULTS {
        let ways = [
            FinishingEvent::NewSeedPressed,
            FinishingEvent::BackToStartPressed,
        ]
        .into_iter()
        .filter(|way| {
            let mut flow = flow_with(create_failed(fault, false), with_node());
            matches!(
                flow.apply(Event::Finishing(way.clone())),
                crate::model::first_run::Outcome::Moved(_)
            )
        })
        .count();
        assert_eq!(ways, 1, "{fault:?}");
    }
}

#[test]
fn a_press_waits_while_the_backend_works() {
    for state in [
        Finishing::Creating,
        Finishing::Publishing,
        Finishing::Opening,
    ] {
        for press in person_events() {
            let mut flow = flow_with(at(state.clone()), with_node());
            assert_eq!(refused(&mut flow, Event::Finishing(press)), Refusal::Busy);
        }
    }
}

#[test]
fn a_busy_state_takes_only_the_answer_it_waits_for() {
    for state in [
        Finishing::Creating,
        Finishing::Publishing,
        Finishing::Opening,
    ] {
        for answer in answers() {
            if waits_for(&state, &answer) {
                continue;
            }
            let mut flow = flow_with(at(state.clone()), with_node());
            assert_eq!(
                refused(&mut flow, Event::Finishing(answer)),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn a_published_account_is_opened() {
    let mut flow = flow_with(at(Finishing::Publishing), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Published(Ok(()))),
    );
    assert_eq!(effect, Effect::OpenSession);
    assert_eq!(flow.stage(), &at(Finishing::Opening));
}

#[test]
fn what_a_failed_publication_offers_follows_what_it_left_signed() {
    assert_eq!(offered_after(FirstRecords::NotSigned), Offered::AnAddress);
    assert_eq!(
        offered_after(FirstRecords::Signed),
        Offered::NoPublishAction
    );
}

#[test]
fn every_fault_of_the_publication_is_offered_by_what_it_left_signed() {
    for fault in PUBLISH_FAULTS {
        for records in [FirstRecords::NotSigned, FirstRecords::Signed] {
            let mut flow = flow_with(at(Finishing::Publishing), with_node());
            let effect = moved(&mut flow, published_with(fault, records));
            let (stage, expected) = match offered_after(records) {
                // The address that was used, to try again or to change.
                Offered::AnAddress => (node_fault(fault, NODE, None), Effect::None),
                // The setup ends: the backend drops what it holds at once.
                Offered::NoPublishAction => (not_publishable(fault), Effect::CancelSetup),
            };
            assert_eq!(effect, expected, "{fault:?} {records:?}");
            assert_eq!(flow.stage(), &stage, "{fault:?} {records:?}");
            if records == FirstRecords::Signed {
                // The one effect is the cancel, which drops the password,
                // the seed and the identity and deletes no file; nothing
                // after it offers a publish.
                assert_no_publish_action_is_taken(fault);
            }
        }
    }
}

#[test]
fn an_unreachable_node_before_signing_offers_this_node_and_another() {
    let mut flow = flow_with(at(Finishing::Publishing), with_node());
    let effect = moved(
        &mut flow,
        published_with(PublishFault::Unreachable, FirstRecords::NotSigned),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &node_fault(PublishFault::Unreachable, NODE, None)
    );
    // This node again: the address the person was shown is checked first.
    let again = NodeEntry::typed(NODE.to_owned());
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Submitted(
                again.clone()
            )))
        ),
        Effect::CheckNode(NodeSite::Retry, again)
    );
    moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Node(NodeFormEvent::Reached(Ok(
            reached_node(NODE),
        )))),
    );
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::UsePressed))
        ),
        Effect::SaveNode(NodeSite::Retry, reached_node(NODE))
    );
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Saved(Ok(()))))
        ),
        Effect::Publish(node_address(NODE))
    );
    // Another node, from the stage the fault left.
    let mut flow = flow_with(
        node_fault(PublishFault::Unreachable, NODE, None),
        with_node(),
    );
    let other = NodeEntry::typed(OTHER_NODE.to_owned());
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Submitted(
                other.clone()
            )))
        ),
        Effect::CheckNode(NodeSite::Retry, other)
    );
}

/// The refusal of every press and answer that would send the account again.
#[track_caller]
fn assert_no_publish_action_is_taken(fault: PublishFault) {
    for event in person_events().into_iter().chain(answers()) {
        let mut flow = flow_with(not_publishable(fault), with_node());
        let expected = if event == FinishingEvent::ClosePressed {
            Refusal::NotBuilt(strings::finishing::CLOSE_APP)
        } else {
            Refusal::Unexpected
        };
        assert_eq!(
            refused(&mut flow, Event::Finishing(event.clone())),
            expected,
            "{fault:?} {event:?}"
        );
    }
}

#[test]
fn an_opened_account_keeps_its_number_and_leads_to_the_names() {
    let mut flow = flow_with(at(Finishing::Opening), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::SessionOpened(Ok(account_number(NUMBER)))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Names(Names {
            phase: NamesPhase::Editing {
                fault: None,
                last: None,
            },
            published_name: None,
        })
    );
    assert_eq!(
        flow.session().account_number(),
        Some(&account_number(NUMBER))
    );
}

#[test]
fn every_fault_of_the_open_is_its_own_state() {
    for fault in SESSION_FAULTS {
        let mut flow = flow_with(at(Finishing::Opening), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::SessionOpened(Err(fault))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &at(Finishing::OpenFailed(fault)));
        assert_eq!(flow.session().account_number(), None);
    }
}

#[test]
fn a_new_seed_can_follow_only_a_fault_that_a_new_seed_can_get_past() {
    let can = [
        CreateFault::NotConfirmed,
        CreateFault::ProfileOpenElsewhere,
        CreateFault::KeyStoreTemporary,
        CreateFault::Unclassified,
    ];
    for fault in CREATE_FAULTS {
        assert_eq!(can_start_again(fault), can.contains(&fault));
        let mut flow = flow_with(create_failed(fault, false), with_node());
        let event = Event::Finishing(FinishingEvent::NewSeedPressed);
        if can_start_again(fault) {
            // The seed of the failed attempt is used up: the gate says so.
            assert_eq!(moved(&mut flow, event), Effect::DiscardSeed);
            assert_eq!(
                flow.stage(),
                &Stage::SeedGate(SeedGate::Idle { fault: None })
            );
            assert_eq!(flow.session().seed_history(), SeedHistory::Discarded);
        } else {
            assert_eq!(refused(&mut flow, event), Refusal::Unexpected);
        }
    }
}

#[test]
fn a_failed_creation_is_never_tried_again_with_the_same_seed() {
    for fault in CREATE_FAULTS {
        for dialog in [false, true] {
            let mut flow = flow_with(create_failed(fault, dialog), with_node());
            assert_eq!(
                refused(&mut flow, Event::Finishing(FinishingEvent::RetryPressed)),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn the_lower_level_is_offered_only_after_a_key_store_that_cannot_answer() {
    for fault in CREATE_FAULTS {
        let mut flow = flow_with(create_failed(fault, false), with_node());
        let event = Event::Finishing(FinishingEvent::LowerTierAsked);
        if fault == CreateFault::KeyStoreTemporary {
            assert_eq!(moved(&mut flow, event), Effect::None);
            assert_eq!(flow.stage(), &create_failed(fault, true));
        } else {
            assert_eq!(refused(&mut flow, event), Refusal::Unexpected);
        }
        assert_eq!(
            flow.session().lower_tier(),
            LowerTierChoice::FollowSelection
        );
    }
}

#[test]
fn the_question_takes_only_its_two_answers_and_only_while_open() {
    let fault = CreateFault::KeyStoreTemporary;
    for answer in [
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
    ] {
        let mut closed = flow_with(create_failed(fault, false), with_node());
        assert_eq!(
            refused(&mut closed, Event::Finishing(answer)),
            Refusal::Unexpected
        );
    }
    for other in [
        FinishingEvent::LowerTierAsked,
        FinishingEvent::NewSeedPressed,
        FinishingEvent::BackToStartPressed,
    ] {
        let mut open = flow_with(create_failed(fault, true), with_node());
        assert_eq!(
            refused(&mut open, Event::Finishing(other)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn cancelling_the_question_closes_it_and_chooses_nothing() {
    let fault = CreateFault::KeyStoreTemporary;
    let mut flow = flow_with(create_failed(fault, true), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::LowerTierCancelled),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &create_failed(fault, false));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::FollowSelection
    );
}

#[test]
fn confirming_the_question_chooses_the_lower_level_for_the_next_seed() {
    let fault = CreateFault::KeyStoreTemporary;
    let mut flow = flow_with(create_failed(fault, true), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::LowerTierConfirmed),
    );
    // Nothing is created with the seed that is used up.
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &create_failed(fault, false));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
    assert_eq!(
        moved(&mut flow, Event::Finishing(FinishingEvent::NewSeedPressed)),
        Effect::DiscardSeed
    );
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
}

#[test]
fn a_failed_creation_takes_no_answer_and_no_address() {
    let mut events = answers();
    events.push(FinishingEvent::Node(NodeFormEvent::Submitted(
        NodeEntry::typed(OTHER_NODE.to_owned()),
    )));
    for event in events {
        let mut flow = flow_with(create_failed(CreateFault::Unclassified, false), with_node());
        assert_eq!(
            refused(&mut flow, Event::Finishing(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn an_address_typed_after_a_failed_publication_is_checked_first() {
    for fault in PUBLISH_FAULTS {
        let mut flow = flow_with(
            node_fault(fault, NODE, Some(NodeRefusal::Malformed)),
            with_node(),
        );
        let typed = NodeEntry::typed(OTHER_NODE.to_owned());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Submitted(
                typed.clone(),
            ))),
        );
        assert_eq!(effect, Effect::CheckNode(NodeSite::Retry, typed));
        assert_eq!(
            flow.stage(),
            &at(Finishing::NodeFault {
                fault,
                form: NodeForm {
                    entry: NodeEntry::typed(OTHER_NODE.to_owned()),
                    phase: NodePhase::Checking,
                },
            })
        );
        // The session keeps the old node until the new one is accepted.
        assert_eq!(flow.session().node(), Some(&node_address(NODE)));
    }
}

#[test]
fn a_saved_node_replaces_the_node_and_the_account_is_published_there() {
    let mut flow = flow_with(
        at(Finishing::NodeFault {
            fault: PublishFault::Unreachable,
            form: NodeForm {
                entry: NodeEntry::typed(OTHER_NODE.to_owned()),
                phase: NodePhase::Saving(reached_node(OTHER_NODE)),
            },
        }),
        with_node(),
    );
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Node(NodeFormEvent::Saved(Ok(())))),
    );
    assert_eq!(effect, Effect::Publish(node_address(OTHER_NODE)));
    assert_eq!(flow.stage(), &at(Finishing::Publishing));
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
}

#[test]
fn a_refused_address_stays_in_the_field_with_its_problem_and_the_fault() {
    let mut flow = flow_with(
        at(Finishing::NodeFault {
            fault: PublishFault::Refused,
            form: NodeForm {
                entry: NodeEntry::typed("not an address".to_owned()),
                phase: NodePhase::Checking,
            },
        }),
        with_node(),
    );
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Node(NodeFormEvent::Reached(Err(
            NodeRefusal::Malformed,
        )))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &node_fault(
            PublishFault::Refused,
            "not an address",
            Some(NodeRefusal::Malformed)
        )
    );
    assert_eq!(flow.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_failed_publication_takes_only_an_address_and_its_check() {
    let events = [
        FinishingEvent::NewSeedPressed,
        FinishingEvent::RetryPressed,
        FinishingEvent::LowerTierAsked,
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
        FinishingEvent::BackToStartPressed,
        FinishingEvent::ClosePressed,
        FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly)),
        FinishingEvent::Published(Ok(())),
        FinishingEvent::SessionOpened(Ok(account_number(NUMBER))),
    ];
    for event in events {
        let mut flow = flow_with(
            node_fault(PublishFault::Unreachable, NODE, None),
            with_node(),
        );
        assert_eq!(
            refused(&mut flow, Event::Finishing(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn try_again_after_a_failed_open_opens_the_account_again() {
    for fault in SESSION_FAULTS {
        let mut flow = flow_with(at(Finishing::OpenFailed(fault)), with_node());
        let effect = moved(&mut flow, Event::Finishing(FinishingEvent::RetryPressed));
        assert_eq!(effect, Effect::OpenSession);
        assert_eq!(flow.stage(), &at(Finishing::Opening));
    }
}

#[test]
fn a_failed_open_takes_only_try_again() {
    let mut events = answers();
    events.extend(person_events());
    for event in events {
        if event == FinishingEvent::RetryPressed {
            continue;
        }
        let mut flow = flow_with(
            at(Finishing::OpenFailed(SessionFault::Unclassified)),
            with_node(),
        );
        assert_eq!(
            refused(&mut flow, Event::Finishing(event)),
            Refusal::Unexpected
        );
    }
}
