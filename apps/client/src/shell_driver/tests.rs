// SPDX-License-Identifier: AGPL-3.0-only
//! The shell driver on a double: each effect is one port call, a chain runs to
//! its end, and the pump hands every runtime event to the model in order.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use super::{pump, run};
use crate::model::shell::{Op, Outcome, PortAnswer, Refusal, ShellEffect, ShellEvent};
use crate::port::chat::{
    CardText, ChatBackend, ChatEvent, ContactPage, ContactsCursor, LinkState, ListFault,
    MessageText, PastedCard, SearchText, StartFault, Trust, TypedNumber,
};
use crate::port::doubles::chat::{
    ChatCall, ChatDouble, ChatScript, added, card_found, contact, found, key, number,
};
use crate::port::doubles::{ScriptedBackend, block_on};
use crate::port::first_run::NodeBackend;

/// An `apply` that answers each event with the next outcome of `answers`
/// (nothing to do once they are used up) and keeps what it saw.
fn scripted(
    seen: &RefCell<Vec<ShellEvent>>,
    answers: Vec<Outcome>,
) -> impl FnMut(ShellEvent) -> Outcome + '_ {
    let mut answers = VecDeque::from(answers);
    move |event| {
        seen.borrow_mut().push(event);
        answers
            .pop_front()
            .unwrap_or(Outcome::Moved(ShellEffect::None))
    }
}

fn port(double: &Rc<ChatDouble>) -> Rc<dyn ChatBackend> {
    Rc::clone(double) as Rc<dyn ChatBackend>
}

/// The node backend of a test that asks no node.
fn nodes() -> Rc<dyn NodeBackend> {
    Rc::new(ScriptedBackend::all_good())
}

#[test]
fn start_calls_the_port_once_and_hands_its_answer_to_the_model() {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::Start,
    ));
    assert_eq!(double.calls(), [ChatCall::Start]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::Started(
            ChatScript::opened().start
        ))]
    );
}

#[test]
fn reading_the_devices_calls_the_port_once_and_hands_the_answer_back_with_its_operation() {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::LoadDevices { op: Op::new(3) },
    ));
    assert_eq!(double.calls(), [ChatCall::OwnDevices]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::DevicesLoaded {
            op: Op::new(3),
            answer: ChatScript::opened().devices,
        })]
    );
}

#[test]
fn a_failed_start_is_handed_over_as_it_came() {
    let double = Rc::new(ChatDouble::opened());
    double.rewrite(|script| script.start = Err(StartFault::Unreachable));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::Start,
    ));
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::Started(Err(
            StartFault::Unreachable
        )))]
    );
}

#[test]
fn load_contacts_calls_the_port_once() {
    let double = Rc::new(ChatDouble::opened());
    let page = ContactPage {
        rows: vec![contact(4, "Dana")],
        unreadable: 1,
        more: None,
    };
    double.rewrite(|script| script.contacts = Ok(page.clone()));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::LoadContacts { keep: 3 },
    ));
    assert_eq!(double.calls(), [ChatCall::Contacts(None, 3)]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(page)))]
    );
}

#[test]
fn load_more_contacts_asks_for_the_page_after_its_cursor() {
    let double = Rc::new(ChatDouble::opened());
    let page = ContactPage {
        rows: vec![contact(5, "Eve")],
        unreadable: 0,
        more: None,
    };
    double.rewrite(|script| script.contacts = Ok(page.clone()));
    let seen = RefCell::new(Vec::new());
    let cursor = ContactsCursor::new(3);
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::LoadMoreContacts(cursor),
    ));
    assert_eq!(double.calls(), [ChatCall::Contacts(Some(cursor), 0)]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::MoreContactsLoaded(Ok(page)))]
    );
}

#[test]
fn a_chain_runs_until_the_model_has_nothing_left_to_do() {
    let double = Rc::new(ChatDouble::opened());
    double.rewrite(|script| script.contacts = Err(ListFault::Store));
    let seen = RefCell::new(Vec::new());
    let answers = vec![
        Outcome::Moved(ShellEffect::LoadContacts { keep: 0 }),
        Outcome::Moved(ShellEffect::None),
    ];
    block_on(run(
        scripted(&seen, answers),
        port(&double),
        nodes(),
        ShellEffect::Start,
    ));
    assert_eq!(
        double.calls(),
        [ChatCall::Start, ChatCall::Contacts(None, 0)]
    );
    assert_eq!(seen.borrow().len(), 2);
}

#[test]
fn a_refused_answer_ends_the_chain() {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    let answers = vec![Outcome::Refused(Refusal::Unexpected)];
    block_on(run(
        scripted(&seen, answers),
        port(&double),
        nodes(),
        ShellEffect::Start,
    ));
    assert_eq!(double.calls(), [ChatCall::Start]);
}

#[test]
fn nothing_to_do_calls_nothing() {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::None,
    ));
    assert_eq!(double.calls(), []);
    assert_eq!(seen.into_inner(), []);
}

#[test]
fn the_pump_hands_every_event_over_in_order_and_ends_with_the_runtime() {
    let double = Rc::new(ChatDouble::opened());
    let events = [
        ChatEvent::Link(LinkState::Unreachable),
        ChatEvent::Unnamed {
            text: MessageText::new("hello".to_owned()),
        },
        ChatEvent::Link(LinkState::Connected),
    ];
    double.rewrite(|script| script.events = events.clone().into());
    let seen = RefCell::new(Vec::new());
    block_on(pump(scripted(&seen, vec![]), port(&double), nodes()));
    assert_eq!(seen.into_inner(), events.map(ShellEvent::Runtime).to_vec());
    // Three events, then the `None` of a runtime that ended.
    assert_eq!(double.calls(), vec![ChatCall::NextEvent; 4]);
}

#[test]
fn an_event_that_asks_for_an_effect_has_it_performed_before_the_next_event() {
    let double = Rc::new(ChatDouble::opened());
    let events = [
        ChatEvent::Received { from: key(7) },
        ChatEvent::Link(LinkState::Closed),
    ];
    double.rewrite(|script| script.events = events.into());
    let seen = RefCell::new(Vec::new());
    let answers = vec![Outcome::Moved(ShellEffect::LoadContacts { keep: 1 })];
    block_on(pump(scripted(&seen, answers), port(&double), nodes()));
    assert_eq!(
        double.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::Contacts(None, 1),
            ChatCall::NextEvent,
            ChatCall::NextEvent
        ]
    );
    assert_eq!(seen.borrow().len(), 3);
}

/// Runs `effect` alone on a fresh double and gives the calls and the events.
fn one(effect: ShellEffect) -> (Vec<ChatCall>, Vec<ShellEvent>) {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    block_on(run(scripted(&seen, vec![]), port(&double), nodes(), effect));
    (double.calls(), seen.into_inner())
}

#[test]
fn each_effect_of_the_add_flow_is_one_call_and_its_answer() {
    let typed = SearchText::new("ana".to_owned());
    let pasted = PastedCard::new("02ab".to_owned());
    let number_typed = TypedNumber::new("1".to_owned());
    for (effect, call, answer) in [
        (
            ShellEffect::LoadCard,
            ChatCall::OwnCard,
            PortAnswer::CardLoaded(Ok(CardText::new("02ab".to_owned()))),
        ),
        (
            ShellEffect::Search {
                op: Op::new(11),
                typed: typed.clone(),
            },
            ChatCall::Search(typed),
            PortAnswer::Searched {
                op: Op::new(11),
                answer: Ok(vec![found(5, "ana")]),
            },
        ),
        (
            ShellEffect::ReadCard {
                op: Op::new(12),
                pasted: pasted.clone(),
            },
            ChatCall::ReadCard(pasted),
            PortAnswer::CardRead {
                op: Op::new(12),
                answer: Ok(card_found(7)),
            },
        ),
        (
            ShellEffect::AddFound {
                op: Op::new(13),
                account: key(5),
            },
            ChatCall::AddFound(key(5)),
            PortAnswer::Added {
                op: Op::new(13),
                answer: Ok(added(5, "Ana")),
            },
        ),
        (
            ShellEffect::AddCard {
                op: Op::new(14),
                account: key(7),
            },
            ChatCall::AddCard(key(7)),
            PortAnswer::Added {
                op: Op::new(14),
                answer: Ok(added(5, "Ana")),
            },
        ),
        (
            ShellEffect::LoadNumber {
                op: Op::new(15),
                account: key(5),
            },
            ChatCall::SafetyNumber(key(5)),
            PortAnswer::NumberLoaded {
                op: Op::new(15),
                account: key(5),
                answer: Ok(number()),
            },
        ),
        (
            ShellEffect::Verify {
                op: Op::new(16),
                account: key(5),
                typed: number_typed.clone(),
            },
            ChatCall::Verify(key(5), number_typed),
            PortAnswer::Verified {
                op: Op::new(16),
                account: key(5),
                answer: Ok(Trust::Verified),
            },
        ),
    ] {
        let (calls, seen) = one(effect);
        assert_eq!(calls, [call]);
        assert_eq!(seen, [ShellEvent::Port(answer)]);
    }
}

#[test]
fn load_page_calls_the_port_once_and_names_the_page_it_asked_for() {
    use crate::port::chat::{Direction, HistoryFault};
    use crate::port::doubles::chat::{at, line, slice};
    let double = Rc::new(ChatDouble::opened());
    let page = slice(vec![line(3, Direction::Received, "hola", 5)]);
    double.rewrite(|script| script.page = Ok(page.clone()));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::LoadPage {
            with: key(1),
            older: Some(at(4)),
        },
    ));
    assert_eq!(double.calls(), [ChatCall::Page(key(1), Some(at(4)))]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: Some(at(4)),
            answer: Ok(page),
        })]
    );
    // A page that was not read is handed over as it came.
    double.rewrite(|script| script.page = Err(HistoryFault::Damaged));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::LoadPage {
            with: key(1),
            older: None,
        },
    ));
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Err(HistoryFault::Damaged),
        })]
    );
}

#[test]
fn send_calls_the_port_once_and_hands_back_the_text_its_origin_and_its_ticket() {
    use crate::model::shell::{Origin, SendTicket};
    use crate::port::chat::SendFault;
    use crate::port::doubles::chat::sent_at;
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    let text = MessageText::new("hola".to_owned());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::Send {
            to: key(2),
            text: text.clone(),
            origin: Origin::Retry,
            ticket: SendTicket::new(4),
        },
    ));
    assert_eq!(double.calls(), [ChatCall::Send(key(2), text.clone())]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::Sent {
            to: key(2),
            text: text.clone(),
            origin: Origin::Retry,
            ticket: SendTicket::new(4),
            answer: Ok(sent_at(1, 0, "hola")),
        })]
    );
    double.rewrite(|script| script.send = Err(SendFault::Refused));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::Send {
            to: key(2),
            text: text.clone(),
            origin: Origin::Typed,
            ticket: SendTicket::new(5),
        },
    ));
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::Sent {
            to: key(2),
            text,
            origin: Origin::Typed,
            ticket: SendTicket::new(5),
            answer: Err(SendFault::Refused),
        })]
    );
}

#[test]
fn a_delivery_read_asks_the_port_once_and_hands_back_its_state() {
    use crate::port::chat::Delivery;
    use crate::port::doubles::chat::send_ref;
    let double = Rc::new(ChatDouble::opened());
    double.rewrite(|script| script.delivery = Some(Delivery::Sent));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::ReadDelivery(send_ref(3)),
    ));
    assert_eq!(double.calls(), [ChatCall::Delivery(send_ref(3))]);
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::DeliveryRead {
            send: send_ref(3),
            state: Some(Delivery::Sent),
        })]
    );
}

#[test]
fn a_delivery_event_reaches_the_model_through_the_pump() {
    use crate::port::chat::Delivery;
    use crate::port::doubles::chat::send_ref;
    let double = Rc::new(ChatDouble::opened());
    let event = ChatEvent::Delivery {
        send: send_ref(3),
        state: Delivery::Sent,
    };
    double.rewrite(|script| script.events.push_back(event.clone()));
    let seen = RefCell::new(Vec::new());
    block_on(pump(scripted(&seen, vec![]), port(&double), nodes()));
    assert_eq!(seen.into_inner(), [ShellEvent::Runtime(event)]);
}

#[test]
fn a_lock_calls_the_port_once_hands_the_answer_to_the_model_and_ends_with_the_return_to_unlock() {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(
            &seen,
            vec![Outcome::Moved(ShellEffect::ReturnToUnlock {
                draft_dropped: false,
            })],
        ),
        port(&double),
        nodes(),
        ShellEffect::Lock,
    ));
    assert_eq!(double.calls(), [ChatCall::Lock]);
    assert_eq!(seen.into_inner(), [ShellEvent::Port(PortAnswer::Locked)]);
}
