// SPDX-License-Identifier: AGPL-3.0-only
//! The shell driver on a double: each effect is one port call, a chain runs to
//! its end, and the pump hands every runtime event to the model in order.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;

use super::{copy_node_id, end_the_hold, end_the_wait, pump, run};
use crate::model::first_run::PasswordDoubt;
use crate::model::node_copy::NodeBox;
use crate::model::shell::{
    HELD_FOR, Op, Outcome, Page, PortAnswer, Refusal, SPOKEN_EVERY, Shell, ShellEffect, ShellEvent,
    UserEvent,
};
use crate::port::chat::{
    CardText, ChatBackend, ChatEvent, ContactPage, ContactsCursor, LinkState, ListFault,
    MessageText, PastedCard, SearchText, ShownFault, StartFault, Trust, TypedNumber,
};
use crate::port::doubles::chat::{
    ChatCall, ChatDouble, ChatScript, added, card_found, contact, found, key, number, row,
};
use crate::port::doubles::pasteboard::PasteboardDouble;
use crate::port::doubles::{
    Call, PLANTED_NODE_ID, ScriptedBackend, block_on, different_node, reached_node, saved_node,
};
use crate::port::first_run::{NodeBackend, NodeEntry, NodeId, NodeRefusal, NotRemoved};
use crate::port::paper::PaperFault;
use crate::port::password::PasswordChanged;
use crate::port::public_copy::{NotCopied, PublicCopy};
use crate::secret::{ChangeEntry, SecretText};
use crate::shell_secret::{Asked, ShellCarried};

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
fn a_mark_calls_the_port_once_and_hands_the_answer_back_with_its_message() {
    let double = Rc::new(ChatDouble::opened());
    let answer = Err(ShownFault::UnknownMessage);
    double.rewrite(|script| script.shown = answer);
    let seen = RefCell::new(Vec::new());
    let (with, row) = (key(4), row(9));
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::MarkShown { with, row },
    ));
    assert_eq!(double.calls(), [ChatCall::MarkShown(with, row)]);
    let told = ShellEvent::Port(PortAnswer::MarkedShown { with, row, answer });
    assert_eq!(seen.into_inner(), [told]);
}

#[test]
fn a_wait_ends_after_its_time_and_what_the_model_asks_then_is_performed() {
    let double = Rc::new(ChatDouble::opened());
    double.end_the_pause();
    let seen = RefCell::new(Vec::new());
    let answers = vec![Outcome::Moved(ShellEffect::LoadCard)];
    let op = Op::new(3);
    block_on(end_the_wait(
        scripted(&seen, answers),
        port(&double),
        nodes(),
        op,
    ));
    let calls = [ChatCall::Pause(SPOKEN_EVERY), ChatCall::OwnCard];
    assert_eq!(double.calls(), calls);
    let first = seen.into_inner().into_iter().next();
    assert_eq!(first, Some(ShellEvent::Port(PortAnswer::Waited { op })));
}

#[test]
fn the_wait_after_a_held_press_ends_after_its_time() {
    let double = Rc::new(ChatDouble::opened());
    double.end_the_pause();
    let seen = RefCell::new(Vec::new());
    let op = Op::new(3);
    block_on(end_the_hold(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        op,
    ));
    assert_eq!(double.calls(), [ChatCall::Pause(HELD_FOR)]);
    let held_over = ShellEvent::Port(PortAnswer::HeldOver { op });
    assert_eq!(seen.into_inner(), [held_over]);
    assert_eq!(HELD_FOR, Duration::from_secs(1));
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

/// A planted text, as the secret of a seed.
fn seed() -> ShellCarried {
    ShellCarried::Seed(SecretText::from_field("Zq7J Vx9K".to_owned()))
}

/// Performs `effect` with `carried` beside it: what the port was handed, the
/// calls it saw, and what the model was told.
fn carry(
    effect: ShellEffect,
    carried: ShellCarried,
) -> (Vec<String>, Vec<ChatCall>, Vec<ShellEvent>) {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    let asked = Asked { effect, carried };
    block_on(run(scripted(&seen, vec![]), port(&double), nodes(), asked));
    (double.typed_seeds(), double.calls(), seen.into_inner())
}

#[test]
fn a_typed_seed_goes_to_the_check_once_and_the_answer_comes_back_with_its_operation() {
    let op = Op::new(3);
    let (typed, calls, told) = carry(ShellEffect::CheckPaperCopy { op }, seed());
    assert_eq!(typed, ["Zq7J Vx9K"]);
    assert_eq!(calls, [ChatCall::CheckPaperCopy]);
    let answer = ChatScript::opened().paper;
    let answer = PortAnswer::PaperChecked { op, answer };
    assert_eq!(told, [ShellEvent::Port(answer)]);
}

/// Two planted texts, as the passwords of a change.
fn passwords() -> ShellCarried {
    let planted = |text: &str| SecretText::from_field(text.to_owned());
    ShellCarried::Passwords(ChangeEntry {
        current: planted("the old one of a test"),
        new: planted("the new one of a test"),
    })
}

/// Performs `effect` with `carried` beside it: what the change of the password
/// was handed, the calls the port saw, and what the model was told.
fn carry_passwords(
    effect: ShellEffect,
    carried: ShellCarried,
) -> (Vec<[String; 2]>, Vec<ChatCall>, Vec<ShellEvent>) {
    let double = Rc::new(ChatDouble::opened());
    let seen = RefCell::new(Vec::new());
    let asked = Asked { effect, carried };
    block_on(run(scripted(&seen, vec![]), port(&double), nodes(), asked));
    (double.typed_passwords(), double.calls(), seen.into_inner())
}

#[test]
fn the_two_passwords_go_to_the_change_once_and_in_their_order() {
    let op = Op::new(3);
    let (typed, calls, told) = carry_passwords(ShellEffect::ChangePassword { op }, passwords());
    assert_eq!(typed, [["the old one of a test", "the new one of a test"]]);
    assert_eq!(calls, [ChatCall::ChangePassword]);
    let answer = ChatScript::opened().change;
    let answer = PortAnswer::PasswordAnswered { op, answer };
    assert_eq!(told, [ShellEvent::Port(answer)]);
}

#[test]
fn passwords_beside_another_effect_reach_no_port_and_a_change_without_them_is_not_confirmed() {
    let op = Op::new(3);
    for effect in [
        ShellEffect::CheckPaperCopy { op },
        ShellEffect::LoadDevices { op },
        ShellEffect::Lock,
    ] {
        let (typed, calls, told) = carry_passwords(effect.clone(), passwords());
        assert_eq!(typed, Vec::<[String; 2]>::new(), "{effect:?}");
        assert_eq!((calls, told), (vec![], vec![]), "{effect:?}");
    }
    let change = ShellEffect::ChangePassword { op };
    let (typed, calls, told) = carry_passwords(change.clone(), seed());
    assert_eq!(typed, Vec::<[String; 2]>::new());
    assert_eq!((calls, told), (vec![], vec![]));
    let (_, calls, told) = carry_passwords(change, ShellCarried::Nothing);
    assert_eq!(calls, []);
    let answer = Ok(PasswordChanged::NotConfirmed);
    let answer = PortAnswer::PasswordAnswered { op, answer };
    assert_eq!(told, [ShellEvent::Port(answer)]);
}

#[test]
fn a_secret_of_another_kind_reaches_no_port() {
    // A seed beside effects that take none: nothing is performed.
    for effect in [
        ShellEffect::LoadDevices { op: Op::new(3) },
        ShellEffect::Lock,
        ShellEffect::None,
    ] {
        let (typed, calls, told) = carry(effect.clone(), seed());
        assert_eq!(typed, Vec::<String>::new(), "{effect:?}");
        assert_eq!(calls, [], "{effect:?}");
        assert_eq!(told, [], "{effect:?}");
    }
    // A check with no seed asks no port, and is told as one that did not run.
    let op = Op::new(3);
    let (_, calls, told) = carry(ShellEffect::CheckPaperCopy { op }, ShellCarried::Nothing);
    assert_eq!(calls, []);
    let answer = Err(PaperFault::NotChecked);
    let answer = PortAnswer::PaperChecked { op, answer };
    assert_eq!(told, [ShellEvent::Port(answer)]);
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
                answer: Ok(added(5, "Ana").into()),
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
                answer: Ok(added(5, "Ana").into()),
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
            answer: Ok(sent_at(0, "hola")),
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
fn a_delivery_read_asks_the_port_once_and_hands_back_the_states() {
    use crate::port::chat::Delivery;
    use crate::port::doubles::chat::{row, told};
    let double = Rc::new(ChatDouble::opened());
    let states = vec![(row(3), told(1, Delivery::Sent))];
    double.rewrite(|script| script.delivery.clone_from(&states));
    let seen = RefCell::new(Vec::new());
    block_on(run(
        scripted(&seen, vec![]),
        port(&double),
        nodes(),
        ShellEffect::ReadDelivery {
            with: key(2),
            rows: vec![row(3), row(4)],
        },
    ));
    assert_eq!(
        double.calls(),
        [ChatCall::Delivery(key(2), vec![row(3), row(4)])]
    );
    assert_eq!(
        seen.into_inner(),
        [ShellEvent::Port(PortAnswer::DeliveryRead {
            with: key(2),
            rows: states,
        })]
    );
}

#[test]
fn a_delivery_event_reaches_the_model_through_the_pump() {
    use crate::port::chat::Delivery;
    use crate::port::doubles::chat::{row, told};
    let double = Rc::new(ChatDouble::opened());
    let event = ChatEvent::Delivery {
        with: key(2),
        row: row(3),
        told: told(1, Delivery::Sent),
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
                send_unanswered: false,
                removed: false,
                password: PasswordDoubt::Settled,
            })],
        ),
        port(&double),
        nodes(),
        ShellEffect::Lock,
    ));
    assert_eq!(double.calls(), [ChatCall::Lock]);
    assert_eq!(seen.into_inner(), [ShellEvent::Port(PortAnswer::Locked)]);
}

/// A node of the tests, as the account keeps it.
const KEPT: &str = "/ip4/127.0.0.1/tcp/1/p2p/kept-node-of-a-test";

/// The one answer the model saw after `effect` ran on `chat` and `backend`.
fn answer_of(
    chat: &Rc<ChatDouble>,
    backend: &Rc<ScriptedBackend>,
    effect: ShellEffect,
) -> PortAnswer {
    let seen = RefCell::new(Vec::new());
    let nodes = Rc::clone(backend) as Rc<dyn NodeBackend>;
    block_on(run(scripted(&seen, vec![]), port(chat), nodes, effect));
    let mut seen = seen.into_inner();
    let Some(ShellEvent::Port(answer)) = seen.pop() else {
        panic!("no answer of the port")
    };
    assert_eq!(seen, []);
    answer
}

#[test]
fn a_node_is_saved_in_the_settings_file_first_and_then_in_the_account() {
    let node = reached_node("other.example.org:2049");
    let op = Op::new(4);
    // The refusal of each of the two writes, and whether the account is asked.
    let rows = [
        (None, Ok(()), Ok(()), 1),
        (
            None,
            Err(NodeRefusal::NotSaved),
            Err(NodeRefusal::NotSaved),
            1,
        ),
        (
            Some(NodeRefusal::NotSaved),
            Ok(()),
            Err(NodeRefusal::NotSaved),
            0,
        ),
    ];
    for (file, account, said, asked) in rows {
        let chat = Rc::new(ChatDouble::opened());
        chat.rewrite(|script| script.keep_node = account);
        let backend = Rc::new(ScriptedBackend::all_good());
        backend.rewrite(|script| script.node_save = file);
        let answer = answer_of(
            &chat,
            &backend,
            ShellEffect::SaveNode {
                op,
                node: node.clone(),
            },
        );
        assert_eq!(
            answer,
            PortAnswer::NodeSaved {
                op,
                answer: said,
                listed: None
            }
        );
        assert_eq!(
            backend.calls(),
            [Call::SaveNode("other.example.org:2049".to_owned())]
        );
        assert_eq!(
            chat.calls(),
            vec![ChatCall::KeepNode(node.clone()); asked],
            "the account is written only after the file"
        );
    }
}

#[test]
fn a_node_is_reached_with_the_one_the_account_keeps_beside_it() {
    let chat = Rc::new(ChatDouble::opened());
    let backend = Rc::new(ScriptedBackend::all_good());
    let op = Op::new(5);
    let typed = || NodeEntry::typed("other.example.org:2049".to_owned());
    answer_of(
        &chat,
        &backend,
        ShellEffect::ProbeNode {
            op,
            node: saved_node(KEPT),
        },
    );
    for kept in [Some(saved_node(KEPT)), None] {
        answer_of(
            &chat,
            &backend,
            ShellEffect::ReachNode {
                op,
                entry: typed(),
                kept,
            },
        );
    }
    assert_eq!(
        backend.calls(),
        [
            Call::ReachNodeKeeping(KEPT.to_owned(), KEPT.to_owned()),
            Call::ReachNodeKeeping(typed().text().to_owned(), KEPT.to_owned()),
            Call::ReachNode(typed().text().to_owned()),
        ]
    );
    assert_eq!(chat.calls(), []);
}

#[test]
fn each_call_on_the_requests_goes_to_the_port_once_and_comes_back_with_its_operation() {
    use crate::port::chat::{AcceptFault, RequestDeleteFault};
    use crate::port::doubles::chat::{request, request_list};
    let line = request(11, Some("Marta"), 5);
    let (op, with, request) = (Op::new(6), key(11), line.key());
    let list = request_list(vec![line]);
    for (effect, call, answer) in [
        (
            ShellEffect::LoadRequests { op },
            ChatCall::Requests,
            PortAnswer::RequestsLoaded {
                op,
                answer: Ok(list.clone()),
            },
        ),
        (
            ShellEffect::AcceptRequest { op, request },
            ChatCall::AcceptRequest(request),
            PortAnswer::RequestAccepted {
                op,
                with,
                answer: Err(AcceptFault::Busy),
            },
        ),
        (
            ShellEffect::DeleteRequest { op, request },
            ChatCall::DeleteRequest(request),
            PortAnswer::RequestDeleted {
                op,
                with,
                answer: Err(RequestDeleteFault::Store),
            },
        ),
        (
            ShellEffect::DeleteAllRequests { op },
            ChatCall::DeleteAllRequests,
            PortAnswer::AllRequestsDeleted { op, answer: Ok(2) },
        ),
    ] {
        let double = Rc::new(ChatDouble::opened());
        double.rewrite(|script| {
            script.requests = Ok(list.clone());
            script.accept = Err(AcceptFault::Busy);
            script.delete_request = Err(RequestDeleteFault::Store);
            script.delete_requests = Ok(2);
        });
        let seen = RefCell::new(Vec::new());
        block_on(run(scripted(&seen, vec![]), port(&double), nodes(), effect));
        assert_eq!(double.calls(), [call]);
        assert_eq!(seen.into_inner(), [ShellEvent::Port(answer)]);
    }
}

#[test]
fn a_node_id_is_copied_and_its_answer_keeps_its_number() {
    let pasteboard = PasteboardDouble::default();
    let seen = RefCell::new(Vec::new());
    let id = NodeId::new("12D3KooWOfATest".to_owned());
    let double = Rc::new(ChatDouble::opened());
    let waits = copy_node_id(
        &pasteboard,
        Op::new(7),
        id.clone(),
        scripted(&seen, Vec::new()),
        port(&double),
        nodes(),
    );
    assert_eq!(pasteboard.copied(), [PublicCopy::NodeId(id)]);
    pasteboard.answer(Err(NotCopied));
    block_on(waits);
    assert_eq!(
        *seen.borrow(),
        [ShellEvent::Port(PortAnswer::NodeIdCopied {
            op: Op::new(7),
            answer: Err(NotCopied),
        })]
    );
    assert_eq!(double.calls(), []);
}

/// Applies `event` to `shell`, which must take it, and gives its effect.
#[track_caller]
fn moved(shell: &RefCell<Shell>, event: ShellEvent) -> ShellEffect {
    match shell.borrow_mut().apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(refusal) => panic!("refused: {refusal:?}"),
    }
}

/// The conversation with the contact of `key(1)` open, and over it the Nodes
/// page with the saved ID and the one that answered.
fn two_ids_over_a_conversation() -> RefCell<Shell> {
    let user = ShellEvent::User;
    let shell = RefCell::new(Shell::new());
    let mut report = ChatScript::opened().start.expect("an account that opens");
    report.contacts.rows = vec![contact(1, "Ada")];
    moved(&shell, ShellEvent::Port(PortAnswer::Started(Ok(report))));
    moved(&shell, user(UserEvent::ChatPressed(key(1))));
    moved(&shell, page_of_ada());
    moved(&shell, user(UserEvent::SettingsPressed));
    let read = moved(&shell, user(UserEvent::SettingsPagePressed(Page::Nodes)));
    let ShellEffect::ReadNode { op } = read else {
        panic!("{read:?}");
    };
    let answer = Ok(Some(saved_node(KEPT)));
    let ask = moved(
        &shell,
        ShellEvent::Port(PortAnswer::NodeRead {
            op,
            answer,
            listed: None,
        }),
    );
    let ShellEffect::ProbeNode { op, .. } = ask else {
        panic!("{ask:?}");
    };
    let other = different_node(PLANTED_NODE_ID, "12D3KooWOtherNodeOfATest");
    let answer = Err(NodeRefusal::DifferentNode(other));
    moved(
        &shell,
        ShellEvent::Port(PortAnswer::NodeProbed { op, answer }),
    );
    shell
}

/// The answer of a read of the newest messages with the contact of `key(1)`.
fn page_of_ada() -> ShellEvent {
    ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(crate::port::doubles::chat::slice(Vec::new())),
    })
}

#[test]
fn a_read_of_the_chats_that_the_answer_of_a_copy_starts_is_performed() {
    let shell = two_ids_over_a_conversation();
    let press = UserEvent::NodeCopyPressed(NodeBox::Saved);
    let effect = moved(&shell, ShellEvent::User(press));
    let ShellEffect::CopyNodeId { op, id } = effect else {
        panic!("{effect:?}");
    };
    let pasteboard = PasteboardDouble::default();
    let double = Rc::new(ChatDouble::opened());
    let waits = copy_node_id(
        &pasteboard,
        op,
        id,
        |event| shell.borrow_mut().apply(event),
        port(&double),
        nodes(),
    );
    // A message comes while the write runs. Its page is read, not yet answered,
    // so the read of the chats is still due when the write ends.
    let received = ShellEvent::Runtime(ChatEvent::Received { from: key(1) });
    let effect = moved(&shell, received);
    assert!(matches!(effect, ShellEffect::LoadPage { .. }), "{effect:?}");
    assert!(shell.borrow().chats.due && !shell.borrow().chats.loading);
    pasteboard.answer(Ok(()));
    block_on(waits);
    assert!(matches!(double.calls()[..], [ChatCall::Chats(None, _)]));
    // The answer of the read came back, so a later one can start.
    let chats = shell.borrow().chats.clone();
    assert!(!chats.due && !chats.loading, "{chats:?}");
}

#[test]
fn a_switch_before_the_removal_writes_the_new_node() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let chat = Rc::new(ChatDouble::opened());
    let (gone, now) = (
        saved_node("gone.example.org:2049"),
        saved_node("now.example.org:2049"),
    );
    // The page drew another node of the account than the one it keeps now.
    chat.rewrite(|script| script.kept_node = Ok(Some(now.clone())));
    backend.rewrite(|script| script.listed = Some(vec![gone.clone(), now.clone()]));
    let op = Op::new(8);

    let answer = answer_of(
        &chat,
        &backend,
        ShellEffect::RemoveNode {
            op,
            node: gone.clone(),
        },
    );

    assert_eq!(
        answer,
        PortAnswer::NodeRemoved {
            op,
            answer: Ok(()),
            listed: Some(vec![now.clone()]),
        }
    );
    assert_eq!(chat.calls(), [ChatCall::KeptNode]);
    assert_eq!(
        backend.calls(),
        [Call::RemoveNode(
            gone.address().text().to_owned(),
            now.address().text().to_owned()
        )]
    );
}

#[test]
fn with_no_node_of_the_account_the_settings_file_is_not_asked_for_a_removal() {
    for kept in [Ok(None), Err(NodeRefusal::Malformed)] {
        let backend = Rc::new(ScriptedBackend::all_good());
        let chat = Rc::new(ChatDouble::opened());
        chat.rewrite(|script| script.kept_node = kept);
        let op = Op::new(9);
        let node = saved_node("old.example.org:2049");

        let answer = answer_of(&chat, &backend, ShellEffect::RemoveNode { op, node });

        assert_eq!(
            answer,
            PortAnswer::NodeRemoved {
                op,
                answer: Err(NotRemoved::Refused),
                listed: None,
            }
        );
        assert_eq!(backend.calls(), []);
    }
}
