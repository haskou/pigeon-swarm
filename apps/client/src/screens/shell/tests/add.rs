// SPDX-License-Identifier: AGPL-3.0-only
//! The add flow in a page: each way to its end through real submits, what
//! each state draws, every refusal with its own words, and the own card.

use std::collections::BTreeSet;
use std::rc::Rc;

use dioxus::html::SerializedClipboardData;
use dioxus::prelude::*;

use super::variants::NUMBER_FAULTS;
use super::{Run, changed, notice_said, open, open_with_two, say, sheet};
use crate::components::icon::IconName;
use crate::components::qr::path_data;
use crate::model::shell::strings::{self, add as text_strings};
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Check, Number, Op, OwnCard, PortAnswer, Qr, Shell, ShellEvent,
    UserEvent, Way,
};
use crate::port::chat::{
    AddAnswer, AddFault, Added, CardFault, CardText, ChatBackend, ContactName, FindFault,
    NodesChange, NumberFault, PasteFault, PastedCard, RequestLine, RequestTrust, SearchText, Trust,
    TypedNumber,
};
use crate::port::doubles::chat::{
    ChatCall, ChatDouble, ChatScript, added, by_username, card_found, found, key, number, request,
    request_list,
};
use crate::port::first_run::Tier;
use crate::screens::shell::card_column::{CARD_TEXT, CopyKeys};
use crate::screens::shell::handlers::{FieldForm, ShellControl, found_form};
use crate::screens::shell::{ChatHandle, OffsetHandle, ShellView};
use crate::test_probes::{
    Page, assert_only_user_colours, assert_takes_nothing_from_outside, classes_of, english,
    escaped, has_rule_for, marked_parts, spanish,
};
use crate::text::arguments::Counted;
use crate::text::requests::accept;
use crate::text::shell::{add as text, trust};
use crate::text::{Key, Language, NoArgs};

/// A warn chip with the alert icon of the design and `label`.
fn warn_chip(label: &str) -> String {
    format!(
        "<span class=\"chip warn\"><svg class=\"icon icon-13\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\"></path></svg>{label}</span>",
        IconName::Alert.path()
    )
}

/// The line that draws the account number `number`.
fn number_line(number: &str) -> String {
    format!(
        "<span class=\"account-line\" aria-hidden=\"true\">Account <span class=\"request-number\">{number}</span></span>"
    )
}

/// The open shell with the add flow at `phase` on `way`, and the card shown.
pub(super) fn flow(way: Way, phase: AddPhase) -> Shell {
    changed(open(), |shell| {
        shell.add = Some(AddFlow::at(way, phase));
        shell.card = OwnCard::Shown {
            text: CardText::new("02ab".to_owned()),
            qr: Qr::of("02ab"),
            copied: false,
        };
    })
}

pub(super) fn typed(text: &str) -> SearchText {
    SearchText::new(text.to_owned())
}

/// Submits the field form `form` with `text`.
fn send(run: &mut Run, form: FieldForm, text: &str) -> bool {
    run.page.submit(form.form(), &[(form.field(), text)])
}

/// The shell over the double, with the add flow open.
fn opened_flow() -> Run {
    let mut run = Run::with(open(), super::held(), Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::AddContact));
    run
}

#[test]
fn the_flow_opens_on_the_search_with_the_own_card_beside_it() {
    let run = opened_flow();
    let html = run.html();
    assert!(html.contains("role=\"dialog\""), "{html}");
    assert!(html.contains(&say(text::TITLE)), "{html}");
    assert!(html.contains("<form id=\"shell-search\""), "{html}");
    assert!(
        html.contains("aria-pressed=\"true\">Username</button>"),
        "{html}"
    );
    assert!(
        html.contains("<div id=\"shell-card-text\" class=\"card-text\" tabindex=\"0\" aria-label=\"Your contact card\">02ab</div>"),
        "{html}"
    );
    assert!(html.contains(&say(text::COPY_HINT)), "{html}");
    assert!(html.contains("<svg class=\"qr-tile\" "), "{html}");
    let marked = marked_parts(&html);
    assert!(marked.contains(&say(strings::SCAN.what)), "{html}");
    // The one field takes a full username too: nothing of the search is
    // marked as not built.
    assert!(
        marked.iter().all(|part| !part.contains("username")),
        "{marked:?}"
    );
}

/// The question before the add, by a search and by a card.
fn questions() -> [Shell; 2] {
    let chosen = AddPhase::Chosen {
        typed: typed("ana"),
        found: vec![found(5, "ana")],
        chosen: found(5, "ana"),
        step: AddStep::Preview,
    };
    let read = AddPhase::CardRead {
        card: card_found(7),
        step: AddStep::Preview,
    };
    [flow(Way::Username, chosen), flow(Way::Card, read)]
}

#[test]
fn the_own_card_is_beside_the_search_and_not_beside_the_question() {
    let html = |shell| Run::at(shell).html();
    let results = AddPhase::Results {
        typed: typed("ana"),
        found: vec![found(5, "ana")],
    };
    for (way, phase) in [
        (Way::Username, AddPhase::Idle),
        (Way::Username, results),
        (Way::Card, AddPhase::Idle),
    ] {
        let html = html(flow(way, phase));
        assert!(html.contains("class=\"card-column\""), "{html}");
    }
    for shell in questions() {
        let html = html(shell);
        assert!(html.contains(&say(text::ADD_CARD)), "{html}");
        assert!(!html.contains("card-column"), "{html}");
        assert!(!html.contains(CARD_TEXT), "{html}");
    }
}

/// The title takes the focus when a control went away, and nothing did.
#[test]
fn a_card_that_fails_behind_the_question_takes_no_focus() {
    for mut shell in questions() {
        shell.card = OwnCard::Loading;
        let mut run = Run::at(shell);
        let before = run.html();
        let failed = PortAnswer::CardLoaded(Err(CardFault::Refused));
        run.apply(ShellEvent::Port(failed));
        assert_eq!(run.html(), before);
    }
}

/// The page of the add flow in `language` on a system with the copy keys `keys`.
fn flow_on(keys: CopyKeys, language: Language) -> String {
    drawn_on(keys, language, flow(Way::Username, AddPhase::Idle))
}

/// The page of `start` in `language` on a system with the copy keys `keys`.
fn drawn_on(keys: CopyKeys, language: Language, start: Shell) -> String {
    let mut page = Page::open_in(crate::test_probes::catalogue().0, language, move || {
        let port: Rc<dyn ChatBackend> = Rc::new(ChatDouble::new(super::held()));
        use_context_provider(|| ChatHandle(port));
        use_context_provider(OffsetHandle::utc);
        use_context_provider(|| keys);
        let shell = use_signal(|| start.clone());
        rsx! {
            ShellView { shell, tier: Some(Tier::SystemLogin) }
        }
    });
    page.redraw();
    page.html()
}

#[test]
fn the_hint_under_the_card_names_the_copy_keys_of_the_system() {
    let (linux, mac) = (CopyKeys::of_system("linux"), CopyKeys::of_system("macos"));
    let rows = [
        (
            Language::ENGLISH,
            linux,
            "Click the card to select it, then press Ctrl+C. Send it to the person you want to talk to.",
        ),
        (
            Language::ENGLISH,
            mac,
            "Click the card to select it, then press Command+C. Send it to the person you want to talk to.",
        ),
        (
            Language::SPANISH,
            linux,
            "Haz clic en la tarjeta para seleccionarla y pulsa Ctrl+C. Envíasela a la persona con la que quieres hablar.",
        ),
        (
            Language::SPANISH,
            mac,
            "Haz clic en la tarjeta para seleccionarla y pulsa Comando+C. Envíasela a la persona con la que quieres hablar.",
        ),
    ];
    for (language, keys, hint) in rows {
        let html = flow_on(keys, language);
        assert!(
            html.contains(&format!("<p class=\"card-hint\">{hint}</p>")),
            "{keys:?}: {html}"
        );
    }
}

#[test]
fn the_username_way_searches_shows_who_it_is_and_adds_only_on_add() {
    let mut run = opened_flow();
    assert!(send(&mut run, FieldForm::Search, "  ana "));
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::OwnCard,
            ChatCall::Search(typed("  ana "))
        ]
    );
    let html = run.html();
    assert!(
        html.contains(
            "<p class=\"add-count\">1 account found with this username in the Public network."
        ),
        "{html}"
    );
    assert!(
        html.contains("<span class=\"found-name\"><bdi>ana</bdi></span>"),
        "{html}"
    );
    assert!(html.contains(&number_line("0505 0505 0505 0505")), "{html}");
    assert!(html.contains(&say(text::NOT_UNIQUE_TITLE)), "{html}");
    assert!(run.page.submit(&found_form(0), &[]));
    assert_eq!(run.chat.calls().len(), 3, "choosing stores nothing");
    let html = run.html();
    assert!(
        html.contains("<h3 class=\"who-name\"><bdi>ana</bdi></h3>"),
        "{html}"
    );
    assert!(html.contains(">Add this contact</button>"), "{html}");
    assert!(run.press(ShellControl::AddConfirm));
    let calls = run.chat.calls();
    assert_eq!(calls[3], ChatCall::AddFound(key(5)));
    assert!(matches!(calls[4], ChatCall::Contacts(None, _)), "{calls:?}");
    let html = run.html();
    assert!(
        html.contains("Your safety number with this person"),
        "{html}"
    );
    for group in number().groups() {
        assert!(
            html.contains(&format!("<span class=\"safety-group\">{group}</span>")),
            "{html}"
        );
    }
    assert!(html.contains(&warn_chip("Not verified")), "{html}");
    assert!(html.contains(">Compare number</button>"), "{html}");
    assert!(
        run.page
            .shows_id(ShellControl::SendMessage.form().unwrap_or_default()),
        "{html}"
    );
}

/// A full username, as a person pastes it.
const FULL_USERNAME: &str = " ana#K7Q2-M9XD-3F6T-HW48\n";

#[test]
fn the_search_field_takes_a_full_username_as_typed_and_adds_its_holder_as_any_result() {
    let mut run = opened_flow();
    run.chat.rewrite(|script| {
        script.add = Ok(Added {
            username: Some(ContactName::chosen("ana".to_owned())),
            ..added(5, "ana")
        }
        .into());
    });
    assert!(send(&mut run, FieldForm::Search, FULL_USERNAME));
    assert_eq!(
        run.chat.calls().last(),
        Some(&ChatCall::Search(typed(FULL_USERNAME)))
    );
    let html = run.html();
    assert!(
        html.contains("1 account found with this username in the Public network."),
        "{html}"
    );
    assert!(
        html.contains("Anyone can use this name. Ask the person, on a call you trust,"),
        "{html}"
    );
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(run.press(ShellControl::AddConfirm));
    assert!(run.chat.calls().contains(&ChatCall::AddFound(key(5))));
    let html = run.html();
    assert!(
        html.contains("<p class=\"who-username\"><bdi>ana</bdi></p>"),
        "{html}"
    );
    assert!(html.contains(&warn_chip("Not verified")), "{html}");
}

#[test]
fn a_full_username_nobody_holds_says_that_no_one_has_it() {
    let mut run = opened_flow();
    run.chat.rewrite(|script| script.search = Ok(Vec::new()));
    assert!(send(&mut run, FieldForm::Search, FULL_USERNAME));
    let html = run.html();
    assert!(html.contains(&say(text::NOT_FOUND)), "{html}");
    assert!(html.contains("class=\"field error\""), "{html}");
}

#[test]
fn the_own_full_username_finds_the_own_account_and_the_add_says_so() {
    let mut run = opened_flow();
    run.chat
        .rewrite(|script| script.add = Err(AddFault::OwnAccount));
    assert!(send(&mut run, FieldForm::Search, FULL_USERNAME));
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(run.press(ShellControl::AddConfirm));
    let html = run.html();
    let (title, words) = notice_said(text_strings::add_fault(AddFault::OwnAccount));
    assert!(html.contains(&escaped(&title)), "{html}");
    assert!(html.contains(&escaped(&words)), "{html}");
}

#[test]
fn a_person_who_is_a_verified_contact_already_is_shown_as_verified_after_the_add() {
    let mut held = added(5, "Ana");
    held.contact.trust = Trust::Verified;
    let mut run = opened_flow();
    run.chat.rewrite(|script| script.add = Ok(held.into()));
    assert!(send(&mut run, FieldForm::Search, FULL_USERNAME));
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(run.press(ShellControl::AddConfirm));
    let html = run.html();
    assert!(
        html.contains("<span class=\"chip ok\">Verified</span>"),
        "{html}"
    );
}

#[test]
fn a_pasted_card_reaches_the_port_byte_for_byte_and_is_in_no_print() {
    // The paste itself is the webview's: the page hears the submit only, and
    // hands on what the field holds.
    let card = "PIGEON://CARD/080G2081040G";
    for pasted in [
        card.to_owned(),
        format!(" \t{card} \r\n"),
        "PIGEON://CARD/080G\r\n2081\n\n 040G".to_owned(),
        format!("\u{feff}{card}\u{a0}\u{2028}"),
        format!("pigeon://card/080g\0{card}{card}"),
    ] {
        let mut run = opened_flow();
        assert!(run.press(ShellControl::WayCard));
        assert!(send(&mut run, FieldForm::Paste, &pasted));
        let calls = run.chat.calls();
        let Some(ChatCall::ReadCard(reached)) = calls.last() else {
            panic!("the last call is no read of a card: {calls:?}");
        };
        assert_eq!(reached.as_text().as_bytes(), pasted.as_bytes());
        let event = UserEvent::CardSubmitted(reached.clone());
        for printed in [
            format!("{calls:?}"),
            format!("{event:#?}"),
            format!("{:#?}", run.model()),
            run.html(),
        ] {
            let printed = printed.to_lowercase();
            for part in ["pigeon://", "080g", "040g"] {
                assert!(!printed.contains(part), "{part}: {printed}");
            }
        }
    }
}

#[test]
fn the_card_way_reads_the_card_shows_its_account_and_adds_only_on_add() {
    let mut run = opened_flow();
    run.chat
        .rewrite(|script| script.add = Ok(added(7, "Cy").into()));
    assert!(run.press(ShellControl::WayCard));
    assert!(
        run.html().contains("<form id=\"shell-paste\""),
        "{}",
        run.html()
    );
    assert!(send(&mut run, FieldForm::Paste, "02ab\n"));
    assert_eq!(
        run.chat.calls().last(),
        Some(&ChatCall::ReadCard(PastedCard::new("02ab\n".to_owned())))
    );
    let html = run.html();
    assert!(html.contains(&say(text::CARD_FOR)), "{html}");
    assert!(html.contains(&number_line("0707 0707 0707 0707")), "{html}");
    assert!(html.contains(">Add this contact</button>"), "{html}");
    let before = run.chat.calls().len();
    assert!(run.press(ShellControl::AddConfirm));
    assert_eq!(run.chat.calls()[before], ChatCall::AddCard(key(7)));
    assert!(
        run.html()
            .contains("<h3 class=\"who-name\"><bdi>Cy</bdi></h3>")
    );
}

/// The notice about the nodes of a card, title and text, in each language.
const CARD_NODES: [(Language, &str, &str); 2] = [
    (
        Language::ENGLISH,
        "The nodes of this card can see that you connect.",
        "If you add this contact, Pigeon Swarm connects now to one or more of these nodes. Later \
         it connects to them, or to the node that this person uses, each time it has to reach \
         this person, also by itself while a message waits. The owners of the nodes can see when \
         and from which internet address you connect, and which account you ask for. They cannot \
         read your messages. The card does not prove who made it.",
    ),
    (
        Language::SPANISH,
        "Los nodos de esta tarjeta pueden ver que te conectas.",
        "Si añades este contacto, Pigeon Swarm se conecta ahora a uno o varios de estos nodos. \
         Después se conecta a ellos, o al nodo que usa esta persona, cada vez que tiene que \
         llegar a esta persona, también por su cuenta mientras un mensaje espera. Los \
         propietarios de los nodos pueden ver cuándo y desde qué dirección de internet te \
         conectas, y por qué cuenta preguntas. No pueden leer tus mensajes. La tarjeta no \
         demuestra quién la hizo.",
    ),
];

/// The line about the node of a person that no card named, in each language.
pub(super) const PERSON_NODE: [(Language, &str); 2] = [
    (
        Language::ENGLISH,
        "Your messages can go to the node that this person uses. Its owner can see when and from \
         which internet address you connect. They cannot read your messages.",
    ),
    (
        Language::SPANISH,
        "Tus mensajes pueden ir al nodo que usa esta persona. Su propietario puede ver cuándo y \
         desde qué dirección de internet te conectas. No puede leer tus mensajes.",
    ),
];

/// What describes the open dialog of `html` after the box of the person: the
/// markup of the note about the nodes, up to the foot of the dialog.
#[track_caller]
pub(super) fn nodes_note(html: &str) -> &str {
    assert!(
        html.contains("aria-describedby=\"dialog-who dialog-nodes\""),
        "{html}"
    );
    assert_eq!(html.matches("id=\"dialog-nodes\"").count(), 1, "{html}");
    let who = html.find("id=\"dialog-who\"").expect("the person");
    let note = html.find("id=\"dialog-nodes\"").expect("the note");
    assert!(who < note, "{html}");
    html[note..].split("<footer").next().expect("the foot")
}

/// The steps of a question that draws "Add": before the press, while the add
/// runs, and after a refusal that can be tried again.
fn steps_that_add() -> [AddStep; 3] {
    [
        AddStep::Preview,
        AddStep::Adding(Op::new(0)),
        AddStep::Refused(AddFault::Unreachable),
    ]
}

#[test]
fn the_question_about_a_card_says_what_its_nodes_see_wherever_it_offers_the_add() {
    for (language, title, text) in CARD_NODES {
        for step in steps_that_add() {
            let phase = AddPhase::CardRead {
                card: card_found(7),
                step: step.clone(),
            };
            let html = Run::speaking(flow(Way::Card, phase), language).html();
            let note = nodes_note(&html);
            assert!(note.contains(&format!(">{title}</p>")), "{step:?}: {html}");
            assert!(note.contains(text), "{step:?}: {html}");
        }
    }
    // Where the same add is not offered, nothing speaks of it.
    let refused = AddPhase::CardRead {
        card: card_found(7),
        step: AddStep::Refused(AddFault::KeysToCompare),
    };
    let html = Run::at(flow(Way::Card, refused)).html();
    assert!(!html.contains("dialog-nodes"), "{html}");
}

#[test]
fn the_question_about_a_found_account_says_what_the_owner_of_its_node_sees() {
    for (language, line) in PERSON_NODE {
        for step in steps_that_add() {
            let phase = AddPhase::Chosen {
                typed: typed("ana"),
                found: vec![found(5, "ana")],
                chosen: found(5, "ana"),
                step: step.clone(),
            };
            let html = Run::speaking(flow(Way::Username, phase), language).html();
            assert!(nodes_note(&html).contains(line), "{step:?}: {html}");
        }
    }
}

#[test]
fn a_card_is_read_told_and_left_without_an_add_and_the_press_makes_one() {
    let mut run = opened_flow();
    assert!(run.press(ShellControl::WayCard));
    let before = run.chat.calls().len();
    assert!(send(&mut run, FieldForm::Paste, "02ab\n"));
    assert!(says(&run, text::CARD_NODES_TEXT), "{}", run.html());
    assert!(run.press(ShellControl::Back));
    assert!(!run.html().contains("dialog-nodes"), "{}", run.html());
    // The read is a call of this device alone: the text goes to the library.
    let read = ChatCall::ReadCard(PastedCard::new("02ab\n".to_owned()));
    let left = run.chat.calls().split_off(before);
    assert_eq!(left, [read]);
    // The press of "Add this contact" is the first call that asks a node.
    assert!(send(&mut run, FieldForm::Paste, "02ab\n"));
    let told = run.chat.calls().len();
    assert_eq!(adds(&run), 0);
    assert!(run.press(ShellControl::AddConfirm));
    assert_eq!(run.chat.calls()[told], ChatCall::AddCard(key(7)));
}

#[test]
fn a_contact_kept_after_a_store_error_ends_the_flow_in_its_chat_both_ways() {
    for way in [Way::Username, Way::Card] {
        let mut run = opened_flow();
        run.chat
            .rewrite(|script| script.add = Ok(AddAnswer::Kept(by_username(7, "Cy"))));
        if way == Way::Username {
            assert!(send(&mut run, FieldForm::Search, "ana"));
            assert!(run.page.submit(&found_form(0), &[]));
        } else {
            assert!(run.press(ShellControl::WayCard));
            assert!(send(&mut run, FieldForm::Paste, "02ab\n"));
        }
        assert!(run.press(ShellControl::AddConfirm));
        let html = run.html();
        assert!(!html.contains("role=\"dialog\""), "{way:?}: {html}");
        assert!(html.contains("<bdi>Cy</bdi></h2>"), "{way:?}: {html}");
        assert!(
            run.page.shows_id(FieldForm::Message(key(7)).form()),
            "{way:?}: {html}"
        );
    }
}

#[test]
fn back_and_close_leave_without_a_call() {
    let mut run = opened_flow();
    assert!(send(&mut run, FieldForm::Search, "ana"));
    assert!(run.page.submit(&found_form(0), &[]));
    let calls = run.chat.calls();
    assert!(run.press(ShellControl::Back));
    assert!(run.html().contains("class=\"found-row\""), "{}", run.html());
    assert!(run.press(ShellControl::CloseAdd));
    assert_eq!(run.model().add, None);
    assert!(!run.html().contains("role=\"dialog\""));
    assert_eq!(run.chat.calls(), calls);
}

#[test]
fn every_refused_search_has_its_own_words() {
    for fault in [
        FindFault::Format,
        FindFault::Suffix,
        FindFault::NotComplete,
        FindFault::Unreachable,
        FindFault::Refused,
        FindFault::Closed,
        FindFault::Unclassified,
    ] {
        let phase = AddPhase::FindRefused {
            typed: typed("ana"),
            fault,
        };
        let html = Run::at(flow(Way::Username, phase)).html();
        match text_strings::find_fault(fault) {
            text_strings::FindPlaced::Help(help) => {
                assert!(html.contains(&say(help)), "{fault:?}: {html}");
                assert!(html.contains("class=\"field error\""), "{fault:?}");
            }
            text_strings::FindPlaced::Note(notice) => {
                let (title, text) = notice_said(notice);
                assert!(html.contains(&escaped(&title)), "{fault:?}: {html}");
                assert!(html.contains(&escaped(&text)), "{fault:?}: {html}");
            }
        }
    }
    let html = Run::at(flow(Way::Username, AddPhase::NotFound(typed("zed")))).html();
    assert!(html.contains(&say(text::NOT_FOUND)), "{html}");
}

#[test]
fn a_wrong_part_after_the_sign_is_explained_and_a_wrong_name_keeps_its_help() {
    let suffix = "The part after the # is not written correctly. It looks like K7Q2-M9XD-3F6T-HW48, never has I, L, O or U, and has no second #. Check it, or ask for it again.";
    let name = "This is not a username. Lowercase letters, numbers, dot and underscore.";
    for (text, fault, shown, absent) in [
        ("ana#abcd", FindFault::Suffix, suffix, name),
        ("ana#K7Q2#M9XD", FindFault::Suffix, suffix, name),
        ("Not A Name", FindFault::Format, name, suffix),
    ] {
        let mut run = opened_flow();
        run.chat.rewrite(|script| script.search = Err(fault));
        assert!(send(&mut run, FieldForm::Search, text));
        let html = run.html();
        let help = format!(
            "<p class=\"field-help\" id=\"help-{}\">{shown}</p>",
            FieldForm::Search.field()
        );
        assert!(html.contains(&help), "{text}: {html}");
        assert!(html.contains("class=\"field error\""), "{text}: {html}");
        assert!(!html.contains(absent), "{text}: {html}");
    }
}

#[test]
fn every_refused_card_has_its_own_words() {
    for fault in [
        PasteFault::NotACard,
        PasteFault::TooLarge,
        PasteFault::Truncated,
        PasteFault::UnknownVersion,
        PasteFault::InvalidCount,
        PasteFault::Unusable,
        PasteFault::TrailingBytes,
        PasteFault::Closed,
    ] {
        let html = Run::at(flow(Way::Card, AddPhase::PasteRefused(fault))).html();
        let words = say(text_strings::paste_fault(fault));
        assert!(html.contains(&escaped(&words)), "{fault:?}: {html}");
        assert!(html.contains(&say(text::PASTE_WHOLE)), "{fault:?}");
    }
}

#[test]
fn every_refused_add_has_its_own_words_and_add_stays_offered_while_it_can_work() {
    for fault in [
        AddFault::RecordsDidNotCheck,
        AddFault::OwnAccount,
        AddFault::Gone,
        AddFault::AddressNotPublic,
        AddFault::Unreachable,
        AddFault::Refused,
        AddFault::DeviceRemoved,
        AddFault::Store,
        AddFault::NotKnown,
        AddFault::RequestUnreadable,
        AddFault::KeysChanged,
        AddFault::KeysToCompare,
        AddFault::HistoryFull,
        AddFault::Closed,
        AddFault::Unclassified,
    ] {
        let phase = AddPhase::CardRead {
            card: card_found(7),
            step: AddStep::Refused(fault),
        };
        let html = Run::at(flow(Way::Card, phase)).html();
        let notice = text_strings::add_fault(fault);
        assert!(
            html.contains(&escaped(&say(notice.title))),
            "{fault:?}: {html}"
        );
        assert!(
            html.contains(&escaped(&say(notice.text))),
            "{fault:?}: {html}"
        );
        // The same add of a person whose keys changed would be refused again.
        assert_eq!(
            html.contains(">Add this contact</button>"),
            !matches!(fault, AddFault::KeysChanged | AddFault::KeysToCompare),
            "{fault:?}"
        );
    }
}

#[test]
fn the_added_card_tells_the_messages_that_the_add_deleted() {
    let told = |count| {
        let words = english().words(accept::ACCEPTED_REMOVED, &Counted { count });
        escaped(&words.to_string())
    };
    for removed in [0, 1, 2] {
        let phase = AddPhase::Added {
            added: Added {
                removed,
                ..added(6, "Ana")
            },
            check: Check::Idle,
        };
        let html = Run::at(flow(Way::Username, phase)).html();
        let shown = [1, 2].map(|count| html.contains(&told(count)));
        assert_eq!(shown, [removed == 1, removed == 2], "{removed}: {html}");
        // It is a note of the card, beside the contact it is about.
        assert_eq!(
            html.contains("class=\"note info\""),
            removed > 0,
            "{removed}: {html}"
        );
    }
}

#[test]
fn an_add_that_changed_the_nodes_of_a_contact_says_who_is_asked_now_and_a_first_add_does_not() {
    const CARD: [&str; 2] = [
        "Pigeon Swarm now looks for this person through the nodes of the card you just added.",
        "Pigeon Swarm busca ahora a esta persona a través de los nodos de la tarjeta que acabas de añadir.",
    ];
    const OWN: [&str; 2] = [
        "Pigeon Swarm now looks for this person through your node, not through the nodes of the earlier card.",
        "Pigeon Swarm busca ahora a esta persona a través de tu nodo, no a través de los nodos de la tarjeta anterior.",
    ];
    for (way, nodes_changed, said) in [
        (Way::Card, NodesChange::None, None),
        (Way::Username, NodesChange::None, None),
        (Way::Card, NodesChange::Card, Some(CARD)),
        (Way::Username, NodesChange::OwnNode, Some(OWN)),
    ] {
        let phase = AddPhase::Added {
            added: Added {
                nodes_changed,
                ..added(6, "Ana")
            },
            check: Check::Idle,
        };
        let shell = flow(way, phase);
        let english = Run::at(shell.clone()).html();
        let spanish = drawn_on(CopyKeys::of_system("linux"), Language::SPANISH, shell);
        for (language, html) in [&english, &spanish].into_iter().enumerate() {
            for lines in [CARD, OWN] {
                let shown = html.matches(lines[language]).count();
                assert_eq!(shown, usize::from(said == Some(lines)), "{html}");
            }
            assert_eq!(html.contains("class=\"note info\""), said.is_some());
        }
        // The line takes nothing away from the words that nothing was compared.
        assert!(english.contains("Not verified"), "{english}");
    }
}

/// The tag of the button in `html` that says `label` and has `aria-pressed`: one
/// of the two ways.
#[track_caller]
fn way_tag<'a>(html: &'a str, label: &str) -> &'a str {
    let end = html
        .match_indices(&format!(">{label}</button>"))
        .find_map(|(end, _)| {
            let start = html[..end].rfind("<button")?;
            html[start..end]
                .contains("aria-pressed")
                .then_some((start, end))
        });
    let (start, end) = end.unwrap_or_else(|| panic!("no way {label}: {html}"));
    &html[start..end]
}

#[test]
fn the_two_ways_are_not_available_while_a_search_or_the_reading_of_a_card_runs() {
    let searched = PortAnswer::Searched {
        op: Op::new(0),
        answer: Ok(Vec::new()),
    };
    let read = PortAnswer::CardRead {
        op: Op::new(0),
        answer: Err(PasteFault::NotACard),
    };
    let searching = AddPhase::Searching(typed("ana"), Op::new(0));
    let reading = AddPhase::Reading(Op::new(0));
    for (way, phase, other, answer, runs) in [
        (
            Way::Username,
            searching,
            ShellControl::WayCard,
            searched,
            text::SEARCHING,
        ),
        (
            Way::Card,
            reading,
            ShellControl::WayUsername,
            read,
            text::READ_CARD,
        ),
    ] {
        let mut run = Run::at(flow(way, phase));
        let html = run.html();
        for label in [text::WAY_USERNAME, text::WAY_CARD] {
            let tag = way_tag(&html, &say(label));
            assert!(tag.contains("aria-disabled=\"true\""), "{tag}");
            // It keeps its place in the tab order and the focus, and belongs to
            // no form, so a press on it does nothing.
            assert!(!tag.contains(" disabled="), "{tag}");
            assert!(tag.contains("type=\"button\""), "{tag}");
            assert!(!tag.contains(" form="), "{tag}");
            // The words of the step that runs say why.
            assert!(
                tag.contains("aria-describedby=\"add-step\""),
                "{way:?} {tag}"
            );
        }
        let step = html.split("id=\"add-step\"").nth(1).expect("the step");
        let step = step.split("</button>").next().expect("its button");
        assert!(step.ends_with(&say(runs)), "{step}");
        // The model refuses a press too, and the step runs on.
        let before = run.model();
        run.press(other);
        assert_eq!(run.model(), before);

        run.apply(ShellEvent::Port(answer));
        let html = run.html();
        for label in [text::WAY_USERNAME, text::WAY_CARD] {
            let tag = way_tag(&html, &say(label));
            assert!(!tag.contains("aria-disabled"), "{tag}");
            assert!(!tag.contains("aria-describedby"), "{tag}");
            assert!(tag.contains("type=\"submit\""), "{tag}");
            assert!(tag.contains(" form=\"shell-way-"), "{tag}");
        }
        assert!(run.press(other));
        let flow = run.model().add.expect("the flow is open");
        assert_ne!(flow.way, way);
    }
}

#[test]
fn a_running_call_shows_busy_buttons() {
    let html = Run::at(flow(
        Way::Username,
        AddPhase::Searching(typed("ana"), Op::new(0)),
    ))
    .html();
    assert!(html.contains("disabled=true>Searching…</button>"), "{html}");
    let phase = AddPhase::Chosen {
        typed: typed("ana"),
        found: vec![found(5, "ana")],
        chosen: found(5, "ana"),
        step: AddStep::Adding(Op::new(0)),
    };
    let html = Run::at(flow(Way::Username, phase)).html();
    assert!(
        html.contains("disabled=true>Add this contact</button>"),
        "{html}"
    );
}

#[test]
fn a_copy_of_the_card_says_copied_and_is_never_stopped() {
    let mut run = opened_flow();
    let stopped = run
        .page
        .send_to(CARD_TEXT, "copy", SerializedClipboardData {});
    assert!(!stopped, "the copy is the webview's");
    assert!(run.html().contains(&say(text::COPIED)), "{}", run.html());
}

/// The add flow of an account whose card is `text`.
fn flow_with_card(text: &str) -> Run {
    let script = ChatScript {
        card: Ok(CardText::new(text.to_owned())),
        ..super::held()
    };
    let mut run = Run::with(open(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::AddContact));
    run
}

#[test]
fn the_own_card_is_drawn_as_the_code_of_the_text_shown_beside_it() {
    let text = "0a0b0c0d0e0f";
    let html = flow_with_card(text).html();
    let Qr::Matrix(matrix) = Qr::of(text) else {
        panic!("a short text has a code");
    };
    assert!(
        html.contains(&format!(
            "<path class=\"qr-dark\" d=\"{}\"></path></svg>",
            path_data(matrix.side(), matrix.modules())
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!("aria-label=\"{}\"", say(text::QR_LABEL))),
        "{html}"
    );
    assert!(html.contains(&format!(">{text}</div>")), "{html}");
    assert!(!html.contains(&say(text::QR_UNAVAILABLE)), "{html}");
    assert!(
        marked_parts(&html).iter().all(|part| !part.contains("QR")),
        "the code is built: {html}"
    );
}

#[test]
fn a_card_too_long_for_a_code_keeps_its_text_and_says_there_is_no_code() {
    let text = "ab".repeat(1500);
    let html = flow_with_card(&text).html();
    assert!(html.contains(&say(text::QR_UNAVAILABLE)), "{html}");
    assert!(!html.contains("qr-tile"), "{html}");
    assert!(html.contains(&format!(">{text}</div>")), "{html}");
}

#[test]
fn the_code_of_a_card_comes_only_after_the_card_is_made() {
    let script = ChatScript {
        card: Err(CardFault::Unreachable),
        ..super::held()
    };
    let mut run = Run::with(open(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::AddContact));
    assert!(!run.html().contains("qr-tile"), "{}", run.html());
}

#[test]
fn a_card_that_could_not_be_made_says_why_and_try_again_makes_it() {
    let script = ChatScript {
        card: Err(CardFault::Unreachable),
        ..super::held()
    };
    let mut run = Run::with(open(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::AddContact));
    let html = run.html();
    assert!(
        html.contains(&escaped(&say(text_strings::card_fault(
            CardFault::Unreachable
        )
        .title))),
        "{html}"
    );
    assert!(!html.contains(CARD_TEXT), "{html}");
    run.chat
        .rewrite(|script| script.card = Ok(CardText::new("02cd".to_owned())));
    assert!(run.press(ShellControl::RetryCard));
    assert!(run.html().contains(">02cd</div>"), "{}", run.html());
}

#[test]
fn the_number_typed_on_the_added_card_is_compared_by_the_library() {
    let mut run = opened_flow();
    assert!(send(&mut run, FieldForm::Search, "ana"));
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(run.press(ShellControl::AddConfirm));
    assert!(run.press(ShellControl::Compare));
    let html = run.html();
    assert!(
        html.contains("Compare the number with this person"),
        "{html}"
    );
    assert!(send(&mut run, FieldForm::Number, " 00000 11111 "));
    assert!(run.chat.calls().contains(&ChatCall::Verify(
        key(5),
        TypedNumber::new("00000 11111".to_owned())
    )));
    let html = run.html();
    assert!(
        html.contains("<span class=\"chip ok\">Verified</span>"),
        "{html}"
    );
    assert!(html.contains("You verified this person."), "{html}");
}

#[test]
fn a_comparison_the_library_did_not_record_shows_no_verified() {
    let mut run = opened_flow();
    run.chat
        .rewrite(|script| script.verify = Ok(Trust::NotVerified));
    assert!(send(&mut run, FieldForm::Search, "ana"));
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(run.press(ShellControl::AddConfirm));
    assert!(run.press(ShellControl::Compare));
    assert!(send(&mut run, FieldForm::Number, "00000"));
    let html = run.html();
    assert!(!html.contains(">Verified<"), "{html}");
    assert!(!html.contains("You verified"), "{html}");
    assert!(html.contains(&warn_chip("Not verified")), "{html}");
}

#[test]
fn a_number_that_does_not_match_says_so() {
    let phase = AddPhase::Added {
        added: added(5, "Ana"),
        check: Check::Refused(NumberFault::Mismatch),
    };
    let html = Run::at(flow(Way::Username, phase)).html();
    assert!(
        html.contains("That is not the safety number for you and this person."),
        "{html}"
    );
    // It stands low in the dialog and comes into sight.
    assert!(
        html.contains("<div class=\"asked-again\"><div class=\"note"),
        "{html}"
    );
    assert!(html.contains("class=\"field error\""), "{html}");
    assert!(html.contains(&say(trust::NUMBER_HELP)), "{html}");
}

#[test]
fn every_account_the_flow_shows_has_the_colour_of_that_account() {
    // From usercolor.py: key 5 fills #0c7d87, key 6 #6f6508, key 7 #7d3851.
    let results = AddPhase::Results {
        typed: typed("ana"),
        found: vec![found(5, "ana"), found(6, "ana")],
    };
    let html = Run::at(flow(Way::Username, results)).html();
    for fill in ["#0c7d87", "#6f6508"] {
        assert!(
            html.contains(&format!(
                "<button type=\"submit\" class=\"found-row\"><span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:{fill};\">A</span>"
            )),
            "{fill}: {html}"
        );
    }
    let chosen = AddPhase::Chosen {
        typed: typed("ana"),
        found: vec![found(5, "ana")],
        chosen: found(5, "ana"),
        step: AddStep::Preview,
    };
    let html = Run::at(flow(Way::Username, chosen)).html();
    assert!(
        html.contains("<div class=\"who-box\" id=\"dialog-who\"><span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#0c7d87;\">A</span>"),
        "{html}"
    );
    // A card names an account and no name: its colour, under `#`.
    let card = AddPhase::CardRead {
        card: card_found(7),
        step: AddStep::Preview,
    };
    let html = Run::at(flow(Way::Card, card)).html();
    assert!(
        html.contains("<div class=\"who-box\" id=\"dialog-who\"><span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#7d3851;\">#</span>"),
        "{html}"
    );
    let done = AddPhase::Added {
        added: added(5, "Ana"),
        check: Check::Idle,
    };
    let html = Run::at(flow(Way::Username, done)).html();
    assert!(
        html.contains("<div class=\"who-box\" id=\"dialog-who\"><span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#0c7d87;\">A</span>"),
        "{html}"
    );
}

/// The card of an account whose add was refused for changed keys, in each state
/// until the add goes through, on both ways, with its name.
pub(super) fn comparing_states() -> Vec<(String, Shell)> {
    let numbers = [
        Number::Loading(Op::new(0)),
        Number::Shown(number()),
        Number::Failed(NumberFault::Unclassified),
    ];
    let mut checks = vec![Check::Typing, Check::Checking(Op::new(0))];
    checks.extend(NUMBER_FAULTS.iter().map(|&fault| Check::Refused(fault)));
    let mut steps = vec![
        (AddStep::Refused(AddFault::KeysChanged), false),
        (AddStep::Refused(AddFault::KeysToCompare), false),
        (AddStep::Preview, true),
        (AddStep::Adding(Op::new(0)), true),
        (AddStep::Refused(AddFault::Unreachable), true),
    ];
    for check in checks {
        for number in numbers.clone() {
            steps.push((AddStep::Comparing { number, check }, false));
        }
    }
    let mut states = Vec::new();
    for (step, compared) in steps {
        let by_name = AddPhase::Chosen {
            typed: typed("zorro"),
            found: vec![found(7, "zorro")],
            chosen: found(7, "zorro"),
            step: step.clone(),
        };
        let by_card = AddPhase::CardRead {
            card: card_found(7),
            step: step.clone(),
        };
        for (way, phase) in [(Way::Username, by_name), (Way::Card, by_card)] {
            let mut shell = flow(way, phase);
            shell.add = shell.add.map(|flow| AddFlow { compared, ..flow });
            states.push((format!("{way:?} {step:?} {compared}"), shell));
        }
    }
    states
}

/// Every state of the add flow, for the checks of the whole page.
fn every_flow_state() -> Vec<Shell> {
    let results = AddPhase::Results {
        typed: typed("ana"),
        found: vec![found(5, "ana"), found(6, "ana")],
    };
    let mut states = vec![
        flow(Way::Username, AddPhase::Idle),
        flow(Way::Username, results),
        flow(Way::Username, AddPhase::NotFound(typed("x"))),
        flow(Way::Card, AddPhase::Idle),
        flow(Way::Card, AddPhase::PasteRefused(PasteFault::Unusable)),
        flow(
            Way::Card,
            AddPhase::CardRead {
                card: card_found(7),
                step: AddStep::Preview,
            },
        ),
    ];
    for check in [
        Check::Idle,
        Check::Typing,
        Check::Checking(Op::new(0)),
        Check::Done,
        Check::Refused(NumberFault::Retry),
    ] {
        states.push(flow(
            Way::Username,
            AddPhase::Added {
                added: added(5, "Ana"),
                check,
            },
        ));
    }
    states.extend(comparing_states().into_iter().map(|(_, shell)| shell));
    let mut loading = flow(Way::Username, AddPhase::Idle);
    loading.card = OwnCard::Failed(CardFault::Refused);
    states.push(loading);
    let mut over_details = open_with_two();
    over_details.add = Some(AddFlow {
        way: Way::Username,
        phase: AddPhase::Idle,
        compared: false,
    });
    *over_details.main_mut() =
        crate::model::shell::Main::Contact(crate::model::shell::Details::of(key(1)));
    states.push(over_details);
    states
}

#[test]
fn no_state_of_the_flow_takes_anything_from_outside_or_repeats_an_id() {
    for shell in every_flow_state() {
        let html = Run::at(shell).html();
        assert_takes_nothing_from_outside(&html);
        assert_only_user_colours(&html);
        assert!(!html.contains("href"), "{html}");
        let ids: Vec<&str> = html
            .split(" id=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(ids.len(), unique.len(), "{ids:?}");
    }
}

#[test]
fn every_class_of_the_flow_has_a_rule_in_the_style_sheet() {
    let sheet = sheet();
    for shell in every_flow_state() {
        for class in classes_of(&Run::at(shell).html()) {
            assert!(has_rule_for(&sheet, &class), "no rule for .{class}");
        }
    }
}

#[test]
fn the_page_never_holds_a_whole_account_id() {
    for shell in every_flow_state() {
        let html = Run::at(shell).html();
        for byte in [5_u8, 6, 7] {
            let hex = format!("{byte:02x}").repeat(32);
            assert!(!html.contains(&hex), "{html}");
        }
        assert!(!html.contains("data-account"), "{html}");
    }
}

#[test]
fn the_note_that_names_are_not_unique_is_a_warning_with_the_alert() {
    let mut run = opened_flow();
    assert!(send(&mut run, FieldForm::Search, "ana"));
    let html = run.html();
    let note = format!(
        "<div class=\"note warn\" role=\"note\"><svg class=\"icon icon-17\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\"></path></svg><div class=\"note-words\"><p class=\"note-title\">{}</p>",
        IconName::Alert.path(),
        say(text::NOT_UNIQUE_TITLE)
    );
    assert!(html.contains(&note), "{html}");
    assert!(!html.contains("note info"), "{html}");
}

#[test]
fn every_warn_chip_of_the_add_flow_carries_the_alert_icon() {
    let mut run = opened_flow();
    assert!(send(&mut run, FieldForm::Search, "ana"));
    // The result row.
    assert!(
        run.html()
            .contains(&warn_chip(&say(trust::CHIP_NOT_VERIFIED))),
        "{}",
        run.html()
    );
    // Who is this, before anything is stored.
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(
        run.html()
            .contains(&warn_chip(&say(trust::CHIP_NOT_VERIFIED))),
        "{}",
        run.html()
    );
    // The card way's preview.
    let html = Run::at(flow(
        Way::Card,
        AddPhase::CardRead {
            card: card_found(7),
            step: AddStep::Preview,
        },
    ))
    .html();
    assert!(
        html.contains(&warn_chip(&say(trust::CHIP_NOT_VERIFIED))),
        "{html}"
    );
}

#[test]
fn a_refused_card_says_why_under_the_field_and_how_to_paste_under_it() {
    for fault in [
        PasteFault::NotACard,
        PasteFault::TooLarge,
        PasteFault::Truncated,
        PasteFault::UnknownVersion,
        PasteFault::InvalidCount,
        PasteFault::Unusable,
        PasteFault::TrailingBytes,
        PasteFault::Closed,
    ] {
        let html = Run::at(flow(Way::Card, AddPhase::PasteRefused(fault))).html();
        let words = escaped(&say(text_strings::paste_fault(fault)));
        let help = format!(
            "<p class=\"field-help\" id=\"help-{}\">{words}</p>",
            FieldForm::Paste.field(),
        );
        assert!(html.contains(&help), "{fault:?}: {html}");
        let support = format!("<p class=\"add-support\">{}</p>", say(text::PASTE_WHOLE));
        assert!(html.contains(&support), "{fault:?}: {html}");
        assert!(
            html.find(&help) < html.find(&support),
            "{fault:?}: the support line comes under the field: {html}"
        );
        // The refusal is said once, in the help of the field.
        assert_eq!(html.matches(&words).count(), 1, "{fault:?}: {html}");
    }
}

#[test]
fn scan_a_code_is_the_small_button_of_the_design() {
    let run = opened_flow();
    let html = run.html();
    let at = html
        .find(&format!(">{}</button>", say(text::SCAN)))
        .expect("the button");
    let start = html[..at].rfind("<button").expect("its tag");
    assert!(
        html[start..at].contains("class=\"button neutral small\""),
        "{html}"
    );
}

#[test]
fn an_add_refused_for_changed_keys_leads_to_the_comparison_when_a_request_waits() {
    let step = AddStep::Refused(AddFault::KeysChanged);
    let by_name = || AddPhase::Chosen {
        typed: typed("ana"),
        found: vec![found(7, "ana")],
        chosen: found(7, "ana"),
        step: step.clone(),
    };
    let by_card = || AddPhase::CardRead {
        card: card_found(7),
        step: step.clone(),
    };
    let compare = ShellControl::Compare.form().expect("a fixed form");
    for (way, phase) in [(Way::Username, by_name()), (Way::Card, by_card())] {
        let waits = RequestLine {
            trust: RequestTrust::KeysChanged,
            ..request(7, Some("Zorro"), 1000)
        };
        let mut shell = flow(way, phase);
        shell.requests.list = Some(request_list(vec![waits]));
        let mut run = Run::at(shell.clone());
        let html = run.html();
        let there = escaped(&say(text_strings::KEYS_COMPARE.text));
        let not_here = escaped(&say(text_strings::add_fault(AddFault::KeysChanged).text));
        assert!(html.contains(&escaped(&say(text::ADD_UNCLASSIFIED_TITLE))));
        assert!(html.contains(&there) && !html.contains(&not_here), "{html}");
        assert!(run.page.shows_id(compare), "{html}");
        assert!(run.press(ShellControl::Compare));
        let html = run.html();
        assert!(html.contains("request-panel"), "{html}");
        assert!(run.page.shows_id(FieldForm::Number.form()), "{html}");
        // With no request of this person, or before the list was read, there is
        // no button that leads nowhere, and the text says what else to do.
        for list in [Some(request_list(vec![])), None] {
            shell.requests.list = list;
            let run = Run::at(shell.clone());
            assert!(!run.page.shows_id(compare));
            let html = run.html();
            assert!(html.contains(&not_here) && !html.contains(&there), "{html}");
        }
    }
}

/// The text of `html`, with no tag in it.
fn without_markup(html: &str) -> String {
    let mut parts = html.split('<');
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |text, part| {
        let shown = part.split_once('>').map_or("", |(_, shown)| shown);
        text + " " + shown
    })
}

/// The part of `html` with the words of the card, without the title of the dialog
/// and the button of the add.
fn words_of_the_card(html: &str) -> &str {
    let start = html.find("class=\"add-main\"").expect("the card");
    let end = html[start..].find("<footer").expect("the buttons");
    &html[start..start + end]
}

#[test]
fn nothing_before_the_add_calls_the_account_a_contact_verified_or_safe() {
    // The title of a refusal says that the contact was not added, and the note on
    // where the number is speaks of the card of the user. The note about the nodes
    // says what follows if the person adds the contact, as the button does.
    let allowed = [
        text::ADD_UNCLASSIFIED_TITLE,
        trust::WHERE_TEXT,
        text::CARD_NODES_TEXT,
    ];
    for (language, texts, words) in [
        (
            Language::ENGLISH,
            english(),
            &["contact", "contacts", "verified", "safe"][..],
        ),
        (
            Language::SPANISH,
            spanish(),
            &["contacto", "contactos", "verificada", "segura", "salvo"][..],
        ),
    ] {
        // While the add runs the page says that it adds a contact, as always.
        let before = comparing_states().into_iter().filter(|(_, shell)| {
            let flow = shell.add.as_ref().expect("the flow");
            !flow.phase.is_adding()
        });
        for (state, shell) in before {
            let html = Run::speaking(shell, language).html();
            let mut card = words_of_the_card(&html).to_owned();
            for key in allowed {
                card = card.replace(&escaped(&texts.plain(key).to_string()), "");
            }
            let card = without_markup(&card).to_lowercase();
            let said: BTreeSet<&str> = card.split(|c: char| !c.is_alphabetic()).collect();
            for word in words {
                assert!(!said.contains(word), "{state}: {word}: {card}");
            }
        }
    }
}

#[test]
fn the_card_says_that_the_keys_changed_until_the_number_matched() {
    let chip = warn_chip(&say(trust::CHIP_KEYS_CHANGED));
    let compared = format!(
        "<span class=\"chip ok\">{}</span>",
        say(crate::text::requests::request::COMPARED)
    );
    let matched = escaped(&say(text::COMPARE_MATCHED));
    for (state, shell) in comparing_states() {
        let flow = shell.add.clone().expect("the flow");
        let html = Run::at(shell).html();
        assert_eq!(html.contains(&chip), !flow.compared, "{state}: {html}");
        assert_eq!(html.contains(&compared), flow.compared, "{state}: {html}");
        assert!(!html.contains(&warn_chip(&say(trust::CHIP_NOT_VERIFIED))));
        let step = flow.phase.step().expect("an account").clone();
        // The numbers match: said until the add ends, and not beside a refusal.
        let says = flow.compared && !matches!(step, AddStep::Refused(_));
        assert_eq!(html.contains(&matched), says, "{state}: {html}");
        assert_eq!(
            html.contains(">Add this contact</button>"),
            flow.compared,
            "{state}: {html}"
        );
    }
}

/// Whether the page of `run` says `key`.
fn says(run: &Run, key: Key<NoArgs>) -> bool {
    run.html().contains(&escaped(&say(key)))
}

/// How many calls of `run` are of the kind that `is` picks.
fn calls_of(run: &Run, is: impl Fn(&ChatCall) -> bool) -> usize {
    run.chat.calls().iter().filter(|call| is(call)).count()
}

/// How often the number of the account was computed.
fn numbers(run: &Run) -> usize {
    calls_of(run, |call| matches!(call, ChatCall::SafetyNumber(_)))
}

/// How many adds were asked for.
fn adds(run: &Run) -> usize {
    calls_of(run, |call| {
        matches!(call, ChatCall::AddFound(_) | ChatCall::AddCard(_))
    })
}

/// The flow after an add by `way` that was refused until the number of the account
/// is compared.
fn refused_until_compared(way: Way) -> Run {
    let mut run = opened_flow();
    run.chat.rewrite(|script| {
        script.add = Err(AddFault::KeysToCompare);
        script.verify = Err(NumberFault::Mismatch);
    });
    if way == Way::Username {
        assert!(send(&mut run, FieldForm::Search, "ana"));
        // Under the results a note speaks of the time after the add.
        assert!(says(&run, text::NOT_UNIQUE));
        assert!(run.page.submit(&found_form(0), &[]));
    } else {
        assert!(run.press(ShellControl::WayCard));
        assert!(send(&mut run, FieldForm::Paste, "02ab"));
    }
    assert!(run.press(ShellControl::AddConfirm));
    run
}

#[test]
fn an_add_refused_for_changed_keys_goes_on_after_the_comparison_on_the_card() {
    let compare = ShellControl::Compare.form().expect("a fixed form");
    for way in [Way::Username, Way::Card] {
        let mut run = refused_until_compared(way);
        assert!(says(&run, text::ADD_KEYS_FIRST_TEXT), "{}", run.html());
        // It is a question still: the own card does not come back beside it.
        assert!(!run.html().contains("card-column"), "{}", run.html());
        // The note on the name says nothing of the time after the add any more.
        assert!(!says(&run, text::NOT_UNIQUE), "{}", run.html());
        assert!(!run.html().contains(">Add this contact</button>"));
        // The number is computed at the press, and only then.
        assert_eq!(numbers(&run), 0);
        assert!(run.press(ShellControl::Compare));
        assert_eq!(numbers(&run), 1);
        assert!(says(&run, text::COMPARE_INTRO), "{}", run.html());
        assert!(!says(&run, trust::COMPARE_INTRO), "{}", run.html());
        assert!(!run.html().contains("card-column"), "{}", run.html());
        assert!(says(&run, trust::YOUR_SCREEN), "{}", run.html());
        assert!(!run.page.shows_id(compare), "{}", run.html());
        // A wrong number.
        assert!(send(&mut run, FieldForm::Number, "00000"));
        assert!(says(&run, text::COMPARE_MISMATCH_TEXT), "{}", run.html());
        assert!(!says(&run, trust::MISMATCH_TEXT), "{}", run.html());
        // The right one.
        run.chat
            .rewrite(|script| script.verify = Ok(Trust::Verified));
        assert!(send(&mut run, FieldForm::Number, "11111"));
        assert!(says(&run, text::COMPARE_MATCHED), "{}", run.html());
        assert_eq!(adds(&run), 1, "a match adds nobody");
        let account = if way == Way::Username { 5 } else { 7 };
        run.chat
            .rewrite(|script| script.add = Ok(added(account, "Ana").into()));
        assert!(run.press(ShellControl::AddConfirm));
        assert_eq!(adds(&run), 2, "one press, one add");
        assert!(says(&run, trust::SEND_MESSAGE), "{}", run.html());
    }
}

#[test]
fn an_account_that_changed_while_its_number_was_compared_is_told_in_its_own_words() {
    let step = AddStep::Comparing {
        number: Number::Shown(number()),
        check: Check::Refused(NumberFault::Retry),
    };
    let phase = AddPhase::CardRead {
        card: card_found(7),
        step,
    };
    let html = Run::at(flow(Way::Card, phase)).html();
    for key in [text::COMPARE_CHANGED_TITLE, text::COMPARE_CHANGED_TEXT] {
        assert!(html.contains(&escaped(&say(key))), "{html}");
    }
    assert!(!html.contains(&say(trust::RETRY_TITLE)), "{html}");
}

#[test]
fn the_button_that_reads_a_card_draws_a_card() {
    for (language, words) in [
        (Language::ENGLISH, english()),
        (Language::SPANISH, spanish()),
    ] {
        let html = Run::speaking(flow(Way::Card, AddPhase::Idle), language).html();
        let end = html
            .find(&format!(
                "{}</button>",
                escaped(&words.plain(text::READ_CARD).to_string())
            ))
            .expect("the button that reads the card");
        let start = html[..end].rfind("<button").expect("its start");
        let icon = format!("<path d=\"{}\">", IconName::Card.path());
        assert!(html[start..end].contains(&icon), "{}", &html[start..end]);
    }
}

#[test]
fn the_dialog_scrolls_inside_in_each_state_of_the_flow() {
    for shell in every_flow_state() {
        let html = Run::at(shell).html();
        assert!(html.contains("class=\"dialog scrolls\""), "{html}");
    }
}
