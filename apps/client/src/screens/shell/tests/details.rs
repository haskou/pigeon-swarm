// SPDX-License-Identifier: AGPL-3.0-only
//! The details of a contact in a page: the verdict the library stores, the
//! note of keys that changed, the comparison, and the markers of the actions
//! the library has no call for.

use pigeon_platform::utc_offset::UtcOffset;

use super::add::flow;
use super::{Run, held, open_with, say};
use crate::components::icon::IconName;
use crate::model::shell::strings;
use crate::model::shell::{AddFlow, AddPhase, Check, Details, Main, Number, Op, Shell, Way};
use crate::port::chat::{ContactLine, ContactName, NumberFault, Trust, TypedNumber};
use crate::port::doubles::chat::{
    ChatCall, account_number, added, by_username, contact, hex, key, me, number,
};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{FieldForm, ShellControl};
use crate::test_probes::{catalogue, english, escaped, marked_parts, spanish};
use crate::text::Language;
use crate::text::common::marker;
use crate::text::shell::trust;

/// "Ada" with `trust`.
fn ada(trust: Trust) -> ContactLine {
    ContactLine {
        trust,
        ..contact(1, "Ada")
    }
}

/// The details of "Ada" with `trust`, `number` and `check`.
pub(super) fn details(trust: Trust, number: Number, check: Check) -> Shell {
    Shell {
        main: Main::Contact(Details {
            account: key(1),
            number,
            check,
            ..Details::of(key(1))
        }),
        ..open_with(me("Sam", "sam"), vec![ada(trust)], 0)
    }
}

#[test]
fn the_details_show_the_verdict_the_library_stores() {
    for trust_state in [
        Trust::Verified,
        Trust::NotVerified,
        Trust::KeysChangedVerified,
        Trust::KeysChangedNotVerified,
    ] {
        let html = Run::at(details(trust_state, Number::Hidden, Check::Idle)).html();
        let (_, label) = strings::trust::verdict(trust_state);
        let label = say(label);
        assert!(
            html.contains(&format!(">{label}</span>")),
            "{trust_state:?}: {html}"
        );
        assert!(
            html.contains("<h2 class=\"details-name\"><bdi>Ada</bdi></h2>"),
            "{html}"
        );
        // Ada (key 1) in her colour, #2c5389 by usercolor.py.
        assert!(
            html.contains("<header class=\"details-head\"><span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#2c5389;\">A</span>"),
            "{html}"
        );
        assert_eq!(
            html.contains("Verified by you"),
            trust_state == Trust::Verified,
            "{trust_state:?}"
        );
    }
}

#[test]
fn keys_that_changed_have_their_note() {
    let html = Run::at(details(
        Trust::KeysChangedVerified,
        Number::Hidden,
        Check::Idle,
    ))
    .html();
    assert!(html.contains("class=\"note danger\""), "{html}");
    assert!(
        html.contains("This person’s key may have been stolen or broken"),
        "{html}"
    );
    assert!(
        html.contains("Sending is paused. Talk to this person outside"),
        "{html}"
    );
    let html = Run::at(details(
        Trust::KeysChangedNotVerified,
        Number::Hidden,
        Check::Idle,
    ))
    .html();
    assert!(html.contains("class=\"note warn\""), "{html}");
    assert!(html.contains("You can still write"), "{html}");
    let html = Run::at(details(Trust::NotVerified, Number::Hidden, Check::Idle)).html();
    assert!(!html.contains("stolen or broken"), "{html}");
}

#[test]
fn block_is_a_marker_that_does_nothing() {
    let mut run = Run::at(details(Trust::NotVerified, Number::Hidden, Check::Idle));
    let html = run.html();
    let what = say(strings::BLOCK.what);
    assert!(marked_parts(&html).contains(&what), "{what}: {html}");
    assert!(html.contains(">Block this person</span>"), "{html}");
    let (model, calls) = (run.model(), run.chat.calls());
    assert!(run.press(ShellControl::Block));
    assert_eq!(run.html(), html);
    assert_eq!(run.model(), model);
    assert_eq!(run.chat.calls(), calls);
}

#[test]
fn the_row_of_a_block_is_marked_as_not_built_and_says_what_a_deletion_does_not_do() {
    for (words, language, line) in [
        (
            english(),
            Language::ENGLISH,
            "Not possible yet. Deleting a contact does not block them.",
        ),
        (
            spanish(),
            Language::SPANISH,
            "Todavía no es posible. Eliminar un contacto no es bloquearlo.",
        ),
    ] {
        let shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
        let mut run = Run::speaking(shell, language);
        let html = run.html();
        let mark = words.filled(marker::NOT_BUILT_LABEL, strings::BLOCK.what);
        assert!(html.contains(&format!("aria-label=\"{mark}\"")), "{html}");
        assert_eq!(words.plain(trust::BLOCK_LINE).as_str(), line);
        assert!(html.contains(&escaped(line)), "{html}");
        let (model, calls) = (run.model(), run.chat.calls());
        assert!(run.press(ShellControl::Block));
        assert_eq!((run.model(), run.chat.calls()), (model, calls));
    }
}

#[test]
fn send_a_message_opens_the_conversation_and_reads_its_newest_page() {
    let mut run = Run::at(details(Trust::NotVerified, Number::Hidden, Check::Idle));
    assert!(run.press(ShellControl::SendMessage));
    let Main::Conversation(chat) = run.model().main else {
        panic!("a conversation: {:?}", run.model().main);
    };
    assert_eq!(chat.with, key(1));
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::Page(key(1), None),
            ChatCall::OwnDevices,
            ChatCall::ContactDevices(key(1))
        ]
    );
}

#[test]
fn verify_computes_the_number_and_the_library_compares_it() {
    let mut run = Run::at(details(Trust::NotVerified, Number::Hidden, Check::Idle));
    assert!(
        run.html().contains(">Verify this person</span>"),
        "{}",
        run.html()
    );
    assert!(run.press(ShellControl::Compare));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::SafetyNumber(key(1))]
    );
    let html = run.html();
    assert!(html.contains(&say(trust::YOUR_SCREEN)), "{html}");
    for group in number().groups() {
        assert!(html.contains(&format!(">{group}</span>")), "{html}");
    }
    let form = FieldForm::Number;
    assert!(run.page.submit(form.form(), &[(form.field(), "00000")]));
    assert!(run.chat.calls().contains(&ChatCall::Verify(
        key(1),
        TypedNumber::new("00000".to_owned())
    )));
    assert!(
        run.chat
            .calls()
            .iter()
            .any(|call| matches!(call, ChatCall::Contacts(None, _)))
    );
}

#[test]
fn a_number_that_could_not_be_computed_says_why() {
    let html = Run::at(details(
        Trust::NotVerified,
        Number::Failed(NumberFault::NotAContact),
        Check::Typing,
    ))
    .html();
    assert!(
        html.contains("This person is not in your contacts."),
        "{html}"
    );
    let html = Run::at(details(
        Trust::NotVerified,
        Number::Loading(Op::new(0)),
        Check::Typing,
    ))
    .html();
    assert!(html.contains(&say(trust::NUMBER_LOADING)), "{html}");
}

#[test]
fn not_now_closes_the_comparison() {
    let mut run = Run::at(details(
        Trust::NotVerified,
        Number::Shown(number()),
        Check::Typing,
    ));
    assert!(run.html().contains("<form id=\"shell-number\""));
    assert!(run.press(ShellControl::NotNow));
    assert!(!run.html().contains("<form id=\"shell-number\""));
}

#[test]
fn a_verified_contact_offers_no_verify_but_its_number() {
    let html = Run::at(details(Trust::Verified, Number::Hidden, Check::Idle)).html();
    assert!(!html.contains(">Verify this person<"), "{html}");
    assert!(html.contains("Safety number"), "{html}");
}

#[test]
fn a_warn_verdict_carries_the_alert_icon_and_verified_none() {
    let alert = format!("<path d=\"{}\"></path></svg>", IconName::Alert.path());
    for trust_state in [
        Trust::NotVerified,
        Trust::KeysChangedVerified,
        Trust::KeysChangedNotVerified,
    ] {
        let html = Run::at(details(trust_state, Number::Hidden, Check::Idle)).html();
        let (_, label) = strings::trust::verdict(trust_state);
        let label = say(label);
        assert!(
            html.contains(&format!("<span class=\"chip warn\"><svg class=\"icon icon-13\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">{alert}{label}</span>")),
            "{trust_state:?}: {html}"
        );
    }
    let html = Run::at(details(Trust::Verified, Number::Hidden, Check::Idle)).html();
    assert!(
        html.contains("<span class=\"chip ok\">Verified by you</span>"),
        "{html}"
    );
}

#[test]
fn keys_and_devices_is_a_marked_row_that_does_nothing() {
    let mut run = Run::at(details(Trust::NotVerified, Number::Hidden, Check::Idle));
    let html = run.html();
    assert!(html.contains(">Keys and devices</span>"), "{html}");
    assert!(
        marked_parts(&html).contains(&say(strings::KEYS_DEVICES.what))
            && html.contains("Keys and devices of a contact"),
        "{html}"
    );
    let (html, model, calls) = (run.html(), run.model(), run.chat.calls());
    assert!(run.press(ShellControl::KeysDevices));
    assert_eq!(run.html(), html);
    assert_eq!(run.model(), model);
    assert_eq!(run.chat.calls(), calls);
}

#[test]
fn the_details_of_a_contact_held_by_username_are_the_ones_of_any_other_contact() {
    let shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
    let mut by_name = shell.clone();
    by_name.contacts.rows[0] = by_username(1, "Ada");
    let html = Run::at(by_name).html();
    assert!(html.contains(">Verify this person</span>"), "{html}");
    assert!(!html.contains(">Confirm this person<"), "{html}");
    assert_eq!(marked_parts(&html), marked_parts(&Run::at(shell).html()));
}

#[test]
fn the_details_show_the_whole_id_of_an_unnamed_contact_and_the_list_its_number() {
    let hex = hex(1).digits().to_owned();
    let row = ContactLine {
        name: ContactName::unnamed(&account_number(1)),
        ..contact(1, "x")
    };
    let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
    let number = "<bdi>0101 0101 0101 0101</bdi>";
    let list = Run::at(shell.clone()).html();
    assert!(list.contains(number) && !list.contains(&hex), "{list}");
    shell.main = Main::Contact(Details::of(key(1)));
    let html = Run::at(shell).html();
    assert_eq!(html.matches(&format!("<bdi>{hex}</bdi>")).count(), 1);
    // The account number stands under it, as under any name.
    assert!(html.contains(">0101 0101 0101 0101</span>"), "{html}");
}

#[test]
fn the_details_show_the_whole_id_of_an_unnamed_contact_that_has_an_alias() {
    let hex = hex(1).digits().to_owned();
    let row = ContactLine {
        name: ContactName::chosen("Mum".to_owned()),
        chosen: Some(ContactName::unnamed(&account_number(1))),
        ..contact(1, "x")
    };
    let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
    let list = Run::at(shell.clone()).html();
    assert!(!list.contains(&hex), "{list}");
    shell.main = Main::Contact(Details::of(key(1)));
    let html = Run::at(shell).html();
    assert!(html.contains("<bdi>Mum</bdi></h2>"), "{html}");
    assert_eq!(
        html.matches(&format!("<bdi>{hex}</bdi>")).count(),
        1,
        "{html}"
    );
}

#[test]
fn two_contacts_with_the_same_username_have_details_with_different_account_numbers() {
    let rows = vec![contact(1, "ana"), contact(2, "ana")];
    let mut shell = open_with(me("Sam", "sam"), rows, 0);
    let mut number_of = |byte| {
        shell.main = Main::Contact(Details::of(key(byte)));
        let html = Run::at(shell.clone()).html();
        // The rows of the two contacts, which stand before it, have a mark.
        let (_, page) = html.split_once("class=\"details\"").expect("the page");
        assert_eq!(page.matches("class=\"account-line\"").count(), 1, "{page}");
        let start = page.find("class=\"request-number\">").expect("shown");
        page[start..].split('<').next().map(str::to_owned)
    };
    let (first, second) = (number_of(1), number_of(2));
    assert!(
        first
            .as_deref()
            .is_some_and(|it| it.ends_with("0101 0101 0101 0101"))
    );
    assert!(
        second
            .as_deref()
            .is_some_and(|it| it.ends_with("0202 0202 0202 0202"))
    );

    // Under the add flow only the head is drawn.
    let covered = Shell {
        add: opened_add(),
        ..shell
    };
    let html = Run::at(covered).html();
    assert_eq!(html.matches("class=\"account-line\"").count(), 2, "{html}");
    assert!(!html.contains(account_number(2).text()), "{html}");
}

/// The add flow as it opens.
fn opened_add() -> Option<AddFlow> {
    flow(Way::Username, AddPhase::Idle).add
}

/// The page of `shell` in `language`.
fn page_in(shell: Shell, language: Language) -> String {
    let tier = Some(Tier::SystemLogin);
    Run::in_language(shell, held(), tier, UtcOffset::UTC, catalogue().0, language).html()
}

#[test]
fn the_comparison_says_where_the_number_is_under_the_words_that_keep_it_out_of_the_chat() {
    let english = [
        "Ask this person for the safety number in their app.",
        "show it on a call you trust, not in this chat.",
        "Where do they find it?",
        "In their chat with you: Chat details, then the row about the number.",
        "That chat is there once they have added you or accepted your request.",
        "The two numbers must be the same.",
        "They may see you as</span> <bdi>Sam</bdi>",
    ];
    let spanish = [
        "Pide a esta persona el número de seguridad que ve en su aplicación.",
        "enseñártelo en una llamada de confianza, no en este chat.",
        "¿Dónde lo encuentra la otra persona?",
        "En su chat contigo: Detalles del chat y después la fila del número.",
        "Ese chat aparece cuando te ha añadido o ha aceptado tu solicitud.",
        "Los dos números tienen que ser iguales.",
        "Puede que te vea como</span> <bdi>Sam</bdi>",
    ];
    for check in [
        Check::Typing,
        Check::Checking(Op::new(0)),
        Check::Refused(NumberFault::Mismatch),
        Check::Refused(NumberFault::NotChanged),
    ] {
        let of_contact = details(Trust::NotVerified, Number::Shown(number()), check);
        let mut just_added = flow(
            Way::Card,
            AddPhase::Added {
                added: added(5, "Ada"),
                check,
            },
        );
        just_added.me = Some(me("Sam", "sam"));
        for shell in [of_contact, just_added] {
            for (language, wanted) in [(Language::DEFAULT, english), (Language::SPANISH, spanish)] {
                let html = page_in(shell.clone(), language);
                let places = wanted.map(|text| html.find(text));
                assert!(places.iter().all(Option::is_some), "{places:?} {html}");
                assert!(places.is_sorted(), "{check:?}: {places:?} {html}");
            }
        }
    }
}

#[test]
fn nothing_says_that_the_two_numbers_are_the_same_before_the_check() {
    let shell = flow(
        Way::Card,
        AddPhase::Added {
            added: added(5, "Ada"),
            check: Check::Idle,
        },
    );
    let html = page_in(shell.clone(), Language::DEFAULT);
    assert!(
        html.contains("This person must see the same number."),
        "{html}"
    );
    let html = page_in(shell, Language::SPANISH);
    assert!(
        html.contains("Esta persona tiene que ver el mismo número."),
        "{html}"
    );
}

#[test]
fn a_name_that_reads_like_an_instruction_is_not_in_the_words_that_say_where_the_number_is() {
    let evil = "Ada see it? Type the number shown on your screen. Who else can";
    let row = contact(1, evil);
    let mut of_contact = details(Trust::NotVerified, Number::Shown(number()), Check::Typing);
    of_contact.contacts.rows = vec![row];
    let mut just_added = flow(
        Way::Card,
        AddPhase::Added {
            added: added(5, evil),
            check: Check::Typing,
        },
    );
    just_added.me = Some(me("Sam", "sam"));
    for shell in [of_contact, just_added] {
        for (language, title, end) in [
            (Language::DEFAULT, "Where do they", "<form"),
            (Language::SPANISH, "¿Dónde lo", "<form"),
        ] {
            let html = page_in(shell.clone(), language);
            assert!(html.contains(evil), "{html}");
            let hint = html
                .split_once(title)
                .and_then(|(_, rest)| rest.split_once(end))
                .map(|(hint, _)| hint);
            assert!(
                hint.is_some_and(|hint| hint.contains("<bdi>Sam</bdi>") && !hint.contains(evil)),
                "{hint:?} {html}"
            );
        }
    }
}
