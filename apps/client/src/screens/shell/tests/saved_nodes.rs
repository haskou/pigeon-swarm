// SPDX-License-Identifier: AGPL-3.0-only
//! The other saved nodes of the Nodes page: the rows and which of them have a
//! button, the question before a removal, what the page says after it, and the
//! form of a list that is full. In English and Spanish.

use pigeon_platform::utc_offset::UtcOffset;

use super::nodes::{at, form, keeping, listed, question, run_over, saved, saved_in, scripted};
use super::{Run, held};
use crate::components::checkbox::TICKED;
use crate::model::first_run::NodePhase;
use crate::model::shell::{
    NodeCheck, NodeEntryState, NodePlace, NodeQuestion, NodesNews, NodesPage, Op, RemovalPress,
    RemoveNode, Shell,
};
use crate::port::doubles::{Call, PLANTED_NODE_ID, Script, node_address};
use crate::port::first_run::{NodeId, NodeRefusal, NotRemoved, SavedNode, Tier};
use crate::screens::shell::handlers::{FieldForm, QuestionPress, ShellControl};
use crate::test_probes::{assert_name_shows_text, catalogue};
use crate::text::Language;

/// Another saved node than the one of the account.
fn other(host: &str) -> SavedNode {
    let address = node_address(&format!("/dns/{host}/tcp/2049/p2p/{PLANTED_NODE_ID}"));
    saved_in(&format!("{host}:2049"), address)
}

/// The nodes of the file of these tests: two others, the first of them before
/// the one of the account.
fn file() -> Vec<SavedNode> {
    vec![other("old.example.org"), saved(), other("far.example.org")]
}

/// The list over [`file`], for an account whose node is known.
fn with_others() -> NodesPage {
    NodesPage {
        listed: file(),
        ..listed(NodeCheck::Answered)
    }
}

/// The list over [`file`], for an account in the state `entry`.
fn locked(entry: NodeEntryState) -> NodesPage {
    NodesPage {
        entry,
        listed: file(),
        ..NodesPage::closed()
    }
}

/// The page with the question about the first other node.
fn asking(removing: Option<Op>) -> NodesPage {
    NodesPage {
        dialog: Some(Box::new(NodeQuestion::Remove(RemoveNode {
            node: other("old.example.org"),
            removing,
        }))),
        ..with_others()
    }
}

/// The page that says `news`.
fn saying(news: NodesNews) -> NodesPage {
    NodesPage {
        news,
        ..with_others()
    }
}

/// The form of `page` after a save that the full list refused.
fn full(page: NodesPage) -> NodesPage {
    let problem = Some(NodeRefusal::ListFull);
    NodesPage {
        change: form("new.example.org:2049", NodePhase::Typing { problem }).change,
        ..page
    }
}

/// The control of `press`.
const fn removal(press: RemovalPress) -> ShellControl {
    ShellControl::NodeQuestion(QuestionPress::Removal(press))
}

/// The shell with the question about a removal open.
pub(super) fn at_question() -> Shell {
    at(asking(None))
}

/// The states of this part of the page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let refused = |why| saying(NodesNews::NotRemoved(why));
    [
        ("others", with_others()),
        ("others locked", locked(NodeEntryState::NoNode)),
        ("remove question", asking(None)),
        ("removing", asking(Some(Op::new(3)))),
        (
            "removed",
            saying(NodesNews::Removed(other("a.example.org"))),
        ),
        ("not removed", refused(NotRemoved::NotWritten)),
        ("removal refused", refused(NotRemoved::Refused)),
        ("full", full(with_others())),
        ("full locked", full(locked(NodeEntryState::NoNode))),
    ]
    .into_iter()
    .map(|(name, page)| (format!("nodes {name}"), at(page)))
    .collect()
}

/// The html of `page` in `language`.
fn html_in(page: NodesPage, language: Language) -> String {
    let tier = Some(Tier::SystemLogin);
    let texts = catalogue().0;
    Run::in_language(at(page), held(), tier, UtcOffset::UTC, texts, language).html()
}

/// Checks that `page` shows every text of `english` and of `spanish`, each in
/// its language.
#[track_caller]
fn assert_says(page: &NodesPage, english: &[&str], spanish: &[&str]) {
    for (language, texts) in [(Language::ENGLISH, english), (Language::SPANISH, spanish)] {
        let html = html_in(page.clone(), language);
        for text in texts {
            assert!(html.contains(text), "{language:?} {text}: {html}");
        }
    }
}

/// The start tag of the button of the form `form` in `html`.
#[track_caller]
fn button_of<'a>(html: &'a str, form: &str) -> &'a str {
    let at = html
        .match_indices(&format!(" form=\"{form}\""))
        .map(|(at, _)| at)
        .last()
        .expect("a button of the form");
    let start = html[..at].rfind("<button").expect("a button");
    let end = at + html[at..].find('>').expect("a whole tag");
    &html[start..end]
}

/// The form of `control`.
fn form_of(control: ShellControl) -> &'static str {
    control.form().expect("a control with a form")
}

#[test]
fn each_other_node_has_a_row_with_a_button_that_names_it_and_the_account_node_has_none() {
    assert_says(
        &with_others(),
        &[
            "Other saved nodes",
            "none of them is your entry node. You can remove the ones you do not use.",
            "old.example.org:2049",
            "far.example.org:2049",
        ],
        &[
            "Otros nodos guardados",
            "ninguno es tu nodo de entrada. Puedes quitar los que no uses.",
            "old.example.org:2049",
        ],
    );
    let html = html_in(with_others(), Language::ENGLISH);
    let spanish = html_in(with_others(), Language::SPANISH);
    let rows = [
        (NodePlace::First, "old.example.org:2049"),
        (NodePlace::Second, "far.example.org:2049"),
    ];
    for (place, name) in rows {
        let form = form_of(removal(RemovalPress::Ask(place)));
        for (html, word) in [(&html, "Remove"), (&spanish, "Quitar")] {
            let button = button_of(html, form);
            assert!(button.contains("aria-label="), "{button}");
            assert!(button.contains(word) && button.contains(name), "{button}");
        }
    }
    let third = form_of(removal(RemovalPress::Ask(NodePlace::Third)));
    assert!(!html.contains(third), "{html}");
    // The entry node is drawn in its own card only.
    assert_eq!(html.matches(saved().name_and_port()).count(), 1, "{html}");
}

#[test]
fn no_card_of_other_nodes_is_there_when_the_file_lists_none() {
    for listed_nodes in [Vec::new(), vec![saved()]] {
        let page = NodesPage {
            listed: listed_nodes,
            ..listed(NodeCheck::Answered)
        };
        let html = html_in(page, Language::ENGLISH);
        assert!(!html.contains("Other saved nodes"), "{html}");
    }
}

#[test]
fn while_the_node_of_the_account_is_not_known_no_row_has_a_button_and_the_page_says_why() {
    for entry in [
        NodeEntryState::NoNode,
        NodeEntryState::Unreadable(NodeRefusal::Malformed),
    ] {
        let page = locked(entry);
        assert_says(
            &page,
            &[
                "You cannot remove a node now, because Pigeon Swarm does not know which one \
                 your account uses.",
                "far.example.org:2049",
            ],
            &[
                "Ahora no puedes quitar ningún nodo, porque Pigeon Swarm no sabe cuál usa tu \
                 cuenta.",
            ],
        );
        let html = html_in(page, Language::ENGLISH);
        assert!(!html.contains("shell-node-remove"), "{html}");
        assert!(!html.contains("You can remove the ones"), "{html}");
    }
}

#[test]
fn the_question_names_the_node_and_keep_comes_first_with_the_focus() {
    let page = asking(None);
    assert_says(
        &page,
        &[
            "Remove this node?",
            "From the next start, Pigeon Swarm does not check this node.",
            "The owner of this node may already have seen when and from which internet address",
            "you can read them only if you use it again.",
        ],
        &[
            "¿Quitar este nodo?",
            "Desde el próximo arranque, Pigeon Swarm dejará de comprobar este nodo.",
            "Puede que el propietario de este nodo ya haya visto cuándo",
            "solo podrás leerlos si vuelves a usarlo.",
        ],
    );
    for (language, keep) in [
        (Language::ENGLISH, "Keep the node"),
        (Language::SPANISH, "Conservar el nodo"),
    ] {
        let html = html_in(page.clone(), language);
        let dialog = &html[html.find("role=\"dialog\"").expect("the question")..];
        assert!(dialog.contains("old.example.org:2049"), "{dialog}");
        assert!(dialog.contains(keep), "{dialog}");
        let safe = button_of(dialog, form_of(removal(RemovalPress::Keep)));
        let removes = button_of(dialog, form_of(removal(RemovalPress::Confirm)));
        assert!(safe.contains("autofocus=true"), "{safe}");
        assert!(!removes.contains("autofocus=true"), "{removes}");
        assert!(dialog.find(safe) < dialog.find(removes), "{dialog}");
        // The title holds no name: the box says which node it is.
        let title = dialog.find("dialog-title").expect("the title");
        let end = title + dialog[title..].find("</h2>").expect("the end of the title");
        assert!(!dialog[title..end].contains("example.org"), "{dialog}");
    }
}

/// Checks that the title of the page alone asks for the focus, and that it is
/// read with the notice of the last change.
#[track_caller]
fn assert_title_has_the_focus(html: &str) {
    let title = &html[html.find("<h1").expect("the title")..];
    let title = &title[..title.find('>').expect("a whole tag")];
    assert!(title.contains("autofocus=true"), "{title}");
    assert!(title.contains("aria-describedby=\"node-news\""), "{title}");
    assert!(
        html.contains("id=\"node-news\"><div class=\"note "),
        "{html}"
    );
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
}

#[test]
fn a_removal_is_asked_first_and_made_once_with_the_node_of_the_account() {
    let (nodes, chat) = (scripted(), keeping());
    nodes.rewrite(|script| script.listed = Some(file()));
    let (mut page, seen) = run_over(at(with_others()), &nodes, &chat);
    let remove = form_of(removal(RemovalPress::Ask(NodePlace::First)));

    assert!(page.submit(remove, &[]));
    page.redraw();
    assert!(page.submit(form_of(removal(RemovalPress::Keep)), &[]));
    page.redraw();
    assert_eq!(nodes.calls(), []);
    let html = page.html();
    assert!(
        button_of(&html, remove).contains("autofocus=true"),
        "{html}"
    );

    assert!(page.submit(remove, &[]));
    page.redraw();
    assert!(page.submit(form_of(removal(RemovalPress::Confirm)), &[]));
    page.redraw();
    assert_eq!(
        nodes.calls(),
        [Call::RemoveNode(
            other("old.example.org").address().text().to_owned(),
            saved().address().text().to_owned(),
        )]
    );
    assert_eq!(
        seen.borrow().nodes.listed,
        [saved(), other("far.example.org")]
    );
    let html = page.html();
    assert!(html.contains("Node removed"), "{html}");
    // The button that was pressed is gone, so the title of the page has the
    // focus, read with the notice, and the button of the next row does not ask
    // for it.
    assert_title_has_the_focus(&html);
    assert!(
        !button_of(&html, remove).contains("autofocus=true"),
        "{html}"
    );
}

#[test]
fn the_page_names_the_node_that_was_removed() {
    assert_says(
        &saying(NodesNews::Removed(other("a.example.org"))),
        &[
            "Node removed",
            "From the next start, Pigeon Swarm does not check",
            "a.example.org:2049",
        ],
        &[
            "Nodo quitado",
            "Pigeon Swarm dejará de comprobar",
            "a.example.org:2049",
        ],
    );
}

#[test]
fn a_refused_write_says_not_removed_and_only_that_one_names_the_folder() {
    let written = saying(NodesNews::NotRemoved(NotRemoved::NotWritten));
    assert_says(
        &written,
        &[
            "The node was not removed",
            "Check that the profile folder is yours",
        ],
        &[
            "No se ha quitado el nodo",
            "Comprueba que la carpeta del perfil es tuya",
        ],
    );
    let refused = saying(NodesNews::NotRemoved(NotRemoved::Refused));
    assert_says(
        &refused,
        &["The node was not removed", "Nothing was changed."],
        &["No se ha quitado el nodo", "No se ha cambiado nada."],
    );
    let html = html_in(refused, Language::ENGLISH);
    assert!(!html.contains("folder"), "{html}");
    assert!(html.contains("old.example.org:2049"), "{html}");
}

#[test]
fn a_full_list_says_how_to_make_room_and_does_not_blame_the_folder() {
    let page = full(with_others());
    assert_says(
        &page,
        &[
            "Four nodes are already saved",
            "Go back to the list and remove one, then save this one.",
        ],
        &[
            "Ya hay cuatro nodos guardados",
            "Vuelve a la lista y quita uno; luego guarda este.",
        ],
    );
    let locked = full(locked(NodeEntryState::NoNode));
    assert_says(
        &locked,
        &["Four nodes are already saved on this device. Use one of them."],
        &["Ya hay cuatro nodos guardados en este dispositivo. Usa uno de ellos."],
    );
    for page in [page, locked] {
        let html = html_in(page, Language::ENGLISH);
        assert!(!html.contains("folder"), "{html}");
        assert!(!html.contains("class=\"field error\""), "{html}");
        assert!(html.contains("Check again"), "{html}");
    }
    // The control: a write that failed still names the folder.
    let problem = Some(NodeRefusal::NotSaved);
    let failed = form("new.example.org:2049", NodePhase::Typing { problem });
    assert_says(&failed, &["folder"], &["carpeta"]);
}

#[test]
fn a_save_that_the_full_list_refused_says_so_on_the_page() {
    let html = after_a_try(|script| {
        script.node_save = Some(NodeRefusal::ListFull);
        script.listed = Some(file());
    });
    assert!(html.contains("Four nodes are already saved"), "{html}");
}

/// The page after the node `new.example.org` was typed, checked and, when it
/// was reached, saved, over the answers of `change`.
fn after_a_try(change: impl FnOnce(&mut Script)) -> String {
    let (nodes, chat) = (scripted(), keeping());
    nodes.rewrite(change);
    let (mut page, _) = run_over(at(with_others()), &nodes, &chat);
    page.submit(form_of(ShellControl::NodeChange), &[]);
    page.redraw();
    let typed = (FieldForm::Node.field(), "new.example.org:2049");
    page.submit(FieldForm::Node.form(), &[typed]);
    page.redraw();
    page.submit(form_of(ShellControl::NodeUse), &[]);
    page.redraw();
    page.html()
}

#[test]
fn after_a_refused_save_the_notice_has_the_focus_of_the_button_that_is_gone() {
    for refusal in [NodeRefusal::ListFull, NodeRefusal::NotSaved] {
        let html = after_a_try(|script| {
            script.node_save = Some(refusal.clone());
            script.listed = Some(file());
        });
        assert_eq!(
            html.matches("autofocus=true").count(),
            1,
            "{refusal:?}: {html}"
        );
        assert!(
            html.contains("tabindex=\"-1\" autofocus=true><div class=\"note "),
            "{refusal:?}: {html}"
        );
    }
    // The control: a node that was not reached leaves the person in the form.
    let html = after_a_try(|script| script.node = Some(NodeRefusal::Unreachable));
    assert!(html.contains("class=\"note danger\""), "{html}");
    assert!(!html.contains("autofocus=true"), "{html}");
}

#[test]
fn after_a_save_the_title_has_the_focus_of_the_button_that_is_gone() {
    let saved_text = "Pigeon Swarm connects through this node the next time you unlock it.";
    let html = after_a_try(|_| {});
    assert!(html.contains(saved_text), "{html}");
    assert_title_has_the_focus(&html);

    // The same after the question about a node that answered with another id.
    let (nodes, chat) = (scripted(), keeping());
    let (mut page, _) = run_over(at(question()), &nodes, &chat);
    let ticked = (FieldForm::UseNew.field(), TICKED);
    page.submit(FieldForm::UseNew.form(), &[ticked]);
    page.redraw();
    let html = page.html();
    assert!(html.contains(saved_text), "{html}");
    assert_title_has_the_focus(&html);
}

#[test]
fn after_a_refused_save_the_address_is_not_drawn_as_wrong_and_has_no_hint() {
    for refusal in [NodeRefusal::ListFull, NodeRefusal::NotSaved] {
        let html = after_a_try(|script| {
            script.node_save = Some(refusal.clone());
            script.listed = Some(file());
        });
        assert!(
            html.contains("initial_value=\"new.example.org:2049\""),
            "{refusal:?}: {html}"
        );
        assert!(
            html.contains("<div class=\"field\">"),
            "{refusal:?}: {html}"
        );
        assert!(!html.contains("field error"), "{refusal:?}: {html}");
        assert!(!html.contains("field-help"), "{refusal:?}: {html}");
    }
    // The control: an address of a wrong form is, and the hint is there.
    let html = after_a_try(|script| script.node = Some(NodeRefusal::Name));
    assert!(html.contains("<div class=\"field error\">"), "{html}");
    assert!(
        html.contains("Letters, digits, hyphens and dots, then a colon and the port."),
        "{html}"
    );
}

#[test]
fn a_name_of_the_file_is_shown_as_text() {
    let named = |text: &str| {
        SavedNode::new(
            node_address("/dns/x.example.org/tcp/1/p2p/x"),
            text.to_owned(),
            NodeId::new(PLANTED_NODE_ID.to_owned()),
        )
    };
    assert_name_shows_text(|text| {
        let page = NodesPage {
            listed: vec![named(text)],
            ..locked(NodeEntryState::NoNode)
        };
        html_in(page, Language::ENGLISH)
    });
    assert_name_shows_text(|text| {
        let page = NodesPage {
            news: NodesNews::Removed(named(text)),
            ..listed(NodeCheck::Answered)
        };
        html_in(page, Language::ENGLISH)
    });
    assert_name_shows_text(|text| {
        let question = RemoveNode {
            node: named(text),
            removing: None,
        };
        let page = NodesPage {
            dialog: Some(Box::new(NodeQuestion::Remove(question))),
            ..listed(NodeCheck::Answered)
        };
        html_in(page, Language::ENGLISH)
    });
}
