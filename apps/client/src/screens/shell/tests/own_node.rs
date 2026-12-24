// SPDX-License-Identifier: AGPL-3.0-only
//! The banner that says another node answers at the address of the saved one,
//! on every screen of the shell, and its way to the Nodes page.

use std::collections::VecDeque;
use std::rc::Rc;

use pigeon_platform::utc_offset::UtcOffset;

use super::nodes::{at_question, inside_inert};
use super::{Run, drawn, held, open_with_two, say};
use crate::model::shell::strings::nodes::BANNER;
use crate::model::shell::{Outcome, Page, Shell, ShellEvent, UserEvent};
use crate::port::chat::{ChatEvent, NodeAnswer};
use crate::port::doubles::chat::ChatScript;
use crate::port::doubles::node_address;
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::ShellControl;
use crate::test_probes::assert_name_shows_text;
use crate::text::Language;
use crate::text::history::settings::MENU_NODE;

/// The name and port of the saved node.
const NAME: &str = "mynode.example.org:2049";

/// The report that another node answers for the saved node called `name`.
fn report(name: &str, answer: NodeAnswer) -> ChatEvent {
    ChatEvent::OwnNode {
        node: node_address("/dns/mynode.example.org/tcp/2049/p2p/12D3KooWSavedNodeOfATest"),
        name_and_port: name.to_owned(),
        answer,
    }
}

/// `shell` after another node answered for the saved node called `name`.
fn named(mut shell: Shell, name: &str) -> Shell {
    let event = ShellEvent::Runtime(report(name, NodeAnswer::Another));
    // A state that waits for a read asks for it now.
    assert!(matches!(shell.apply(event), Outcome::Moved(_)));
    shell
}

/// `shell` after another node answered for the saved node.
pub(super) fn replaced(shell: Shell) -> Shell {
    named(shell, NAME)
}

/// The title of the banner, as the page draws it.
const TITLE: &str = "A different node answered for <bdi>mynode.example.org:2049</bdi>";

/// The sentence of the banner.
const TEXT: &str = "Pigeon Swarm did not use it. Open Settings, Nodes.";

/// The states of the pages of the settings, by name.
fn settings_states() -> Vec<(String, Shell)> {
    let mut states = super::account::states();
    states.extend(super::devices::states());
    states.extend(super::nodes::states());
    states.extend(super::history::states());
    states
}

#[test]
fn every_screen_shows_the_banner_while_another_node_answers_and_none_does_before() {
    let mut states = super::language::every_state();
    states.extend(settings_states());
    assert!(states.len() > 50, "{}", states.len());
    for (name, shell) in states {
        if shell.own_node.banner().is_some() {
            continue;
        }
        let quiet = Run::at(shell.clone()).html();
        assert!(!quiet.contains(TITLE), "{name}: {quiet}");
        let html = Run::at(replaced(shell)).html();
        assert_eq!(html.matches(TITLE).count(), 1, "{name}: {html}");
        assert!(html.contains(TEXT), "{name}: {html}");
    }
}

#[test]
fn the_banner_is_a_danger_notice_in_the_top_row_with_no_close_control() {
    let html = Run::at(replaced(open_with_two())).html();
    let top = html.find("class=\"top-row\"").expect("the top row");
    let body = html.find("class=\"shell-body\"").expect("the body");
    let row = &html[top..body];
    assert!(row.contains("class=\"note danger\" role=\"note\""), "{row}");
    assert!(row.contains(&drawn(BANNER.title, NAME)), "{row}");
    assert!(row.contains(&drawn(BANNER.text, NAME)), "{row}");
    // Its one control is the way to the Nodes page.
    assert_eq!(row.matches("<button").count(), 1, "{row}");
    assert!(row.contains(&say(MENU_NODE)), "{row}");
}

#[test]
fn the_banner_speaks_spanish() {
    let html = Run::in_language(
        replaced(open_with_two()),
        held(),
        Some(Tier::SystemLogin),
        UtcOffset::UTC,
        crate::test_probes::catalogue().0,
        Language::SPANISH,
    )
    .html();
    assert!(
        html.contains("Respondió otro nodo en <bdi>mynode.example.org:2049</bdi>"),
        "{html}"
    );
    assert!(
        html.contains("Pigeon Swarm no lo usó. Abre Ajustes, Nodos."),
        "{html}"
    );
}

#[test]
fn the_report_of_the_runtime_shows_the_banner_and_its_next_one_ends_it() {
    let shown = |events: Vec<ChatEvent>| {
        let script = ChatScript {
            events: VecDeque::from(events),
            ..held()
        };
        Run::with(Shell::new(), script, Some(Tier::SystemLogin)).html()
    };
    let another = report(NAME, NodeAnswer::Another);
    assert!(shown(vec![another.clone()]).contains(TITLE));
    assert!(!shown(vec![another, report(NAME, NodeAnswer::Itself)]).contains(TITLE));
}

#[test]
fn the_button_of_the_banner_opens_the_nodes_page_where_it_is_not_shown() {
    let mut run = Run::at(replaced(open_with_two()));
    let form = ShellControl::BannerNodes.form().expect("form");
    assert!(run.page.shows_id(form));
    assert!(run.press(ShellControl::BannerNodes));
    assert_eq!(
        run.model().settings.map(|settings| settings.page),
        Some(Page::Nodes)
    );
    assert!(!run.page.shows_id(form));
    // The banner itself stays.
    assert!(run.html().contains(TITLE), "{}", run.html());
}

#[test]
fn the_button_of_the_banner_takes_no_press_behind_a_dialog() {
    let button = |html: &str| {
        html.find("form=\"shell-banner-nodes\"")
            .unwrap_or_else(|| panic!("no button: {html}"))
    };
    let open = Run::at(replaced(open_with_two())).html();
    assert!(!inside_inert(&open, button(&open)), "{open}");
    let mut adding = replaced(open_with_two());
    let _: Outcome = adding.apply(ShellEvent::User(UserEvent::AddPressed));
    assert!(adding.dialog_open());
    let covered = Run::at(adding).html();
    assert!(inside_inert(&covered, button(&covered)), "{covered}");
    // The question of the Nodes page: the page has no such button at all.
    let question = Run::at(replaced(at_question())).html();
    assert!(!question.contains("shell-banner-nodes"), "{question}");
}

#[test]
fn the_name_of_the_node_is_shown_as_text() {
    assert_name_shows_text(|name| Run::at(named(open_with_two(), name)).html());
}

#[test]
fn the_banner_asks_nothing_of_the_backend() {
    let chat = |shell| Rc::clone(&Run::at(shell).chat).calls();
    assert_eq!(chat(replaced(open_with_two())), chat(open_with_two()));
}
