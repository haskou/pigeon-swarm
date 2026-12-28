// SPDX-License-Identifier: AGPL-3.0-only
//! What the shell draws of a node that does not have the account: the ask, the
//! refusal and the question on the Nodes page, and the notice on every screen.

use std::rc::Rc;

use dioxus::core::{AttributeValue, Mutation};
use dioxus::prelude::Key as Pressed;
use pigeon_platform::utc_offset::UtcOffset;

use super::nodes::{at, form, inside_inert, keeping, listed, question, run_over, scripted};
use super::{Run, changed, held, open_with_two, say, sheet};
use crate::components::checkbox::TICKED;
use crate::model::account_at::{Without, first_sentence};
use crate::model::first_run::NodePhase;
use crate::model::shell::{
    Link, NewStep, NodeCheck, NodeQuestion, NodesPage, Op, OwnCard, Page, PortAnswer, Shell,
    ShellEvent, UserEvent,
};
use crate::port::account_at::{AccountAt, Elsewhere, OwnNodeSays};
use crate::port::chat::{CardFault, ChatEvent, LinkState, StartFault};
use crate::port::doubles::chat::{ChatCall, Waits};
use crate::port::doubles::{Call, node_address, reached_node};
use crate::port::first_run::{NodeRefusal, Tier};
use crate::screens::account_question::ABOUT_ID;
use crate::screens::shell::handlers::{FieldForm, QuestionPress, ShellControl};
use crate::test_probes::{
    asking_in_dialog, assert_name_shows_text, declarations, key_press, rule_body,
};
use crate::text::node_account::account as key;
use crate::text::shell::{nodes as page_key, notice};
use crate::text::{Language, first_run};

/// The name and port of the node the person wants to use.
const NEW: &str = "other.example.org:2049";

/// Why the person can be asked.
const REASONS: [Without; 3] = [Without::NotWorking, Without::NoneKnown, Without::NeitherHas];

/// The form about the node at [`NEW`], in the phase `phase` makes of it.
fn in_form(phase: impl FnOnce(crate::port::first_run::ReachedNode) -> NodePhase) -> Shell {
    at(form(NEW, phase(reached_node(NEW))))
}

/// The question about the new ID at `step`.
fn new_id_at(step: NewStep) -> Shell {
    let mut page: NodesPage = question();
    if let Some(NodeQuestion::UseNew(open)) = page.dialog.as_deref_mut() {
        open.step = step;
    }
    at(page)
}

/// The question over the form, asked for `why`.
pub(super) fn at_question(why: Without) -> Shell {
    in_form(|node| NodePhase::Deciding(node, why))
}

/// The question in the place of the one about the new ID.
pub(super) fn at_question_after_the_new_id() -> Shell {
    new_id_at(NewStep::Without(Without::NeitherHas))
}

/// `shell` after its node said that it does not have the account.
pub(super) fn lacking(mut shell: Shell) -> Shell {
    let said = ChatEvent::AccountAtOwnNode {
        node: node_address("/dns/mynode.example.org/tcp/2049/p2p/12D3KooWSavedNodeOfATest"),
        says: OwnNodeSays::NotHeld,
    };
    let _ = shell.apply(ShellEvent::Runtime(said));
    assert!(shell.node_lacks_account() || shell.link == closed());
    shell
}

/// The link of an open on a node that takes no new accounts.
const fn closed() -> Link {
    Link::OpenFailed(StartFault::RegistrationClosed)
}

/// The states of this module, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut states = vec![
        ("nodes form asked".to_owned(), in_form(NodePhase::Asking)),
        (
            "nodes question asked".to_owned(),
            new_id_at(NewStep::Asking(Op::new(3))),
        ),
        (
            "nodes question without the account".to_owned(),
            at_question_after_the_new_id(),
        ),
        (
            "node lacks the account".to_owned(),
            lacking(open_with_two()),
        ),
        (
            "node closed to new accounts".to_owned(),
            changed(open_with_two(), |shell| shell.link = closed()),
        ),
    ];
    for why in REASONS {
        states.push((format!("nodes form without {why:?}"), at_question(why)));
    }
    for refusal in [
        NodeRefusal::AccountElsewhere,
        NodeRefusal::AccountNotChecked,
    ] {
        let problem = Some(refusal);
        let name = format!("nodes form {problem:?}");
        states.push((name, at(form(NEW, NodePhase::Typing { problem }))));
    }
    states
}

/// The tag of the button that submits `form` in `html`.
#[track_caller]
fn button_of<'a>(html: &'a str, form: &str) -> &'a str {
    let at = html
        .find(&format!("form=\"{form}\""))
        .unwrap_or_else(|| panic!("no button for {form}: {html}"));
    let from = html[..at].rfind("<button").expect("a button");
    let end = html[at..].find('>').expect("its end");
    &html[from..at + end]
}

/// The id of the form of `control`.
fn form_of(control: ShellControl) -> &'static str {
    control.form().expect("a control with a fixed form")
}

#[test]
fn while_the_node_is_asked_the_form_says_so_and_can_be_left() {
    let html = Run::at(in_form(NodePhase::Asking)).html();
    assert_eq!(html.matches(&say(key::ASKING)).count(), 1, "{html}");
    let save = button_of(&html, form_of(ShellControl::NodeUse));
    assert!(save.contains("disabled=true"), "{save}");
    assert!(
        html.contains(&say(first_run::node::CHECKING_BUTTON)),
        "{html}"
    );
    let cancel = button_of(&html, form_of(ShellControl::NodeLeave));
    assert!(!cancel.contains("disabled"), "{cancel}");
    // The button that was pressed is off, so the text takes the focus.
    let text = "id=\"node-asking\" class=\"node-asking\" tabindex=\"-1\" autofocus=true>";
    assert!(html.contains(text), "{html}");
    // The text is there only while the node is asked.
    for phase in [
        NodePhase::Reached(reached_node(NEW)),
        NodePhase::Saving(reached_node(NEW)),
    ] {
        let html = Run::at(at(form(NEW, phase))).html();
        assert!(!html.contains(&say(key::ASKING)), "{html}");
    }
}

#[test]
fn while_the_node_of_the_new_id_is_asked_the_safe_button_works_and_has_the_focus() {
    let mut run = Run::at(new_id_at(NewStep::Asking(Op::new(3))));
    let html = run.html();
    assert_eq!(html.matches(&say(key::ASKING)).count(), 1, "{html}");
    let keep_control = ShellControl::NodeQuestion(QuestionPress::KeepSaved);
    let (asking, _) = asking_in_dialog(&html);
    assert!(asking.contains(form_of(keep_control)), "{asking}");
    assert!(
        asking.contains("aria-describedby=\"node-asking\""),
        "{asking}"
    );
    let used = button_of(&html, FieldForm::UseNew.form());
    assert!(used.contains("disabled=true"), "{used}");
    // A wait that can be left needs no way to the lock.
    let lock = form_of(ShellControl::Lock);
    let in_dialog = |html: &str| {
        let (_, dialog) = html.split_once("role=\"dialog\"").expect("the dialog");
        dialog.contains(&format!("form=\"{lock}\""))
    };
    assert!(!in_dialog(&html), "{html}");
    assert!(run.press(keep_control));
    assert!(!run.model().dialog_open());
    // The save that follows cannot be left, so its dialog has one.
    let saving = Run::at(new_id_at(NewStep::Saving(Op::new(3)))).html();
    assert!(in_dialog(&saving), "{saving}");
}

#[test]
fn the_safe_button_takes_the_focus_again_when_the_node_is_asked() {
    let mut run = Run::at(new_id_at(NewStep::Open));
    let changes = run.apply(ShellEvent::User(UserEvent::NodeNewConfirmed {
        ticked: true,
    }));
    assert!(changes.iter().any(|change| {
        matches!(change, Mutation::SetAttribute { name: "autofocus", value, .. }
            if *value == AttributeValue::Bool(true))
    }));
}

#[test]
fn a_refusal_in_the_question_about_the_new_id_has_the_focus() {
    let ask = Op::new(3);
    for (answer, title) in [
        (AccountAt::NotHeld(Elsewhere::Serves), key::REFUSED_TITLE),
        (AccountAt::NotChecked, key::UNCHECKED_TITLE),
    ] {
        let mut run = Run::at(new_id_at(NewStep::Asking(ask)));
        run.apply(ShellEvent::Port(PortAnswer::AccountAsked {
            op: ask,
            answer,
        }));
        let html = run.html();
        let (_, dialog) = html.split_once("role=\"dialog\"").expect("the dialog");
        // One element asks for the focus, and it holds the notice.
        assert_eq!(dialog.matches("autofocus").count(), 1, "{dialog}");
        let (_, focused) = dialog.split_once("autofocus").expect("the focus");
        let button = focused.find("<button").expect("a button");
        assert!(focused[..button].contains(&say(title)), "{dialog}");
    }
    // While nothing was refused the safe button has it.
    let html = Run::at(new_id_at(NewStep::Open)).html();
    let (asking, safe) = asking_in_dialog(&html);
    assert!(safe, "{asking}");
}

#[test]
fn a_node_that_is_not_saved_is_said_first_and_its_address_is_not_wrong() {
    for (refusal, title, text, staying) in [
        (
            NodeRefusal::AccountElsewhere,
            key::REFUSED_TITLE,
            key::REFUSED_TEXT,
            false,
        ),
        (
            NodeRefusal::AccountNotChecked,
            key::UNCHECKED_TITLE,
            key::UNCHECKED_TEXT,
            true,
        ),
    ] {
        let problem = Some(refusal);
        let html = Run::at(at(form(NEW, NodePhase::Typing { problem }))).html();
        for words in [title, text] {
            assert_eq!(html.matches(&say(words)).count(), 1, "{html}");
        }
        assert!(!html.contains("aria-invalid=\"true\""), "{html}");
        assert!(html.contains(&format!("value=\"{NEW}\"")), "{html}");
        assert!(html.contains(&say(page_key::CHECK_AGAIN)), "{html}");
        // The refusal says itself what to do about the current node.
        let stays = html.contains(&say(page_key::STAYING_TITLE));
        assert_eq!(stays, staying, "{html}");
    }
}

#[test]
fn the_question_says_why_and_what_using_the_node_means() {
    for why in REASONS {
        let html = Run::at(at_question(why)).html();
        let dialog = html.find("role=\"dialog\"").expect("the question");
        assert!(!inside_inert(&html, dialog), "{html}");
        let dialog = &html[dialog..];
        for words in [
            key::QUESTION_TITLE,
            first_sentence(why),
            key::QUESTION_TEXT,
            key::QUESTION_MORE,
            key::QUESTION_BOX,
            key::QUESTION_USE,
        ] {
            assert_eq!(dialog.matches(&say(words)).count(), 1, "{why:?}: {dialog}");
        }
        for other in REASONS.into_iter().filter(|other| *other != why) {
            assert!(!dialog.contains(&say(first_sentence(other))), "{dialog}");
        }
        // The node is named in its box, never in the title or on a button.
        assert_eq!(dialog.matches(NEW).count(), 1, "{dialog}");
        assert!(
            html.contains(&format!("aria-describedby=\"{ABOUT_ID}\"")),
            "{html}"
        );
        assert!(html.contains("class=\"dialog scrolls\""), "{html}");
        // The box is empty and the button off until it is ticked.
        assert!(dialog.contains("class=\"stack gated\""), "{dialog}");
        assert!(!dialog.contains("checked"), "{dialog}");
    }
}

#[test]
fn cancel_has_the_focus_and_escape_means_the_same() {
    for shell in [
        at_question(Without::NotWorking),
        at_question_after_the_new_id(),
    ] {
        let mut run = Run::at(shell.clone());
        let html = run.html();
        assert_eq!(html.matches("role=\"dialog\"").count(), 1, "{html}");
        let (asking, closes) = asking_in_dialog(&html);
        assert!(closes, "{asking}");
        run.page.send("keydown", 0, key_press(Pressed::Escape));
        assert!(!run.model().dialog_open());
        let mut run = Run::at(shell);
        assert!(run.press(ShellControl::NodeQuestion(QuestionPress::StopWithout)));
        assert!(!run.model().dialog_open());
    }
}

#[test]
fn the_node_is_shown_as_text_in_the_question() {
    assert_name_shows_text(|text| {
        let node = reached_node(text);
        let phase = NodePhase::Deciding(node, Without::NoneKnown);
        Run::at(at(form("typed", phase))).html()
    });
}

/// The writes of a node that `nodes` and `chat` were asked for.
fn writes(
    nodes: &crate::port::doubles::ScriptedBackend,
    chat: &crate::port::doubles::chat::ChatDouble,
) -> usize {
    let kept = |call: &&ChatCall| matches!(call, ChatCall::KeepNode(_));
    nodes.count(|call| matches!(call, Call::SaveNode(_))) + chat.calls().iter().filter(kept).count()
}

#[test]
fn the_page_saves_a_node_without_the_account_only_with_the_tick() {
    let (nodes, chat) = (scripted(), keeping());
    let answer = AccountAt::NotHeld(Elsewhere::NotServing);
    chat.rewrite(|script| script.account_at = answer);
    let (mut page, seen) = run_over(in_form(NodePhase::Reached), &nodes, &chat);
    assert!(page.submit(form_of(ShellControl::NodeUse), &[]));
    page.redraw();
    let asked = ChatCall::AccountAt(reached_node(NEW));
    assert_eq!(
        chat.calls().iter().filter(|call| **call == asked).count(),
        1
    );
    assert!(seen.borrow().nodes.without().is_some());
    let used = FieldForm::UseWithout;
    page.submit(used.form(), &[]);
    page.redraw();
    assert_eq!(writes(&nodes, &chat), 0);
    page.submit(used.form(), &[(used.field(), TICKED)]);
    page.redraw();
    assert_eq!(writes(&nodes, &chat), 2);
    assert!(!seen.borrow().dialog_open());
}

#[test]
fn the_page_saves_nothing_when_the_node_is_refused_or_not_checked() {
    for answer in [AccountAt::NotHeld(Elsewhere::Serves), AccountAt::NotChecked] {
        let (nodes, chat) = (scripted(), keeping());
        chat.rewrite(|script| script.account_at = answer);
        let (mut page, _) = run_over(in_form(NodePhase::Reached), &nodes, &chat);
        page.submit(form_of(ShellControl::NodeUse), &[]);
        page.redraw();
        assert_eq!(writes(&nodes, &chat), 0, "{answer:?}");
    }
}

#[test]
fn an_answer_that_comes_after_cancel_saves_nothing() {
    let (nodes, chat) = (scripted(), keeping());
    chat.rewrite(|script| script.waits = Waits::Ask);
    let (mut page, seen) = run_over(in_form(NodePhase::Reached), &nodes, &chat);
    page.submit(form_of(ShellControl::NodeUse), &[]);
    page.redraw();
    assert!(page.html().contains(&say(key::ASKING)));
    assert!(page.submit(form_of(ShellControl::NodeLeave), &[]));
    page.redraw();
    chat.end_the_ask(AccountAt::Held);
    page.redraw();
    assert_eq!(seen.borrow().nodes.change, None);
    assert_eq!(writes(&nodes, &chat), 0);
}

#[test]
fn every_screen_shows_the_notice_while_the_node_lacks_the_account_and_none_does_before() {
    let title = say(key::MISSING_TITLE);
    let states = super::language::every_state();
    assert!(states.len() > 50, "{}", states.len());
    for (name, shell) in states {
        if shell.node_lacks_account() || shell.link == closed() {
            continue;
        }
        let quiet = Run::at(shell.clone()).html();
        assert!(!quiet.contains(&title), "{name}: {quiet}");
        let html = Run::at(lacking(shell)).html();
        let top = html.find("class=\"top-row\"").expect("the top row");
        let row = &html[top..html.find("class=\"shell-body\"").expect("the body")];
        assert_eq!(row.matches(&title).count(), 1, "{name}: {html}");
        assert!(row.contains(&say(key::MISSING_TEXT)), "{name}: {html}");
    }
}

#[test]
fn the_notice_has_one_button_to_the_nodes_page_which_that_page_does_not_have() {
    let mut run = Run::at(lacking(open_with_two()));
    let form = form_of(ShellControl::BannerNodes);
    assert_eq!(run.html().matches("shell-banner-nodes").count(), 2);
    assert!(run.press(ShellControl::BannerNodes));
    let page = run.model().settings.map(|settings| settings.page);
    assert_eq!(page, Some(Page::Nodes));
    assert!(!run.page.shows_id(form));
    assert!(run.html().contains(&say(key::MISSING_TITLE)));
}

#[test]
fn a_node_that_serves_a_part_and_lacks_the_account_has_one_notice() {
    let shell = changed(open_with_two(), |shell| {
        shell.link = Link::Open(LinkState::Partly);
    });
    let partly = say(notice::PARTLY_TITLE);
    assert!(Run::at(shell.clone()).html().contains(&partly));
    let html = Run::at(lacking(shell)).html();
    assert!(!html.contains(&partly), "{html}");
}

#[test]
fn a_closed_node_has_its_own_notice_with_both_ways_and_no_other() {
    let shell = lacking(changed(open_with_two(), |shell| shell.link = closed()));
    let mut run = Run::at(shell);
    let html = run.html();
    for words in [key::CLOSED_TITLE, key::CLOSED_TEXT] {
        assert_eq!(html.matches(&say(words)).count(), 1, "{html}");
    }
    assert!(!html.contains(&say(key::MISSING_TITLE)), "{html}");
    for control in [ShellControl::RetryStart, ShellControl::BannerNodes] {
        assert!(run.page.shows_id(form_of(control)), "{html}");
        button_of(&html, form_of(control));
    }
    assert!(run.press(ShellControl::BannerNodes));
    let page = run.model().settings.map(|settings| settings.page);
    assert_eq!(page, Some(Page::Nodes));
}

#[test]
fn the_own_card_does_not_say_try_later_while_the_node_lacks_the_account() {
    for fault in [CardFault::Refused, CardFault::KeysNotConfirmed] {
        let mut shell = open_with_two();
        let _ = shell.apply(ShellEvent::User(UserEvent::AddPressed));
        shell.card = OwnCard::Failed(fault);
        let later = say(notice::TRY_LATER_TEXT);
        assert!(Run::at(shell.clone()).html().contains(&later), "{fault:?}");
        let html = Run::at(lacking(shell)).html();
        assert!(!html.contains(&later), "{fault:?}: {html}");
        // Once in the top row and once in the place of the card.
        assert_eq!(html.matches(&say(key::MISSING_TITLE)).count(), 2, "{html}");
    }
}

#[test]
fn the_question_and_the_notice_speak_spanish() {
    let spanish = |shell| {
        Run::in_language(
            shell,
            held(),
            Some(Tier::SystemLogin),
            UtcOffset::UTC,
            crate::test_probes::catalogue().0,
            Language::SPANISH,
        )
        .html()
    };
    let html = spanish(at_question(Without::NoneKnown));
    assert!(html.contains("¿Usar este nodo sin tu cuenta?"), "{html}");
    assert!(html.contains("Usar este nodo de todos modos"), "{html}");
    let html = spanish(lacking(open_with_two()));
    assert!(
        html.contains("Tu nodo dice que no tiene tu cuenta"),
        "{html}"
    );
}

#[test]
fn a_check_of_the_page_asks_nothing_about_the_account() {
    let (nodes, chat) = (scripted(), keeping());
    let (mut page, _) = run_over(at(listed(NodeCheck::Answered)), &nodes, &chat);
    page.submit(form_of(ShellControl::NodeChange), &[]);
    page.redraw();
    let typed = FieldForm::Node;
    page.submit(typed.form(), &[(typed.field(), NEW)]);
    page.redraw();
    assert!(nodes.count(|call| matches!(call, Call::ReachNodeKeeping(..))) >= 1);
    let asks = |call: &ChatCall| matches!(call, ChatCall::AccountAt(_));
    assert!(!Rc::clone(&chat).calls().iter().any(asks));
}

#[test]
fn in_a_very_low_window_the_whole_question_scrolls() {
    let sheet = sheet();
    let (_, low) = sheet
        .split_once("@media (max-height: 400px) {")
        .expect("the rules of a very low window");
    for (selector, wanted) in [
        (".dialog.scrolls", &["flex: none", "max-height: none"][..]),
        (".dialog.scrolls .dialog-body", &["overflow: visible"]),
    ] {
        let body = rule_body(low, selector).unwrap_or_else(|| panic!("no rule of {selector}"));
        assert_eq!(declarations(&body), wanted, "{selector}");
    }
}

/// Seen in a window of 960 by 640 and of 480 by 320 on `WebKitGTK`.
#[test]
fn the_way_back_and_the_reason_of_a_refusal_come_into_sight() {
    let sheet = sheet();
    for (selectors, wanted) in [
        (
            ".window:has(.node-asking),\n.settings-main:has(.node-asking, .asked-again),\n\
             .dialog-layer:has(.node-asking, .asked-again),\n\
             .dialog.scrolls .dialog-body:has(.node-asking, .asked-again) {",
            "scroll-snap-type: y mandatory;",
        ),
        (
            ".dialog:has(.node-asking, .asked-again) {",
            "overflow: clip;",
        ),
        // For a moment only: the person scrolls freely after it.
        (
            ".node-asking + .actions,\n.dialog:has(.node-asking) .dialog-foot,\n\
             .dialog.scrolls .node-asking,\n.asked-again {",
            "animation: way-back-in-sight 0.4s;",
        ),
        ("@keyframes way-back-in-sight {", "scroll-snap-align: end;"),
    ] {
        let after = sheet.split_once(selectors);
        let rule = after.and_then(|(_, rest)| rest.split_once('}'));
        assert!(
            rule.is_some_and(|(body, _)| body.contains(wanted)),
            "{selectors}: {rule:?}"
        );
    }
    // The buttons come right after the text, as the rule of them needs.
    let html = Run::at(in_form(NodePhase::Asking)).html();
    let after = html.split_once(&say(key::ASKING)).expect("the text").1;
    assert!(after.starts_with("</p><div class=\"actions\">"), "{html}");
}
