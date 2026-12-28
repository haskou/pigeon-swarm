// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog: see-through or opaque, with the backdrop and the close button
//! as submit buttons of the safe action, Escape as the safe answer through
//! the key listener of the dialog, and the focus that goes back to the opener.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::core::Mutation;
use dioxus::prelude::*;

use crate::components::action::{ActionButton, ActionForm};
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog, EscapeScope, Opener, inert, use_focus_return};
use crate::test_probes::{Page, key_press, msg, render};

fn dialog(backdrop: Backdrop) -> String {
    render(move || {
        rsx! {
            Dialog {
                title: msg("Stop setting up your account?"),
                backdrop,
                dismiss: "cancel-keep-going",
                on_escape: |()| {},
                actions: rsx! {
                    ActionButton { form: "cancel-stop", kind: ButtonKind::Neutral, label: msg("Stop setup") }
                    ActionButton {
                        form: "cancel-keep-going",
                        kind: ButtonKind::Primary,
                        label: msg("Keep going"),
                        autofocus: true,
                    }
                },
                p { "The seed on this screen will be discarded." }
            }
        }
    })
}

#[test]
fn a_see_through_dialog_has_the_plain_layer() {
    let html = dialog(Backdrop::SeeThrough);
    assert!(
        html.starts_with("<div class=\"dialog-layer\" tabindex=\"-1\">"),
        "{html}"
    );
}

#[test]
fn an_opaque_dialog_has_the_opaque_layer() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.starts_with("<div class=\"dialog-layer opaque\" tabindex=\"-1\">"),
        "{html}"
    );
}

#[test]
fn the_backdrop_submits_the_form_of_the_safe_action() {
    for backdrop in [Backdrop::SeeThrough, Backdrop::Opaque] {
        let html = dialog(backdrop);
        assert!(
            html.contains(
                "<button class=\"dialog-backdrop\" type=\"submit\" form=\"cancel-keep-going\" tabindex=\"-1\" aria-hidden=\"true\"></button>"
            ),
            "{html}"
        );
    }
}

#[test]
fn the_close_button_submits_the_form_of_the_safe_action_and_has_a_name() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.contains(
            "<button class=\"icon-button\" type=\"submit\" form=\"cancel-keep-going\" aria-label=\"Close\">"
        ),
        "{html}"
    );
}

#[test]
fn the_dialog_is_named_by_its_title() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.contains(
            "<section class=\"dialog\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"dialog-title\">"
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<h2 class=\"dialog-title\" id=\"dialog-title\">Stop setting up your account?</h2>"
        ),
        "{html}"
    );
}

#[test]
fn the_body_and_the_actions_are_drawn_in_their_parts() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.contains(
            "<div class=\"dialog-body\"><p>The seed on this screen will be discarded.</p></div>"
        ),
        "{html}"
    );
    let foot = html
        .split("<footer class=\"dialog-foot\">")
        .nth(1)
        .expect("the foot of the dialog");
    let stop = foot.find("Stop setup").expect("the first action");
    let keep = foot.find("Keep going").expect("the second action");
    assert!(
        stop < keep,
        "the actions keep the order they were given in: {foot}"
    );
}

#[test]
fn only_the_action_the_screen_chose_asks_for_the_focus() {
    let html = dialog(Backdrop::Opaque);
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    assert!(
        html.contains("form=\"cancel-keep-going\" autofocus=true"),
        "{html}"
    );
}

/// A page with one dialog whose Escape counts into `escapes`.
fn counting(escapes: &Rc<Cell<u32>>) -> Page {
    let escapes = Rc::clone(escapes);
    Page::open(move || {
        let escapes = Rc::clone(&escapes);
        rsx! {
            Dialog {
                title: msg("Use password only?"),
                backdrop: Backdrop::SeeThrough,
                dismiss: "lower-cancel",
                on_escape: move |()| escapes.set(escapes.get() + 1),
                actions: rsx! { "actions" },
                p { "body" }
            }
        }
    })
}

#[test]
fn a_dialog_listens_for_the_key_down_and_for_nothing_else() {
    // The key listener of the dialog: the page script drops every key but
    // Escape before it sends anything.
    let escapes = Rc::new(Cell::new(0));
    let page = counting(&escapes);
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["keydown"]
    );
    assert_eq!(page.listener_count("keydown"), 1);
}

#[test]
fn escape_takes_the_safe_answer_and_no_other_key_does() {
    let escapes = Rc::new(Cell::new(0));
    let mut page = counting(&escapes);
    for other in [
        Key::Enter,
        Key::Character("y".to_owned()),
        Key::Tab,
        Key::Backspace,
    ] {
        page.send("keydown", 0, key_press(other));
    }
    assert_eq!(escapes.get(), 0, "a key that is not Escape answered");
    page.send("keydown", 0, key_press(Key::Escape));
    assert_eq!(escapes.get(), 1, "Escape did not take the safe answer once");
}

/// A page with one Escape scope, active or not, whose Escape counts into
/// `escapes`.
fn scoped(escapes: &Rc<Cell<u32>>, active: bool) -> Page {
    let escapes = Rc::clone(escapes);
    Page::open(move || {
        let escapes = Rc::clone(&escapes);
        rsx! {
            EscapeScope {
                active,
                on_escape: move |()| escapes.set(escapes.get() + 1),
                p { "screen" }
            }
        }
    })
}

#[test]
fn the_escape_scope_takes_escape_and_no_other_key_while_it_is_active() {
    let escapes = Rc::new(Cell::new(0));
    let mut page = scoped(&escapes, true);
    assert_eq!(page.listener_count("keydown"), 1);
    for other in [Key::Enter, Key::Character("y".to_owned()), Key::Tab] {
        page.send("keydown", 0, key_press(other));
    }
    assert_eq!(escapes.get(), 0, "a key that is not Escape answered");
    page.send("keydown", 0, key_press(Key::Escape));
    assert_eq!(escapes.get(), 1);
}

#[test]
fn an_escape_scope_that_is_not_active_answers_nothing() {
    // A dialog is open over the screen: its own listener answers Escape, and
    // the scope under it must stay silent.
    let escapes = Rc::new(Cell::new(0));
    let mut page = scoped(&escapes, false);
    page.send("keydown", 0, key_press(Key::Escape));
    assert_eq!(escapes.get(), 0, "an inactive scope answered Escape");
}

#[test]
fn the_escape_scope_takes_the_focus_when_it_is_drawn() {
    let escapes = Rc::new(Cell::new(0));
    let html = scoped(&escapes, true).html();
    assert!(
        html.contains("<div class=\"escape-scope\" tabindex=\"-1\" autofocus=true>"),
        "{html}"
    );
}

#[test]
fn an_escape_scope_drawn_under_an_open_dialog_asks_for_the_focus_only_after_it_was_active() {
    let mut page = Page::open(|| {
        let mut asked = use_signal(|| true);
        rsx! {
            ActionForm { id: "toggle", onsubmit: move |_| asked.toggle() }
            EscapeScope { active: !asked(), on_escape: |()| {}, p { "screen" } }
        }
    });
    let asks = |page: &Page| {
        page.html()
            .contains("class=\"escape-scope\" tabindex=\"-1\" autofocus=true")
    };
    assert!(!asks(&page), "it took the focus from the open dialog");
    page.submit("toggle", &[]);
    assert!(asks(&page), "the dialog closed");
    page.submit("toggle", &[]);
    assert!(asks(&page), "a dialog that opens later changes nothing");
}

/// One flow in a page: "open" opens a dialog and "close" closes it. The
/// control "open" is an [`Opener`], so the focus goes back to it.
fn flow() -> Element {
    let mut open = use_signal(|| false);
    let focus = use_focus_return(open());
    use_context_provider(|| focus);
    rsx! {
        ActionForm {
            id: "open",
            onsubmit: move |_| {
                focus.pressed(Some("open"));
                open.set(true);
            },
        }
        ActionForm {
            id: "other",
            onsubmit: move |_| focus.pressed(Some("other")),
        }
        ActionForm { id: "close", onsubmit: move |_| open.set(false) }
        // A control inside the dialog, and an answer that opens the next
        // dialog with no press.
        ActionForm {
            id: "confirm",
            onsubmit: move |_| {
                focus.pressed(Some("confirm"));
                open.set(false);
            },
        }
        ActionForm { id: "answer", onsubmit: move |_| open.set(true) }
        div { "inert": inert(open()),
            Opener { form: "open", kind: ButtonKind::Primary, label: msg("Open") }
            Opener { form: "other", kind: ButtonKind::Ghost, label: msg("Other") }
        }
        if open() {
            Dialog {
                title: msg("Question"),
                backdrop: Backdrop::SeeThrough,
                dismiss: "close",
                on_escape: |()| {},
                actions: rsx! {
                    ActionButton { form: "close", kind: ButtonKind::Primary, label: msg("Close") }
                },
                p { "body" }
            }
        }
    }
}

/// Draws the page again until the draw is final: the focus memory writes
/// what the controls read while the root is drawn.
fn settle(page: &mut Page) -> Vec<Mutation> {
    page.redraw()
}

#[test]
fn the_page_never_writes_inert_as_false_before_or_after_a_dialog() {
    let mut page = Page::open(flow);
    assert_eq!(page.inert_set_to_false(), 0);
    page.submit("open", &[]);
    settle(&mut page);
    page.submit("close", &[]);
    settle(&mut page);
    assert_eq!(page.inert_set_to_false(), 0);
    assert!(page.inert_write_count() > 0, "the page never wrote inert");
}

#[test]
fn a_plain_boolean_inert_is_caught_by_the_check_of_the_page_writes() {
    // The control of the check above: the attribute as a boolean, which the
    // page script writes as the text `false`, is seen.
    let page = Page::open(|| rsx! { div { inert: false } });
    assert_eq!(page.inert_set_to_false(), 1);
    let page = Page::open(|| rsx! { div { "inert": Some("false") } });
    assert_eq!(page.inert_set_to_false(), 1);
    let page = Page::open(|| rsx! { div { "inert": inert(false) } });
    assert_eq!(page.inert_set_to_false(), 0);
}

#[test]
fn the_control_that_opened_a_dialog_takes_the_focus_back_when_it_closes() {
    let mut page = Page::open(flow);
    assert!(!page.html().contains("autofocus"), "{}", page.html());
    page.submit("open", &[]);
    settle(&mut page);
    assert!(page.html().contains("inert=\"true\""), "{}", page.html());
    page.submit("close", &[]);
    let edits = settle(&mut page);
    let html = page.html();
    assert!(!html.contains("inert"), "{html}");
    // Exactly one control asks for the focus, and it is the one that opened
    // the dialog.
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    let open = html.find("Open</button>").expect("the opener");
    assert!(
        html[..open].ends_with("autofocus=true>"),
        "the opener is not the one that takes the focus: {html}"
    );
    // The page inserts it again: the focus goes to a new element only.
    assert!(
        edits
            .iter()
            .any(|edit| matches!(edit, Mutation::LoadTemplate { .. })),
        "no control was inserted again: {edits:?}"
    );
}

#[test]
fn a_press_after_the_close_ends_the_return_of_the_focus() {
    let mut page = Page::open(flow);
    page.submit("open", &[]);
    settle(&mut page);
    page.submit("close", &[]);
    settle(&mut page);
    page.submit("other", &[]);
    settle(&mut page);
    assert!(!page.html().contains("autofocus"), "{}", page.html());
}

#[test]
fn a_second_dialog_returns_the_focus_to_its_own_opener() {
    let mut page = Page::open(flow);
    page.submit("open", &[]);
    settle(&mut page);
    page.submit("close", &[]);
    settle(&mut page);
    page.submit("other", &[]);
    settle(&mut page);
    page.submit("open", &[]);
    settle(&mut page);
    page.submit("close", &[]);
    settle(&mut page);
    let html = page.html();
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    assert!(
        html[..html.find("Open</button>").expect("the opener")].ends_with("autofocus=true>"),
        "{html}"
    );
}

#[test]
fn a_dialog_that_follows_a_dialog_gives_the_focus_to_the_control_behind_both() {
    let mut page = Page::open(flow);
    for form in ["open", "confirm", "answer", "close"] {
        page.submit(form, &[]);
        settle(&mut page);
    }
    let html = page.html();
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    assert!(
        html[..html.find("Open</button>").expect("the opener")].ends_with("autofocus=true>"),
        "{html}"
    );
}

/// The title asks for the focus, as a new element of the page.
const TITLE_ASKS: &str =
    "<h2 class=\"dialog-title\" id=\"dialog-title\" tabindex=\"-1\" autofocus=true>";

#[test]
fn the_title_takes_the_focus_when_the_dialog_goes_to_another_step_and_not_before() {
    let mut page = Page::open(|| {
        let mut step = use_signal(|| 0);
        rsx! {
            ActionForm { id: "next", onsubmit: move |_| step += 1 }
            ActionForm { id: "first", onsubmit: move |_| step.set(0) }
            Dialog {
                title: msg("Question"),
                backdrop: Backdrop::SeeThrough,
                dismiss: "close",
                on_escape: |()| {},
                step: step(),
                actions: rsx! {},
                p { "body" }
            }
        }
    });
    assert!(!page.html().contains("autofocus"), "{}", page.html());
    // The way back to the first step asks as well: its control went away.
    for form in ["next", "next", "first"] {
        page.submit(form, &[]);
        assert!(page.html().contains(TITLE_ASKS), "{form}: {}", page.html());
        assert!(
            page.last_changes()
                .iter()
                .any(|edit| matches!(edit, Mutation::LoadTemplate { .. })),
            "{form}: the title is not a new element"
        );
        // Another draw of the same step inserts nothing.
        let again = page.redraw();
        assert!(again.is_empty(), "{form}: {again:?}");
    }
}

#[test]
fn a_control_outside_a_flow_takes_no_focus() {
    let html = render(|| {
        rsx! {
            Opener { form: "open", kind: ButtonKind::Primary, label: msg("Open") }
        }
    });
    assert!(!html.contains("autofocus"), "{html}");
}

#[test]
fn a_body_that_scrolls_is_reached_with_tab_and_named_by_the_title() {
    let html = render(|| {
        rsx! {
            Dialog {
                title: msg("Delete this contact?"),
                backdrop: Backdrop::SeeThrough,
                dismiss: "keep",
                on_escape: |()| {},
                scrolls: true,
                p { "The chat goes too." }
            }
        }
    });
    assert!(html.contains("class=\"dialog scrolls\""), "{html}");
    assert!(
        html.contains(
            "<div class=\"dialog-body\" role=\"group\" tabindex=\"0\" aria-labelledby=\"dialog-title\"><p>The chat goes too.</p></div>"
        ),
        "{html}"
    );
}
