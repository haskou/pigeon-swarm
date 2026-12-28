// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog: a question over the screen, with the safe answer easy to reach.
//!
//! - The backdrop and the close button are submit buttons of the form of the
//!   safe action (`dismiss`), so a click outside the dialog and a press on the
//!   cross both take the safe answer, with no click listener.
//! - Escape takes the safe answer too, through the key listener of the dialog,
//!   set here on its layer. The page script drops every key but Escape before
//!   it sends anything (security rules of the desktop client, rule 15), so the
//!   listener hears no character of a field.
//! - An opaque backdrop hides everything under the dialog. The dialog over a
//!   seed uses it, so the seed cannot be read or captured from the dialog.
//! - The screen behind a dialog is inert (the screen sets the `inert`
//!   attribute on the layer behind, with [`inert`]): nothing in it takes the
//!   focus or a press, so Tab reaches nothing behind the dialog. After the last
//!   control it leaves the page for one press, as it does in a browser, and
//!   comes back into the dialog. The screen gives the safe button of the foot
//!   `autofocus`, and the page script gives the focus to it when the dialog
//!   appears: an engine may obey that attribute only once in the life of a
//!   page. Nothing is confirmed by a timer.
//! - A screen whose cancel control opens a dialog hears Escape before any
//!   dialog is open through [`EscapeScope`], the only other key listener of the
//!   client. It sits beside the dialog, never around it.
//! - When a dialog closes, the control that opened it is drawn again as a new
//!   element with `autofocus`, and the page script gives it the focus back
//!   ([`Opener`], [`use_focus_return`]). No focus, blur or mounted listener is
//!   needed.

use dioxus::prelude::*;

use super::button::{Button, ButtonKind};
use super::icon::{Icon, IconName, IconSize};
use super::texts::texts;
use crate::text::Message;
use crate::text::common::controls;

/// What is under the dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backdrop {
    /// The screen stays visible, dimmed.
    SeeThrough,
    /// Nothing of the screen is visible.
    Opaque,
}

impl Backdrop {
    /// The classes of the layer for this backdrop.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::SeeThrough => "dialog-layer",
            Self::Opaque => "dialog-layer opaque",
        }
    }
}

/// Whether something lies over the whole page that holds the dialog: the notice
/// of a change on the devices of the account. The page is inert meanwhile, so
/// the dialog has no focus when it is uncovered.
#[derive(Clone, Copy)]
pub struct Covered(pub ReadSignal<bool>);

/// The id of the title of the open dialog. One dialog is open at a time.
const TITLE_ID: &str = "dialog-title";

/// A dialog.
///
/// - `dismiss`: the id of the [`ActionForm`](super::action::ActionForm) of the
///   safe action.
/// - `on_escape`: what Escape does: the handler of the safe action.
/// - `focus_close`: the cross of the head takes the focus. Only a dialog with
///   no safe action in its foot sets it; every other dialog asks for the
///   focus on the safe action of its foot.
/// - `step`: the number of the state the dialog draws. A dialog with a control
///   that goes off, or away, when it is pressed gives another number after
///   that press: the engine takes the focus from such a control, and a key
///   press outside the dialog reaches no listener. The title takes the focus
///   at each change of the number, except from a field in use, and when what
///   covered the page leaves ([`Covered`]).
/// - `about`: the id of the box in the body that says who the dialog is about.
///   The dialog is described by it: a title never holds a name.
/// - `children`: the body, as paragraphs.
/// - `actions`: the buttons of the foot. A dialog without them has no foot: its
///   safe action stands in its body.
/// - `foot_start`: the buttons of the foot stand at its start.
/// - `scrolls`: the body scrolls inside the dialog, so its head and its foot
///   stay in sight in a small window. A dialog that a notice can make taller
///   sets it. The body takes the focus with Tab, so the arrow keys move it.
#[component]
pub fn Dialog(
    title: Message,
    backdrop: Backdrop,
    dismiss: &'static str,
    on_escape: Callback<()>,
    #[props(default)] focus_close: bool,
    #[props(default)] step: u8,
    #[props(default)] about: Option<&'static str>,
    #[props(default)] actions: Option<Element>,
    #[props(default)] foot_start: bool,
    #[props(default)] scrolls: bool,
    children: Element,
) -> Element {
    let close = texts().plain(controls::CLOSE);
    let covered = try_consume_context::<Covered>().is_some_and(|page| *page.0.read());
    let mut drawn = use_hook(|| CopyValue::new((step, covered, 0_u32)));
    let (last, was_covered, mut changes) = *drawn.peek();
    if last != step || (was_covered && !covered) {
        changes += 1;
    }
    if (last, was_covered) != (step, covered) {
        drawn.set((step, covered, changes));
    }
    rsx! {
        div {
            class: backdrop.class(),
            // A press on plain text of the dialog puts the focus here, or on the
            // body when that scrolls. The listener under it hears Escape in both.
            tabindex: "-1",
            // The key listener of the dialog. Only Escape reaches it.
            onkeydown: move |event: KeyboardEvent| {
                if event.key() == Key::Escape {
                    on_escape.call(());
                }
            },
            button {
                class: "dialog-backdrop",
                r#type: "submit",
                form: dismiss,
                tabindex: "-1",
                "aria-hidden": "true",
            }
            section {
                class: if scrolls { "dialog scrolls" } else { "dialog" },
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": TITLE_ID,
                "aria-describedby": about,
                header { class: "dialog-head",
                    // A new element at each step, so the page script gives it
                    // the focus.
                    for key in [changes] {
                        h2 {
                            key: "{key}",
                            class: "dialog-title",
                            id: TITLE_ID,
                            tabindex: (changes > 0).then_some("-1"),
                            autofocus: changes > 0,
                            "{title}"
                        }
                    }
                    button {
                        class: "icon-button",
                        r#type: "submit",
                        form: dismiss,
                        autofocus: focus_close,
                        "aria-label": close,
                        Icon { name: IconName::Close, size: IconSize::Px24 }
                    }
                }
                div {
                    class: "dialog-body",
                    role: scrolls.then_some("group"),
                    tabindex: scrolls.then_some("0"),
                    "aria-labelledby": scrolls.then_some(TITLE_ID),
                    {children}
                }
                if let Some(actions) = actions {
                    footer { class: if foot_start { "dialog-foot at-start" } else { "dialog-foot" }, {actions} }
                }
            }
        }
    }
}

/// The value of the `inert` attribute of a layer behind a dialog: `"true"`
/// while the dialog is open and no attribute at all otherwise. The page script
/// writes a plain `false` as the text `false`, and a present `inert`
/// attribute, whatever its value, makes the element inert.
#[must_use]
pub const fn inert(open: bool) -> Option<&'static str> {
    if open { Some("true") } else { None }
}

/// The Escape scope of a screen with no dialog open: one wrapper around the
/// screen card that gets the focus when it is drawn (`tabindex` -1 and
/// `autofocus`, which the page script answers), so a key press has a place to
/// land inside the page, and whose key listener reads Escape and nothing else
/// of the event. `on_escape` is the press of the screen's own cancel control. A
/// dialog is never inside the scope: it is drawn beside it, so its own Escape is
/// heard once, by the dialog. While `active` is `false` (a dialog is open over
/// the screen) the scope answers nothing.
///
/// `takes_back`: the screen has no button that opens its question, so the scope
/// takes the focus back when the question closes: it asks for the focus only
/// while it is active.
///
/// A scope that is first drawn while a dialog is open does not ask for the
/// focus until it was active once: the dialog asks for it, and an Escape before
/// that must not land behind it.
#[component]
pub fn EscapeScope(
    active: bool,
    #[props(default)] takes_back: bool,
    on_escape: Callback<()>,
    children: Element,
) -> Element {
    let mut was_active = use_hook(|| CopyValue::new(active));
    if active && !*was_active.peek() {
        was_active.set(true);
    }
    let asks = active || (!takes_back && *was_active.peek());
    rsx! {
        div {
            class: "escape-scope",
            tabindex: "-1",
            autofocus: asks,
            onkeydown: move |event: KeyboardEvent| {
                if active && event.key() == Key::Escape {
                    on_escape.call(());
                }
            },
            {children}
        }
    }
}

/// Who gets the focus back, and how many dialogs have closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Back {
    /// The form of the control that opened the dialog that closed last, until
    /// the next press.
    to: Option<&'static str>,
    /// How many dialogs have closed. It is the key of every [`Opener`], so each
    /// close draws them again as new elements.
    closed: u32,
}

/// What the root of a flow has seen of its dialogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Seen {
    /// A dialog was open at the last draw.
    open: bool,
    /// The form of the control that opened the dialog that is open.
    opener: Option<&'static str>,
    /// How many dialogs have closed.
    closed: u32,
    /// The opener of the dialog that closed last, until the next press.
    returns: Option<&'static str>,
}

/// The memory of a flow about its dialogs: which control opened the one that
/// is open, and which control gets the focus back when it closes. The root of
/// a flow makes it with [`use_focus_return`], gives it to its views as a
/// context value, and tells it each press with [`FocusReturn::pressed`].
#[derive(Clone, Copy)]
pub struct FocusReturn {
    /// The form of the control pressed last: the opener of the next dialog.
    pressed: Signal<Option<&'static str>>,
    /// What the root has seen.
    seen: Signal<Seen>,
    /// Who gets the focus back: what the controls read.
    back: Signal<Back>,
}

impl FocusReturn {
    /// The press of the control whose form is `form`. A press after a close
    /// ends the return: the control is not asked to take the focus again.
    pub fn pressed(mut self, form: Option<&'static str>) {
        // A press inside a dialog opens no dialog of the screen, so a dialog
        // that follows it gives the focus back to the control behind both.
        if self.seen.peek().open {
            return;
        }
        self.pressed.set(form);
        if self.seen.peek().returns.is_some() {
            self.seen.write().returns = None;
        }
        if self.back.peek().to.is_some() {
            self.back.write().to = None;
        }
    }
}

/// The focus memory of a flow, drawn while a dialog is open when `open` is
/// `true`. The root of the flow calls it in each draw with the state it
/// draws, and gives the result to its views as a context value, for
/// [`Opener`] and [`use_return`].
pub fn use_focus_return(open: bool) -> FocusReturn {
    let pressed = use_signal(|| None);
    let mut seen = use_signal(Seen::default);
    let mut back = use_signal(Back::default);
    let mut now = *seen.peek();
    if open && !now.open {
        now.opener = *pressed.peek();
    } else if !open && now.open {
        now.closed += 1;
        now.returns = now.opener;
    }
    now.open = open;
    if *seen.peek() != now {
        seen.set(now);
    }
    let next = Back {
        to: now.returns,
        closed: now.closed,
    };
    if *back.peek() != next {
        back.set(next);
    }
    FocusReturn {
        pressed,
        seen,
        back,
    }
}

/// How a control that opens a dialog is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Return {
    /// The control takes the focus when it appears: its dialog has just
    /// closed.
    pub autofocus: bool,
    /// The key of the element: it changes at each close, so the page inserts
    /// the control again: the page script gives the focus to an element that
    /// newly has `autofocus`, and a new element does.
    pub key: u32,
}

/// How the control with the form `form` is drawn now. A view that is drawn
/// outside a flow has no memory: its controls take no focus.
#[must_use]
pub fn use_return(form: Option<&'static str>) -> Return {
    let Some(memory) = try_use_context::<FocusReturn>() else {
        return Return {
            autofocus: false,
            key: 0,
        };
    };
    let back = *memory.back.read();
    Return {
        autofocus: form.is_some() && back.to == form,
        key: back.closed,
    }
}

/// The button of a control that opens a dialog: a submit button of the form
/// `form`, drawn again each time a dialog closes, with `autofocus` when this
/// is the control that opened it. The other props are those of [`Button`].
#[component]
pub fn Opener(
    form: &'static str,
    kind: ButtonKind,
    label: Message,
    #[props(default)] busy: bool,
    #[props(default)] wide: bool,
    #[props(default)] icon: Option<IconName>,
    #[props(default)] small: bool,
    #[props(default)] marker: Option<String>,
    #[props(default)] spoken: Option<Message>,
) -> Element {
    let back = use_return(Some(form));
    rsx! {
        for key in [back.key] {
            Button {
                key: "{key}",
                kind,
                label: label.clone(),
                form,
                busy,
                wide,
                icon,
                small,
                marker: marker.clone(),
                spoken: spoken.clone(),
                autofocus: back.autofocus,
            }
        }
    }
}
