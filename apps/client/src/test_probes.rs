// SPDX-License-Identifier: AGPL-3.0-only
//! Test support: a page that renders a piece of the UI and takes real events,
//! the planted payloads of the untrusted-text rule, and the probe that says
//! what a type implements.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use dioxus::core::{AttributeValue, ElementId, Mutation};
use dioxus::html::geometry::PixelsRect;
use dioxus::html::input_data::keyboard_types::{Code, Key, Location, Modifiers};
use dioxus::html::{
    PlatformEventData, SerializedFormData, SerializedFormObject, SerializedHtmlEventConverter,
    SerializedKeyboardData, SerializedToggleData, SerializedVisibleData, set_event_converter,
};
use dioxus::prelude::*;

use crate::components::texts::{CatalogueHandle, provide_texts_in};
use crate::text::{Catalogue, Language};

mod regions;

pub(crate) use regions::{
    OTHER_LIVE_PARTS, Region, Regions, assert_only_texts, regions_of, texts_in,
};

/// `true` when `$ty` implements `$bound`, decided when the tests compile.
///
/// The two implementations of `Answer` sit one reference apart, and method
/// lookup tries the nearer one first: it applies only when the bound holds.
/// Use it for a type that must not be copied or printed (a secret holder):
/// first the control case, `implements!(String: Clone)`, then the type.
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        trait Answer {
            fn implemented(&self) -> bool;
        }
        impl<T: ?Sized + $bound> Answer for Probe<T> {
            fn implemented(&self) -> bool {
                true
            }
        }
        impl<T: ?Sized> Answer for &Probe<T> {
            fn implemented(&self) -> bool {
                false
            }
        }
        let probe = &Probe::<$ty>(std::marker::PhantomData);
        probe.implemented()
    }};
}

pub(crate) use implements;

/// What a test draws: a closure that builds the piece of UI.
#[derive(Clone)]
struct Draw(Rc<dyn Fn() -> Element>);

impl PartialEq for Draw {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

thread_local! {
    /// The messages of the client, read once: a test draws many pages. Nothing
    /// can change them, and a test that needs other messages builds its own.
    static MESSAGES: Rc<Catalogue> =
        Rc::new(crate::text::load().unwrap_or_else(|error| panic!("{error}")));
}

/// The messages of the client, as the root of a page gets them.
pub(crate) fn catalogue() -> CatalogueHandle {
    CatalogueHandle(MESSAGES.with(Rc::clone))
}

/// A message of any text, for a test of a component: the component takes only
/// a message, and a test has no key for the text it plants.
pub(crate) fn msg(text: &str) -> crate::text::Message {
    crate::text::Message::for_test(text)
}

/// A text of a person, for a test that plants one.
pub(crate) fn user(text: &str) -> crate::text::UserText {
    crate::text::UserText::new(text.to_owned())
}

/// The English words of the client, for a test that names a text.
pub(crate) fn english() -> crate::text::Texts {
    crate::text::Texts::new(catalogue().0, crate::text::Language::ENGLISH)
}

/// The Spanish words of the client.
pub(crate) fn spanish() -> crate::text::Texts {
    english().in_language(crate::text::Language::SPANISH)
}

/// The language a test page starts in, when it is not the default.
#[derive(Clone, Copy)]
struct StageLanguage(Language);

/// The root of a test page: it gives the page its words, then runs the
/// closure inside a component, so handlers and hooks have a runtime.
#[component]
fn Stage(draw: Draw) -> Element {
    let language = try_use_context::<StageLanguage>().map_or(Language::DEFAULT, |stage| stage.0);
    let _ = provide_texts_in(use_context::<CatalogueHandle>().0, language);
    (draw.0)()
}

/// A page in a `VirtualDom`, as the window has it, without a webview.
pub(crate) struct Page {
    dom: VirtualDom,
    /// Every listener the page asked for since it was opened, in order.
    listeners: Vec<(String, ElementId)>,
    /// Those of them, by their place, whose element was made with an `id` set
    /// from a value.
    named_listeners: BTreeSet<usize>,
    /// The element that was last given each `id` the page set from a value.
    ids: BTreeMap<String, ElementId>,
    /// The `details` element of each Show or Hide control, by the accessible
    /// name of its `summary`.
    reveals: BTreeMap<String, ElementId>,
    /// A `details` element that asked for `toggle` and whose `summary` has not
    /// been named yet.
    unnamed_reveal: Option<ElementId>,
    /// The value of every write of the `inert` attribute the page made, as the
    /// window receives it.
    inert_writes: Vec<AttributeValue>,
    /// The changes of the page after the last event.
    last: Vec<Mutation>,
}

/// The opening tag of the one element of the dialog in `html` that asks for the
/// focus, and whether it is a button of the safe action: its form is the one a
/// press on the backdrop submits.
pub(crate) fn asking_in_dialog(html: &str) -> (&str, bool) {
    let tag_of = |text: &'_ str| text.split('>').next().map(str::len).unwrap_or_default();
    let at = html.find("class=\"dialog-backdrop\"").expect("a backdrop");
    let backdrop = &html[at..at + tag_of(&html[at..])];
    let safe = backdrop
        .split(' ')
        .find(|part| part.starts_with("form=\""))
        .expect("the backdrop submits a form");
    let (_, dialog) = html.split_once("role=\"dialog\"").expect("a dialog");
    let asking: Vec<&str> = dialog
        .split('<')
        .map(|text| &text[..tag_of(text)])
        .filter(|tag| tag.contains("autofocus=true"))
        .collect();
    let [one] = asking.as_slice() else {
        panic!("not one element asks for the focus: {asking:?}");
    };
    (
        one,
        one.starts_with("button ") && one.split(' ').any(|part| part == safe),
    )
}

/// A key press of `key`, as the page script sends it: the key and nothing
/// typed.
pub(crate) fn key_press(key: Key) -> SerializedKeyboardData {
    SerializedKeyboardData::new(
        key,
        Code::Unidentified,
        Location::Standard,
        false,
        Modifiers::empty(),
        false,
    )
}

/// What the page script sends when an element comes into view, or leaves it:
/// boxes, a time and one yes or no.
pub(crate) fn visible(in_view: bool) -> SerializedVisibleData {
    let empty = || PixelsRect::zero().into();
    SerializedVisibleData::new(empty(), 0.0, empty(), in_view, empty(), 0)
}

impl Page {
    /// Builds the page and draws it once.
    pub(crate) fn open(draw: impl Fn() -> Element + 'static) -> Self {
        Self::open_in(catalogue().0, Language::DEFAULT, draw)
    }

    /// Builds the page with the messages of `catalogue`, in `language`, and
    /// draws it once.
    pub(crate) fn open_in(
        catalogue: Rc<Catalogue>,
        language: Language,
        draw: impl Fn() -> Element + 'static,
    ) -> Self {
        let draw = Draw(Rc::new(draw));
        let mut dom = VirtualDom::new_with_props(Stage, StageProps { draw })
            .with_root_context(CatalogueHandle(catalogue))
            .with_root_context(StageLanguage(language));
        let edits = dom.rebuild_to_vec().edits;
        let mut page = Self {
            dom,
            listeners: Vec::new(),
            named_listeners: BTreeSet::new(),
            ids: BTreeMap::new(),
            reveals: BTreeMap::new(),
            unnamed_reveal: None,
            inert_writes: Vec::new(),
            last: Vec::new(),
        };
        page.remember(&edits);
        page
    }

    /// Draws the page again, as after a change of the state it reads, and
    /// returns the changes the window would apply.
    pub(crate) fn redraw(&mut self) -> Vec<Mutation> {
        self.dom.mark_dirty(ScopeId::APP);
        let edits = self.dom.render_immediate_to_vec().edits;
        self.remember(&edits);
        edits
    }

    fn remember(&mut self, edits: &[Mutation]) {
        let named: BTreeSet<usize> = edits
            .iter()
            .filter_map(|edit| match edit {
                Mutation::SetAttribute { name: "id", id, .. } => Some(id.0),
                _ => None,
            })
            .collect();
        for edit in edits {
            match edit {
                Mutation::NewEventListener { name, id } => {
                    if named.contains(&id.0) {
                        self.named_listeners.insert(self.listeners.len());
                    }
                    self.listeners.push((name.clone(), *id));
                    if name == "toggle" {
                        self.unnamed_reveal = Some(*id);
                    }
                }
                Mutation::SetAttribute {
                    name: "inert",
                    value,
                    ..
                } => self.inert_writes.push(value.clone()),
                Mutation::SetAttribute {
                    name: "id",
                    value: AttributeValue::Text(text),
                    id,
                    ..
                } => {
                    self.ids.insert(text.clone(), *id);
                }
                Mutation::SetAttribute {
                    name: "aria-label",
                    value: AttributeValue::Text(text),
                    ..
                } => {
                    // The page makes a `details` and then names the `summary`
                    // inside it: the first name after a `toggle` listener is
                    // the name of that control.
                    if let Some(details) = self.unnamed_reveal.take() {
                        self.reveals.insert(text.clone(), details);
                    }
                }
                _ => {}
            }
        }
    }

    /// Runs `change` as a task of the page would, draws again and returns the
    /// changes the window would apply.
    pub(crate) fn change(&mut self, change: impl FnOnce()) -> Vec<Mutation> {
        self.dom.in_scope(ScopeId::APP, change);
        let edits = self.dom.render_immediate_to_vec().edits;
        self.remember(&edits);
        edits
    }

    /// The page as markup, as the renderer writes it.
    pub(crate) fn html(&self) -> String {
        dioxus_ssr::render(&self.dom)
    }

    /// How many writes of the `inert` attribute make an element inert by
    /// mistake. The page script sets every attribute that is not one of its
    /// boolean names with `setAttribute`, and a present `inert` attribute makes
    /// its element inert whatever the text, so a `false` written, as a boolean
    /// or as a text, is a screen that takes no press and no focus.
    pub(crate) fn inert_set_to_false(&self) -> usize {
        self.inert_writes
            .iter()
            .filter(|value| {
                matches!(value, AttributeValue::Bool(false))
                    || matches!(value, AttributeValue::Text(text) if text == "false")
            })
            .count()
    }

    /// The changes the window applied after the last event.
    pub(crate) fn last_changes(&self) -> &[Mutation] {
        &self.last
    }

    /// How many times the page wrote the `inert` attribute.
    pub(crate) fn inert_write_count(&self) -> usize {
        self.inert_writes.len()
    }

    /// The kinds of event the page has asked to hear so far.
    pub(crate) fn listener_kinds(&self) -> BTreeSet<&str> {
        self.listeners
            .iter()
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// How many listeners of one kind the page has asked for.
    pub(crate) fn listener_count(&self, kind: &str) -> usize {
        self.listeners
            .iter()
            .filter(|(name, _)| name == kind)
            .count()
    }

    /// Sends a real event to the `nth` listener of `kind` (from 0), as the
    /// window does, and draws again. Returns `true` when the handler stopped
    /// the default action of the webview.
    pub(crate) fn send(&mut self, kind: &str, nth: usize, data: impl Any) -> bool {
        let id = self
            .listeners
            .iter()
            .filter(|(name, _)| name == kind)
            .map(|(_, id)| *id)
            .nth(nth)
            .unwrap_or_else(|| panic!("the page has no listener {nth} of kind {kind}"));
        self.dispatch(kind, id, data)
    }

    /// As [`Page::send`], to the last listener of `kind` the page asked for:
    /// the one of the dialog, which is drawn after the screen it covers.
    pub(crate) fn send_last(&mut self, kind: &str, data: impl Any) -> bool {
        let Some((_, id)) = self.listeners.iter().rev().find(|(name, _)| name == kind) else {
            panic!("the page has no listener of kind {kind}");
        };
        let id = *id;
        self.dispatch(kind, id, data)
    }

    /// As [`Page::send_last`], to the last such listener whose element was made
    /// without an `id`: the end mark of a chat, and not the mark of its message
    /// field, which has one.
    pub(crate) fn send_last_unnamed(&mut self, kind: &str, data: impl Any) -> bool {
        let last = self
            .listeners
            .iter()
            .enumerate()
            .rev()
            .find(|(place, (name, _))| name == kind && !self.named_listeners.contains(place));
        let Some((_, (_, id))) = last else {
            panic!("the page has no unnamed listener of kind {kind}");
        };
        let id = *id;
        self.dispatch(kind, id, data)
    }

    /// Hands the element `id` a real event of `kind` and draws again. Returns
    /// `true` when a handler stopped the default action of the webview.
    fn dispatch(&mut self, kind: &str, id: ElementId, data: impl Any) -> bool {
        let stopped = self.hand(kind, id, data);
        self.settle();
        stopped
    }

    /// Hands the element `id` a real event of `kind` and does no more: nothing
    /// is drawn and no task runs. Returns as [`Page::dispatch`].
    fn hand(&self, kind: &str, id: ElementId, data: impl Any) -> bool {
        set_event_converter(Box::new(SerializedHtmlEventConverter));
        let data: Rc<dyn Any> = Rc::new(PlatformEventData::new(Box::new(data)));
        let event = Event::new(data, true);
        self.dom.runtime().handle_event(kind, event.clone(), id);
        !event.default_action_enabled()
    }

    /// Runs every task that is ready, and draws again.
    fn settle(&mut self) {
        let edits = self.dom.render_immediate_to_vec().edits;
        self.remember(&edits);
        self.last = edits;
    }

    /// `true` when the page shows an element with the id `id`.
    pub(crate) fn shows_id(&self, id: &str) -> bool {
        has_id(&self.html(), id)
    }

    /// The controls of `all` whose form, given by `form`, the page shows. The
    /// page is written out once for all of them.
    pub(crate) fn shown<T: Copy>(
        &self,
        all: &[T],
        form: impl Fn(T) -> Option<&'static str>,
    ) -> Vec<T> {
        let html = self.html();
        let shown = |control: &T| form(*control).is_some_and(|id| has_id(&html, id));
        all.iter().copied().filter(shown).collect()
    }

    /// The element the page shows under the id `id`. The id has to be one the
    /// page set from a value, as every form of the client does.
    pub(crate) fn element(&self, id: &str) -> ElementId {
        assert!(self.shows_id(id), "the page shows no element {id}");
        self.ids
            .get(id)
            .copied()
            .unwrap_or_else(|| panic!("the page never set the id {id} from a value"))
    }

    /// Submits the form with the id `form`, as the window does when its button
    /// is pressed: a real `submit` event that carries `fields`, the named
    /// values of the form. Draws again, and runs every task that is ready.
    /// Returns `true` when the handler stopped the navigation of the webview.
    pub(crate) fn submit(&mut self, form: &str, fields: &[(&str, &str)]) -> bool {
        self.dispatch("submit", self.element(form), form_data(fields))
    }

    /// Submits `forms`, each an id with its fields, one right after the other:
    /// nothing is drawn, and no task that a handler started runs, before the
    /// last one was handed over.
    pub(crate) fn submit_in_a_row(&mut self, forms: &[(&str, &[(&str, &str)])]) {
        for (form, fields) in forms {
            self.hand("submit", self.element(form), form_data(fields));
        }
        self.settle();
    }

    /// Hands the element with the id `element` a real event of `kind`, as the
    /// window does when that element is the target: the event goes up from
    /// there to every element around it. Returns `true` when a handler
    /// stopped the default action of the webview.
    pub(crate) fn send_to(&mut self, element: &str, kind: &str, data: impl Any) -> bool {
        let id = self.element(element);
        self.dispatch(kind, id, data)
    }

    /// Presses the Show or Hide control with the accessible name `name`: a
    /// real `toggle` event on its `details` element. The event carries
    /// nothing.
    pub(crate) fn toggle(&mut self, name: &str) {
        assert!(
            self.html().contains(&format!(" aria-label=\"{name}\"")),
            "the page shows no control named {name}"
        );
        let id = self
            .reveals
            .get(name)
            .copied()
            .unwrap_or_else(|| panic!("the page made no Show control named {name}"));
        self.dispatch("toggle", id, SerializedToggleData {});
    }
}

/// What a submit of a form with the named values `fields` carries.
fn form_data(fields: &[(&str, &str)]) -> SerializedFormData {
    let values = fields
        .iter()
        .map(|(key, text)| SerializedFormObject {
            key: (*key).to_owned(),
            text: Some((*text).to_owned()),
            file: None,
        })
        .collect();
    SerializedFormData::new(String::new(), values)
}

/// Draws a piece of UI once and returns its markup.
pub(crate) fn render(draw: impl Fn() -> Element + 'static) -> String {
    Page::open(draw).html()
}

/// `true` when `html` has an element with the id `id`.
fn has_id(html: &str, id: &str) -> bool {
    html.contains(&format!(" id=\"{id}\""))
}

/// The planted payloads of the untrusted-text rule: each one names markup that
/// must never come out of a text slot.
pub(crate) const PAYLOADS: [&str; 13] = [
    // A script element.
    "<script>planted()</script>",
    // An image with a remote source and an error handler.
    "<img src=\"https://planted.example/a.png\" onerror=\"planted()\">",
    // A script address.
    "javascript:planted()",
    // An attribute break-out, with both kinds of quote.
    "\" onfocus=\"planted()\" autofocus=\"",
    "' onfocus='planted()' autofocus='",
    // A style with a remote address.
    "<p style=\"background:url(https://planted.example/b.png)\">x</p>",
    // A link element of each kind that makes the webview ask the network.
    "<link rel=\"dns-prefetch\" href=\"https://planted.example\">",
    "<link rel=\"preconnect\" href=\"https://planted.example\">",
    "<link rel=\"prefetch\" href=\"https://planted.example/c\">",
    "<link rel=\"preload\" href=\"https://planted.example/d\" as=\"script\">",
    // A page refresh.
    "<meta http-equiv=\"refresh\" content=\"0;url=https://planted.example\">",
    // An anchor that reports a click.
    "<a href=\"https://planted.example\" ping=\"https://planted.example/p\">x</a>",
    // Characters that override the direction of the text.
    "plain \u{202e}detnalp\u{202c} \u{2066}text\u{2069}",
];

/// Every character that opens or closes an isolate, an embedding or an
/// override, or turns the direction by itself: U+202A to U+202E, U+2066 to
/// U+2069, the two marks and the Arabic letter mark.
pub(crate) const DIRECTION_CONTROLS: [char; 12] = [
    '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}', '\u{200e}', '\u{200f}', '\u{061c}',
];

/// Markup no payload may bring into the output, whatever the slot.
const PLANTED_MARKUP: [&str; 12] = [
    "<script",
    "<img src=\"https://planted",
    "<p style",
    "<link rel=\"dns-prefetch\"",
    "<link rel=\"preconnect\"",
    "<link rel=\"prefetch\"",
    "<link rel=\"preload\"",
    "<meta",
    "<a ",
    "onerror=\"",
    "onfocus=\"",
    "onfocus='",
];

/// The text as the renderer escapes it.
pub(crate) fn escaped(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        match character {
            '&' => out.push_str("&#38;"),
            '<' => out.push_str("&#60;"),
            '>' => out.push_str("&#62;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn count(text: &str, wanted: char) -> usize {
    text.chars()
        .filter(|character| *character == wanted)
        .count()
}

/// Feeds every planted payload to one text slot and checks the output.
///
/// `draw` draws the piece of UI with the given text in the slot. For each
/// payload: the output has the same number of tags and of quoted attribute
/// values as with a plain word, so the payload opened no element and no
/// attribute; it holds none of the planted markup; and it holds the payload in
/// escaped form, so the text is shown and not dropped.
pub(crate) fn assert_slot_shows_text(draw: impl Fn(&str) -> String) {
    assert_payloads_shown(draw, str::to_owned);
}

/// Like [`assert_slot_shows_text`] for a slot that holds a name: a name is
/// drawn without its direction controls, so the last payload, which carries
/// them, is shown as `plain detnalp text`; every other payload is shown as it
/// is.
pub(crate) fn assert_name_shows_text(draw: impl Fn(&str) -> String) {
    assert_payloads_shown(draw, |payload| {
        if payload == PAYLOADS[PAYLOADS.len() - 1] {
            "plain detnalp text".to_owned()
        } else {
            payload.to_owned()
        }
    });
}

/// Like [`assert_name_shows_text`] for the name of a stranger, which is drawn
/// cut to its limit.
pub(crate) fn assert_stranger_name_shows_text(draw: impl Fn(&str) -> String) {
    assert_payloads_shown(draw, crate::text::names::cut_name);
}

/// Like [`assert_name_shows_text`] for the first line of a message of a
/// stranger, which is cut to its limit.
pub(crate) fn assert_line_shows_text(draw: impl Fn(&str) -> String) {
    assert_payloads_shown(draw, |payload| {
        crate::text::names::cut_line(payload).expect("every payload draws something")
    });
}

/// The check of all four: `shown` is the text the slot must show for a payload.
fn assert_payloads_shown(draw: impl Fn(&str) -> String, shown: impl Fn(&str) -> String) {
    let plain = draw("plain");
    for payload in PAYLOADS {
        let html = draw(payload);
        for mark in ['<', '>', '"'] {
            assert_eq!(
                count(&html, mark),
                count(&plain, mark),
                "the payload {payload:?} changed the number of {mark:?} in {html}"
            );
        }
        for markup in PLANTED_MARKUP {
            assert!(
                !html.contains(markup),
                "the payload {payload:?} brought {markup:?} into {html}"
            );
        }
        assert!(
            html.contains(&escaped(&shown(payload))),
            "the payload {payload:?} is not shown as text in {html}"
        );
    }
}

/// What rule 8 of the security rules of the desktop client forbids on every
/// screen: a file input, an anchor that navigates, a form with a target, text
/// the user can edit in place, and a media element.
pub(crate) fn assert_takes_nothing_from_outside(html: &str) {
    for forbidden in [
        "type=\"file\"",
        "<a ",
        " action=",
        "contenteditable",
        "<video",
        "<audio",
        "aria-live",
    ] {
        assert!(!html.contains(forbidden), "{forbidden:?} in {html}");
    }
}

/// Checks that the one style the markup carries is a person's colour:
/// a `background-color` on an avatar, a `color` on the name over a
/// message, each `#` and six lower-case hex digits. The renderer writes the
/// named style properties of an element as one `style` attribute; the page
/// script sets them through the style object, which the content security
/// policy allows. Every other look is a class of the style sheet.
pub(crate) fn assert_only_user_colours(html: &str) {
    assert_eq!(
        html.matches("style=").count(),
        html.matches(" style=\"").count(),
        "a style attribute the renderer did not write in {html}"
    );
    for (place, _) in html.match_indices(" style=\"") {
        let tag = html[..place]
            .rfind('<')
            .map_or("", |start| &html[start..place]);
        let value = html[place + " style=\"".len()..]
            .split('"')
            .next()
            .unwrap_or_default();
        let property = if tag.starts_with("<span class=\"avatar ") {
            "background-color:"
        } else if tag.starts_with("<span class=\"message-name\"") {
            "color:"
        } else {
            panic!("a style on {tag:?} in {html}")
        };
        let colour = value
            .strip_prefix(property)
            .and_then(|rest| rest.strip_suffix(';'))
            .unwrap_or_else(|| panic!("the style {value:?} of {tag:?} is not {property}"));
        assert!(
            colour.len() == 7
                && colour.starts_with('#')
                && colour[1..]
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "the style {value:?} of {tag:?} is not a colour"
        );
    }
}

/// The class names the markup uses.
pub(crate) fn classes_of(html: &str) -> BTreeSet<String> {
    html.split("class=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

/// The parts the not-built markers of the markup name: the text after "Not
/// built yet: " in the label of each marker.
pub(crate) fn marked_parts(html: &str) -> BTreeSet<String> {
    html.split("aria-label=\"Not built yet: ")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// A style sheet without its comments.
pub(crate) fn without_comments(css: &str) -> String {
    let mut out = String::new();
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        rest = rest[start..]
            .find("*/")
            .map_or("", |end| &rest[start + end + 2..]);
    }
    out.push_str(rest);
    out
}

/// `true` when the style sheet has a rule for the class.
pub(crate) fn has_rule_for(css: &str, class: &str) -> bool {
    let selector = format!(".{class}");
    css.match_indices(&selector).any(|(at, _)| {
        let after = css[at + selector.len()..].chars().next();
        !after.is_some_and(|next| next.is_ascii_alphanumeric() || next == '-' || next == '_')
    })
}

/// The declarations of every rule of the style sheet whose selector list is
/// exactly `selector`, one rule after the other; `None` when no rule has it.
/// Comments are taken out first, and runs of white space in a selector list
/// count as one space, so `".a,\n.b"` and `".a, .b"` name the same rule. A rule
/// whose selector only starts with `selector` (`.dialog-layer` for `.dialog`)
/// is not that rule.
pub(crate) fn rule_body(css: &str, selector: &str) -> Option<String> {
    let wanted = selector.split_whitespace().collect::<Vec<_>>();
    let css = without_comments(css);
    let bodies = css
        .split('}')
        .filter_map(|rule| rule.split_once('{'))
        .filter(|(head, _)| head.split_whitespace().collect::<Vec<_>>() == wanted)
        .map(|(_, body)| body.trim())
        .collect::<Vec<_>>();
    (!bodies.is_empty()).then(|| bodies.join("\n"))
}

/// The declarations of a rule body, each as `property: value` with its white
/// space made single.
pub(crate) fn declarations(body: &str) -> Vec<String> {
    body.split(';')
        .map(|declaration| declaration.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|declaration| !declaration.is_empty())
        .collect()
}

#[test]
fn the_probe_sees_an_implementation_that_exists() {
    assert!(implements!(String: Clone));
    assert!(implements!(Vec<u8>: std::fmt::Debug));
    assert!(implements!(String: std::fmt::Display));
}

#[test]
fn the_probe_sees_a_missing_implementation() {
    struct Plain;
    assert!(!implements!(Plain: Clone));
    assert!(!implements!(Plain: std::fmt::Debug));
    assert!(!implements!(Vec<u8>: std::fmt::Display));
}

#[test]
fn the_payload_check_fails_on_a_slot_that_writes_markup() {
    // The control of the check itself: a slot that does not escape is caught.
    let outcome = std::panic::catch_unwind(|| {
        assert_slot_shows_text(|text| format!("<p class=\"slot\">{text}</p>"));
    });
    assert!(outcome.is_err());
}

#[test]
fn the_payload_check_passes_on_a_slot_that_escapes() {
    assert_slot_shows_text(|text| format!("<p class=\"slot\">{}</p>", escaped(text)));
}

#[test]
fn the_colour_check_passes_on_the_colour_of_an_avatar_and_of_a_name() {
    assert_only_user_colours(
        "<span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#2c5389;\">A</span>\
         <span class=\"message-name\" style=\"color:#b5d3fe;\"><bdi>Ada</bdi></span><p class=\"x\">y</p>",
    );
}

#[test]
#[should_panic(expected = "a style on")]
fn the_colour_check_fails_on_a_style_of_another_element() {
    assert_only_user_colours("<p class=\"note\" style=\"color:#2c5389;\">x</p>");
}

#[test]
#[should_panic(expected = "is not background-color:")]
fn the_colour_check_fails_on_another_property_of_an_avatar() {
    assert_only_user_colours(
        "<span class=\"avatar avatar-40\" style=\"background:url(https://planted.example/b.png);\">A</span>",
    );
}

#[test]
#[should_panic(expected = "is not a colour")]
fn the_colour_check_fails_on_a_value_that_is_no_colour() {
    assert_only_user_colours("<span class=\"message-name\" style=\"color:red;\">x</span>");
}

#[test]
#[should_panic(expected = "a style attribute the renderer did not write")]
fn the_colour_check_fails_on_a_style_attribute_with_no_space_before_it() {
    assert_only_user_colours("<span class=\"avatar\"style=\"color:#000000;\">x</span>");
}

#[test]
fn the_classes_of_markup_are_read_from_every_class_attribute() {
    let classes = classes_of("<p class=\"a b\"><span class=\"c\">class</span></p>");
    assert_eq!(classes.into_iter().collect::<Vec<_>>(), ["a", "b", "c"]);
}

#[test]
fn comments_are_taken_out_of_a_style_sheet() {
    assert_eq!(without_comments("a /* b */ c /* d"), "a  c ");
}

#[test]
fn a_rule_is_found_by_the_whole_class_name() {
    let css = ".button.primary { } .gate-460 { }";
    assert!(has_rule_for(css, "button"));
    assert!(has_rule_for(css, "primary"));
    assert!(has_rule_for(css, "gate-460"));
    assert!(!has_rule_for(css, "gate"));
    assert!(!has_rule_for(css, "prim"));
}

#[test]
fn a_rule_body_is_found_by_its_whole_selector_list() {
    let css = "\
.dialog-layer {\n  position: absolute;\n}\n\
.dialog-layer.opaque .dialog-backdrop {\n  background: none;\n}\n\
/* .dialog { margin: 0; } */\n\
.dialog {\n  margin: auto;\n}\n\
.window > .gate,\n.window > .seed-stage {\n  margin: auto;\n}\n\
.window {\n  flex: 1;\n}\n\
.todo-marker,\n.dev-notice {\n  min-height: 24px;\n}\n\
.dev-notice {\n  margin: 0;\n}\n\
.dev-notice {\n  flex: none;\n}\n";
    assert_eq!(rule_body(css, ".dialog").as_deref(), Some("margin: auto;"));
    assert_eq!(
        rule_body(css, ".dialog-layer").as_deref(),
        Some("position: absolute;")
    );
    assert_eq!(rule_body(css, ".window").as_deref(), Some("flex: 1;"));
    assert_eq!(
        rule_body(css, ".window > .gate, .window > .seed-stage").as_deref(),
        Some("margin: auto;")
    );
    // Two rules of the same selector list: both bodies, in order.
    assert_eq!(
        rule_body(css, ".dev-notice").as_deref(),
        Some("margin: 0;\nflex: none;")
    );
    assert_eq!(
        rule_body(css, ".todo-marker,\n.dev-notice").as_deref(),
        Some("min-height: 24px;")
    );
    assert_eq!(rule_body(css, ".dialog-backdrop"), None);
    assert_eq!(rule_body(css, ".gate"), None);
}

#[test]
fn the_declarations_of_a_body_are_split_and_made_single_spaced() {
    assert_eq!(
        declarations("flex: 1;\n  margin:  0 auto;\n"),
        ["flex: 1", "margin: 0 auto"]
    );
    assert_eq!(declarations("  \n"), Vec::<String>::new());
}
