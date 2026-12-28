// SPDX-License-Identifier: AGPL-3.0-only
//! A page as the renderer writes it, taken apart, so a test finds a button by
//! the words a person reads and refuses one that a person could not press.

use std::collections::BTreeSet;

/// The elements of HTML that hold nothing and have no closing tag.
const EMPTY: [&str; 6] = ["br", "hr", "img", "input", "link", "meta"];

/// How a test names a button.
#[derive(Debug, Clone, Copy)]
pub enum Named<'a> {
    /// The label is this text.
    Exactly(&'a str),
    /// The label holds this text: a row with the name of a person in it.
    Holding(&'a str),
}

/// An element of a page.
pub struct Element<'a> {
    name: &'a str,
    /// The opening tag, without its brackets.
    tag: &'a str,
    /// The place of the element around it.
    parent: Option<usize>,
    /// The text in it, with a space before each part.
    text: String,
}

impl Element<'_> {
    /// The value of the attribute `name`.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        let (_, value) = self.tag.split_once(&format!(" {name}="))?;
        match value.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next(),
            None => value.split(' ').next(),
        }
    }

    fn is_set(&self, name: &str) -> bool {
        self.attribute(name).is_some_and(|value| value != "false")
    }

    /// `true` when it has the class `name`.
    pub fn has_class(&self, name: &str) -> bool {
        let classes = self.attribute("class").unwrap_or_default();
        classes.split(' ').any(|class| class == name)
    }

    /// Its text, with single spaces, as it was before the renderer escaped it.
    pub fn words(&self) -> String {
        let plain = self.text.split_whitespace().collect::<Vec<_>>().join(" ");
        [
            ("&#60;", "<"),
            ("&#62;", ">"),
            ("&#34;", "\""),
            ("&#39;", "'"),
            ("&#38;", "&"),
        ]
        .iter()
        .fold(plain, |text, (escaped, mark)| text.replace(escaped, mark))
    }

    /// The words a screen reader says for a control.
    fn label(&self) -> String {
        self.attribute("aria-label")
            .map_or_else(|| self.words(), ToOwned::to_owned)
    }
}

/// A page, taken apart.
pub struct Drawn<'a>(Vec<Element<'a>>);

impl<'a> Drawn<'a> {
    /// Takes `html` apart.
    pub fn of(html: &'a str) -> Self {
        let mut all: Vec<Element<'a>> = Vec::new();
        let mut open: Vec<usize> = Vec::new();
        for part in html.split('<').skip(1) {
            let (tag, text) = part.split_once('>').unwrap_or((part, ""));
            if let Some(ended) = tag.strip_prefix('/') {
                if let Some(at) = open.iter().rposition(|at| all[*at].name == ended) {
                    open.truncate(at);
                }
            } else {
                let name = tag.split([' ', '/']).next().unwrap_or_default();
                if !tag.ends_with('/') && !EMPTY.contains(&name) {
                    open.push(all.len());
                }
                all.push(Element {
                    name,
                    tag,
                    parent: open.iter().rev().copied().find(|at| *at != all.len()),
                    text: String::new(),
                });
            }
            for at in &open {
                all[*at].text.push(' ');
                all[*at].text.push_str(text);
            }
        }
        Self(all)
    }

    /// The element at `at` and every one around it, from the inside out.
    fn around(&self, at: usize) -> impl Iterator<Item = &Element<'a>> {
        std::iter::successors(Some(at), |at| self.0[*at].parent).map(|at| &self.0[at])
    }

    /// `true` when a layer behind a dialog holds the element at `at`.
    fn is_inert(&self, at: usize) -> bool {
        self.around(at).any(|one| one.attribute("inert").is_some())
    }

    /// The id of the form the control at `at` belongs to.
    fn form_of(&self, at: usize) -> Option<&str> {
        self.0[at].attribute("form").or_else(|| {
            self.around(at)
                .find(|one| one.name == "form")
                .and_then(|form| form.attribute("id"))
        })
    }

    /// The id of the form that a press on the button `named` submits, or why no
    /// person could press it: it is not drawn, it is drawn more than once, it
    /// is off, or it has no form.
    pub fn button(&self, named: Named<'_>) -> Result<&str, String> {
        let found: Vec<usize> = (0..self.0.len())
            .filter(|at| {
                let one = &self.0[*at];
                one.name == "button"
                    && one.attribute("type") == Some("submit")
                    && match named {
                        Named::Exactly(label) => one.label() == label,
                        Named::Holding(text) => one.label().contains(text),
                    }
                    && !self.is_inert(*at)
            })
            .collect();
        let [at] = found.as_slice() else {
            return Err(format!("{} buttons {named:?}", found.len()));
        };
        let one = &self.0[*at];
        if one.is_set("disabled") || one.is_set("aria-disabled") {
            return Err(format!("the button {named:?} is off"));
        }
        self.form_of(*at)
            .ok_or_else(|| format!("the button {named:?} has no form"))
    }

    /// The names of the fields of the form `form`, of one line and of more.
    pub fn fields(&self, form: &str) -> BTreeSet<&str> {
        (0..self.0.len())
            .filter(|at| ["input", "textarea"].contains(&self.0[*at].name))
            .filter(|at| self.form_of(*at) == Some(form))
            .filter_map(|at| self.0[at].attribute("name"))
            .collect()
    }

    /// Every element of the class `class` that no dialog covers.
    pub fn of_class(&self, class: &str) -> Vec<&Element<'a>> {
        (0..self.0.len())
            .filter(|at| self.0[*at].has_class(class) && !self.is_inert(*at))
            .map(|at| &self.0[at])
            .collect()
    }

    /// `true` when one element that no dialog covers has exactly the words
    /// `text`.
    pub fn says(&self, text: &str) -> bool {
        (0..self.0.len()).any(|at| self.0[at].words() == text && !self.is_inert(at))
    }

    /// Every text of the page.
    pub fn all_words(&self) -> String {
        let outer = self.0.iter().filter(|one| one.parent.is_none());
        outer.map(Element::words).collect::<Vec<_>>().join(" ")
    }
}

/// A page with the button `button` in a form of its own.
fn page_with(button: &str) -> String {
    format!("<main><form id=\"send\"><input name=\"text\"/>{button}</form></main>")
}

#[test]
fn a_button_a_person_can_press_gives_its_form_and_its_fields() {
    let html = page_with("<button type=\"submit\" disabled=false><b>Send</b> it</button>");
    let page = Drawn::of(&html);
    assert_eq!(page.button(Named::Exactly("Send it")), Ok("send"));
    assert_eq!(page.button(Named::Holding("end")), Ok("send"));
    assert_eq!(page.fields("send"), BTreeSet::from(["text"]));
    // A field of more than one line is a field too.
    let html = page_with("<textarea name=\"bio\">Bakes</textarea>");
    let page = Drawn::of(&html);
    assert_eq!(page.fields("send"), BTreeSet::from(["bio", "text"]));
    // A button elsewhere names its form, and the empty form has no field.
    let html = page_with("<button type=\"submit\" form=\"back\" aria-label=\"Back\">x</button>");
    let page = Drawn::of(&html);
    assert_eq!(page.button(Named::Exactly("Back")), Ok("back"));
    assert_eq!(page.fields("back"), BTreeSet::new());
}

#[test]
fn an_inert_a_disabled_and_a_doubled_button_are_each_refused() {
    let send = "<button type=\"submit\">Send</button>";
    for (html, why) in [
        (page_with(""), "0 buttons"),
        (page_with(&format!("{send}{send}")), "2 buttons"),
        (
            format!("<div inert=\"true\">{}</div>", page_with(send)),
            "0 buttons",
        ),
        (
            page_with("<button type=\"submit\" disabled=true>Send</button>"),
            "is off",
        ),
        (
            page_with("<button type=\"submit\" aria-disabled=\"true\">Send</button>"),
            "is off",
        ),
        (
            page_with("<button type=\"button\">Send</button>"),
            "0 buttons",
        ),
        (send.to_owned(), "has no form"),
    ] {
        let found = Drawn::of(&html)
            .button(Named::Exactly("Send"))
            .map(ToOwned::to_owned);
        assert!(
            found.as_ref().is_err_and(|said| said.contains(why)),
            "{html}: {found:?}"
        );
    }
}
