// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the message files of a language against the keys.
//!
//! One pure function: file texts and key list in, a list of problems out. It
//! walks the syntax tree of every message, plural variants included, so a
//! value that only one variant uses is seen. The format library reports a
//! missing value only in the variant it resolves, so its own error list is no
//! substitute. The check runs over every shipped language.

use std::collections::{BTreeMap, BTreeSet};

use fluent_bundle::FluentResource;
use fluent_syntax::ast::{
    CallArguments, Entry, Expression, InlineExpression, Pattern, PatternElement, VariantKey,
};

use super::arguments::{Declared, Kind, Slot};
use super::key::KeyInfo;
use crate::text::names::is_direction_control;

/// One thing wrong with the message files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Problem {
    /// A file does not parse: `count` lines of it are not messages.
    Parse { count: usize },
    /// Two messages have this id.
    Duplicate { id: String },
    /// A key has no message, or a message with no value.
    KeyWithoutText { id: &'static str },
    /// A message that no key names.
    TextWithoutKey { id: String },
    /// A message uses a value its key does not declare.
    UndeclaredArgument { id: String, name: String },
    /// A key declares a value its message does not use.
    UnusedArgument { id: String, name: &'static str },
    /// A place for a name does not appear exactly once in a text that can be
    /// shown.
    SlotCount { id: String, name: &'static str },
    /// A place for a name is the selector of a plural or choice.
    SlotAsSelector { id: String, name: &'static str },
    /// The message refers to another message, which the check does not follow.
    MessageReference { id: String },
    /// A text holds a control character, a direction control, a line break or
    /// a marker of a place for a name.
    ForbiddenCharacter { id: String, character: char },
    /// A quoted text holds a `\u` escape, which would hide such a character.
    EscapedCharacter { id: String },
    /// The message calls a function. The format registers none, so the call
    /// shows the id of the message, or, as a selector, always the default form.
    FunctionReference { id: String },
    /// A term is written or used. The format shows a value used in a term as
    /// its own name with no error, and the check does not walk terms.
    Term { id: String },
    /// A message has an attribute. No key names one and the screens never
    /// read one.
    Attribute { id: String },
    /// Two keys have one id, so only one shape could be checked.
    DuplicateKey { id: &'static str },
    /// A choice has a form that its value can never select: a word outside
    /// the closed list, or a count form that is not a number or a plural
    /// category. The default form would be shown in silence.
    UnknownVariant {
        id: String,
        name: String,
        form: String,
    },
}

/// The plural categories of the CLDR a choice on a count may name.
const CATEGORIES: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];

/// Something a message holds that the check refuses once, however often.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Found {
    /// A reference to another message.
    Reference,
    /// A quoted text with an escape of a character.
    Escape,
    /// A function call.
    Function,
    /// A term reference.
    Term,
}

/// What the walk of one message found.
struct Walk<'a> {
    /// The values the key declares.
    declared: &'a [Declared],
    /// Every value the message uses, in a selector or in a text.
    used: BTreeSet<String>,
    /// The values that are the selector of a choice.
    selectors: BTreeSet<String>,
    /// What else it holds that the check refuses.
    found: BTreeSet<Found>,
    /// The forbidden characters of its texts.
    characters: Vec<char>,
    /// The forms of a choice that its value can never select: the name of the
    /// value and the form.
    never: Vec<(String, String)>,
}

/// How many times each value is used in one text that can be shown.
type Uses = BTreeMap<String, usize>;

impl Walk<'_> {
    /// Every text the pattern can show, as the uses of values in each.
    fn pattern(&mut self, pattern: &Pattern<&str>) -> Vec<Uses> {
        let mut texts = vec![Uses::new()];
        for element in &pattern.elements {
            match element {
                PatternElement::TextElement { value } => self.text(value),
                PatternElement::Placeable { expression } => {
                    let shown = self.expression(expression);
                    texts = multiply(&texts, &shown);
                }
            }
        }
        texts
    }

    fn expression(&mut self, expression: &Expression<&str>) -> Vec<Uses> {
        match expression {
            Expression::Inline(inline) => vec![self.inline(inline, false)],
            Expression::Select { selector, variants } => {
                self.inline(selector, true);
                self.forms(selector, variants.iter().map(|variant| &variant.key));
                variants
                    .iter()
                    .flat_map(|variant| self.pattern(&variant.value))
                    .collect()
            }
        }
    }

    /// The uses of values in an inline expression; one that is a selector
    /// counts as used but not as shown.
    fn inline(&mut self, inline: &InlineExpression<&str>, selector: bool) -> Uses {
        let mut uses = Uses::new();
        match inline {
            InlineExpression::StringLiteral { value } => self.quoted(value),
            InlineExpression::NumberLiteral { .. } => {}
            InlineExpression::VariableReference { id } => {
                self.used.insert(id.name.to_owned());
                if selector {
                    self.selectors.insert(id.name.to_owned());
                } else {
                    *uses.entry(id.name.to_owned()).or_default() += 1;
                }
            }
            InlineExpression::FunctionReference { arguments, .. } => {
                self.found.insert(Found::Function);
                self.arguments(arguments, &mut uses);
            }
            InlineExpression::TermReference { arguments, .. } => {
                self.found.insert(Found::Term);
                if let Some(arguments) = arguments {
                    self.arguments(arguments, &mut uses);
                }
            }
            InlineExpression::MessageReference { .. } => {
                self.found.insert(Found::Reference);
            }
            InlineExpression::Placeable { expression } => {
                for shown in self.expression(expression) {
                    merge(&mut uses, &shown);
                }
            }
        }
        uses
    }

    /// Notes the forms of a choice on `selector` that its value can never
    /// select.
    fn forms<'k>(
        &mut self,
        selector: &InlineExpression<&str>,
        forms: impl Iterator<Item = &'k VariantKey<&'k str>>,
    ) {
        let InlineExpression::VariableReference { id } = selector else {
            return;
        };
        let Some(declared) = self
            .declared
            .iter()
            .find(|declared| declared.name == id.name)
        else {
            return;
        };
        for form in forms {
            let (text, selectable) = match (form, declared.kind) {
                (VariantKey::NumberLiteral { value }, Kind::Count) => (*value, true),
                (VariantKey::Identifier { name }, Kind::Count) => {
                    (*name, CATEGORIES.contains(name))
                }
                (VariantKey::Identifier { name }, Kind::Word(words)) => {
                    (*name, words.contains(name))
                }
                (VariantKey::NumberLiteral { value }, Kind::Word(_) | Kind::Figure) => {
                    (*value, false)
                }
                (VariantKey::Identifier { name }, Kind::Figure) => (*name, false),
                (_, Kind::Slot) => continue,
            };
            if !selectable {
                self.never.push((id.name.to_owned(), text.to_owned()));
            }
        }
    }

    fn arguments(&mut self, arguments: &CallArguments<&str>, uses: &mut Uses) {
        let named = arguments.named.iter().map(|argument| &argument.value);
        for inline in arguments.positional.iter().chain(named) {
            let found = self.inline(inline, false);
            merge(uses, &found);
        }
    }

    fn text(&mut self, text: &str) {
        self.characters
            .extend(text.chars().filter(|character| forbidden(*character)));
    }

    fn quoted(&mut self, text: &str) {
        self.text(text);
        if text.contains("\\u") || text.contains("\\U") {
            self.found.insert(Found::Escape);
        }
    }
}

/// Whether a character may not be in a text of the client.
fn forbidden(character: char) -> bool {
    character.is_control()
        || is_direction_control(character)
        || matches!(character, '\u{2028}' | '\u{2029}')
        || Slot::is_marker(character)
}

fn merge(into: &mut Uses, from: &Uses) {
    for (name, times) in from {
        *into.entry(name.clone()).or_default() += times;
    }
}

/// Every way of showing `before` followed by one of `after`.
fn multiply(before: &[Uses], after: &[Uses]) -> Vec<Uses> {
    let mut all = Vec::new();
    for first in before {
        for second in after {
            let mut both = first.clone();
            merge(&mut both, second);
            all.push(both);
        }
    }
    all
}

/// The problems of the message files `sources` against `keys`; none when they
/// agree.
pub(super) fn check(sources: &[&str], keys: &[KeyInfo]) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut ids = BTreeSet::new();
    for key in keys {
        if !ids.insert(key.id) {
            problems.push(Problem::DuplicateKey { id: key.id });
        }
    }
    let mut seen = BTreeSet::new();
    for source in sources {
        let resource = match FluentResource::try_new((*source).to_owned()) {
            Ok(resource) => resource,
            Err((resource, errors)) => {
                problems.push(Problem::Parse {
                    count: errors.len(),
                });
                resource
            }
        };
        for entry in resource.entries() {
            if let Entry::Term(term) = entry {
                problems.push(Problem::Term {
                    id: term.id.name.to_owned(),
                });
            }
            if let Entry::Message(message) = entry {
                let id = message.id.name;
                if !message.attributes.is_empty() {
                    problems.push(Problem::Attribute { id: id.to_owned() });
                }
                if !seen.insert(id.to_owned()) {
                    problems.push(Problem::Duplicate { id: id.to_owned() });
                }
                let key = keys.iter().find(|key| key.id == id);
                match (key, &message.value) {
                    (None, _) => problems.push(Problem::TextWithoutKey { id: id.to_owned() }),
                    (Some(_), None) => {}
                    (Some(key), Some(pattern)) => check_message(key, pattern, &mut problems),
                }
            }
        }
    }
    for key in keys {
        if !seen.contains(key.id) || !has_value(sources, key.id) {
            problems.push(Problem::KeyWithoutText { id: key.id });
        }
    }
    problems
}

/// Whether some source holds a message `id` with a value.
fn has_value(sources: &[&str], id: &str) -> bool {
    sources.iter().any(|source| {
        let resource = match FluentResource::try_new((*source).to_owned()) {
            Ok(resource) | Err((resource, _)) => resource,
        };
        resource.entries().any(|entry| {
            matches!(entry, Entry::Message(message)
                if message.id.name == id && message.value.is_some())
        })
    })
}

/// The problems of the message of `key`, whose text is `pattern`.
fn check_message(key: &KeyInfo, pattern: &Pattern<&str>, problems: &mut Vec<Problem>) {
    let id = key.id.to_owned();
    let mut walk = Walk {
        declared: key.declared,
        used: BTreeSet::new(),
        selectors: BTreeSet::new(),
        found: BTreeSet::new(),
        characters: Vec::new(),
        never: Vec::new(),
    };
    let texts = walk.pattern(pattern);
    for name in &walk.used {
        if !key.declared.iter().any(|declared| declared.name == name) {
            problems.push(Problem::UndeclaredArgument {
                id: id.clone(),
                name: name.clone(),
            });
        }
    }
    for declared in key.declared {
        if !walk.used.contains(declared.name) {
            problems.push(Problem::UnusedArgument {
                id: id.clone(),
                name: declared.name,
            });
        }
        if declared.kind != Kind::Slot {
            continue;
        }
        if walk.selectors.contains(declared.name) {
            problems.push(Problem::SlotAsSelector {
                id: id.clone(),
                name: declared.name,
            });
        }
        let once = texts
            .iter()
            .all(|uses| uses.get(declared.name).copied().unwrap_or(0) == 1);
        if !once {
            problems.push(Problem::SlotCount {
                id: id.clone(),
                name: declared.name,
            });
        }
    }
    if walk.found.contains(&Found::Reference) {
        problems.push(Problem::MessageReference { id: id.clone() });
    }
    for character in walk.characters {
        problems.push(Problem::ForbiddenCharacter {
            id: id.clone(),
            character,
        });
    }
    if walk.found.contains(&Found::Escape) {
        problems.push(Problem::EscapedCharacter { id: id.clone() });
    }
    if walk.found.contains(&Found::Function) {
        problems.push(Problem::FunctionReference { id: id.clone() });
    }
    if walk.found.contains(&Found::Term) {
        problems.push(Problem::Term { id: id.clone() });
    }
    for (name, form) in walk.never {
        problems.push(Problem::UnknownVariant {
            id: id.clone(),
            name,
            form,
        });
    }
}
