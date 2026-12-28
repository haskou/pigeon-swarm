// SPDX-License-Identifier: AGPL-3.0-only
//! The messages of every shipped language, and the formatting of one.
//!
//! The only file that names the message format library. The files are
//! compiled into the program ([`Language::files`]); nothing is read from the
//! disk, the network or the profile.
//!
//! A message is formatted with isolation off: the library would put its own
//! direction marks around a value and filters nothing in it, so a name could
//! close them. No name is a value here (see [`super::pieces`]).
//! A message that cannot be formatted in the language asked for is formatted
//! in English; one that cannot be formatted in English either shows its id.
//! No path of this module panics.

use std::fmt;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};

use super::arguments::{Arguments, Kind, Value};
use super::key::{Key, KeyInfo};
use super::language::Language;
use super::pieces::{self, Piece};

pub(super) type Bundle = FluentBundle<FluentResource>;

/// Why the messages cannot be used. The client does not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    /// The language tag is not a language tag.
    Tag {
        /// The tag.
        tag: &'static str,
    },
    /// A message file of the language does not parse.
    Parse {
        /// The tag of the language.
        tag: &'static str,
    },
    /// Two message files of the language hold the same message.
    Duplicate {
        /// The tag of the language.
        tag: &'static str,
    },
    /// A key has no English message.
    MissingEnglish {
        /// The id of the key.
        id: &'static str,
    },
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag { tag } => write!(formatter, "the language tag {tag} is not valid"),
            Self::Parse { tag } => write!(formatter, "a message file of {tag} does not parse"),
            Self::Duplicate { tag } => {
                write!(
                    formatter,
                    "two message files of {tag} hold the same message"
                )
            }
            Self::MissingEnglish { id } => {
                write!(formatter, "the message {id} has no English text")
            }
        }
    }
}

impl std::error::Error for StartError {}

/// The messages of every shipped language.
pub struct Catalogue {
    english: Bundle,
    translated: Vec<(Language, Bundle)>,
}

impl Catalogue {
    /// Parses the message files of every shipped language.
    ///
    /// # Errors
    /// [`StartError`] when a file does not parse, a message is defined twice,
    /// or a key of `keys` has no English message.
    pub fn build(keys: &[KeyInfo]) -> Result<Self, StartError> {
        let english = bundle(Language::ENGLISH.tag(), Language::ENGLISH.files())?;
        if let Some(missing) = keys.iter().find(|key| !has_text(&english, key.id)) {
            return Err(StartError::MissingEnglish { id: missing.id });
        }
        let mut translated = Vec::new();
        for &language in Language::ALL {
            if language != Language::ENGLISH {
                translated.push((language, bundle(language.tag(), language.files())?));
            }
        }
        Ok(Self {
            english,
            translated,
        })
    }

    /// The pieces of the message `key` in `language`, with the values `args`.
    #[must_use]
    pub fn pieces<A: Arguments>(&self, language: Language, key: Key<A>, args: &A) -> Vec<Piece> {
        render(self.translated_bundle(language), &self.english, key, args)
    }

    /// The pieces of the message `key` in `language` and in no other: `None`
    /// when that language has no message that formats. A caller that must show
    /// a set of messages all in one language asks this and falls back as a
    /// whole.
    #[must_use]
    pub fn pieces_in<A: Arguments>(
        &self,
        language: Language,
        key: Key<A>,
        args: &A,
    ) -> Option<Vec<Piece>> {
        let bundle = if language == Language::ENGLISH {
            &self.english
        } else {
            self.translated_bundle(language)?
        };
        format_in(bundle, key, args)
    }

    /// The bundle of a language other than English, when the catalogue has it.
    fn translated_bundle(&self, language: Language) -> Option<&Bundle> {
        self.translated
            .iter()
            .find(|(candidate, _)| *candidate == language)
            .map(|(_, bundle)| bundle)
    }

    /// The catalogue of the English files and one more language whose single
    /// message file is `source`, for a test of a language the client does not
    /// ship.
    ///
    /// # Errors
    /// [`StartError`] as [`Catalogue::build`].
    #[cfg(test)]
    pub(crate) fn with_language(
        keys: &[KeyInfo],
        language: Language,
        source: &str,
    ) -> Result<Self, StartError> {
        let mut catalogue = Self::build(keys)?;
        catalogue
            .translated
            .push((language, bundle(language.tag(), &[source])?));
        Ok(catalogue)
    }
}

/// The bundle of the language `tag` made of `sources`.
pub(super) fn bundle(tag: &'static str, sources: &[&str]) -> Result<Bundle, StartError> {
    let language = tag.parse().map_err(|_| StartError::Tag { tag })?;
    let mut bundle = FluentBundle::new_concurrent(vec![language]);
    bundle.set_use_isolating(false);
    for source in sources {
        let resource =
            FluentResource::try_new((*source).to_owned()).map_err(|_| StartError::Parse { tag })?;
        bundle
            .add_resource(resource)
            .map_err(|_| StartError::Duplicate { tag })?;
    }
    Ok(bundle)
}

/// Whether `bundle` has a message `id` with a value.
fn has_text(bundle: &Bundle, id: &str) -> bool {
    bundle
        .get_message(id)
        .is_some_and(|message| message.value().is_some())
}

/// The pieces of `key` in the `chosen` bundle, else in the English one, else
/// the id of the key.
pub(super) fn render<A: Arguments>(
    chosen: Option<&Bundle>,
    english: &Bundle,
    key: Key<A>,
    args: &A,
) -> Vec<Piece> {
    chosen
        .and_then(|bundle| format_in(bundle, key, args))
        .or_else(|| format_in(english, key, args))
        .unwrap_or_else(|| vec![Piece::Words(key.id().to_owned())])
}

/// The pieces of `key` in `bundle`, or `None` when the message is missing,
/// holds an error, or has a place the shape does not have.
fn format_in<A: Arguments>(bundle: &Bundle, key: Key<A>, args: &A) -> Option<Vec<Piece>> {
    let pattern = bundle.get_message(key.id())?.value()?;
    let values = fluent_args::<A>(args, separator_of(bundle))?;
    let mut errors = Vec::new();
    let sentence = bundle.format_pattern(pattern, Some(&values), &mut errors);
    if !errors.is_empty() {
        return None;
    }
    let places = A::DECLARED
        .iter()
        .filter(|declared| declared.kind == Kind::Slot)
        .count();
    pieces::cut(&sentence, places)
}

/// The values of `args` as arguments of the format, when they are the ones
/// the shape declares. A figure is written with `separator` between its
/// groups of three digits.
fn fluent_args<A: Arguments>(args: &A, separator: char) -> Option<FluentArgs<'static>> {
    let values = args.values();
    if values.len() != A::DECLARED.len() {
        return None;
    }
    let mut out = FluentArgs::new();
    for (declared, value) in A::DECLARED.iter().zip(values) {
        if !value.fits(declared.kind) {
            return None;
        }
        out.set(declared.name, as_fluent(value, separator));
    }
    Some(out)
}

fn as_fluent(value: Value, separator: char) -> FluentValue<'static> {
    match value {
        Value::Count(count) => FluentValue::from(count),
        Value::Figure(figure) => FluentValue::from(grouped(figure, separator)),
        Value::Word(word) => FluentValue::from(word),
        Value::Slot(slot) => FluentValue::from(slot.marker().to_string()),
    }
}

/// The separator between the groups of three digits of a figure in the
/// language of `bundle`: a point in Spanish, a comma in every other language.
fn separator_of(bundle: &Bundle) -> char {
    match bundle
        .locales
        .first()
        .map(|locale| locale.language.as_str())
    {
        Some("es") => '.',
        _ => ',',
    }
}

/// `figure` in groups of three digits split by `separator`.
pub(super) fn grouped(figure: u64, separator: char) -> String {
    let digits = figure.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (place, digit) in digits.chars().enumerate() {
        if place > 0 && (digits.len() - place).is_multiple_of(3) {
            out.push(separator);
        }
        out.push(digit);
    }
    out
}
