// SPDX-License-Identifier: AGPL-3.0-only
//! The language of the window as one value the screens read.
//!
//! The root holds the language in a signal and the catalogue it was given at
//! the launch, and provides both as a context. A screen calls [`texts`] when it
//! draws, so a change of the language draws it again. The models hold keys and
//! values, never formatted text.

use std::rc::Rc;

use dioxus::core::{AttributeValue, IntoAttributeValue};
use dioxus::prelude::*;

use crate::text::{Catalogue, Language, Message, Texts};

/// A message is the value of an attribute as it is: the layer made it.
impl IntoAttributeValue for Message {
    fn into_value(self) -> AttributeValue {
        AttributeValue::Text(self.as_str().to_owned())
    }
}

/// The catalogue, as a value of the root context of the page. It is built
/// before the window and never changes.
#[derive(Clone)]
pub struct CatalogueHandle(pub Rc<Catalogue>);

/// The language the window starts in, as a value of the root context. The
/// root takes it once; without it the page starts in [`Language::DEFAULT`].
#[derive(Clone, Copy)]
pub struct StartLanguage(pub Language);

/// What [`texts`] reads: the catalogue and the signal of the language.
#[derive(Clone)]
struct TextContext {
    catalogue: Rc<Catalogue>,
    language: Signal<Language>,
}

/// Gives the page its words, in the language of the [`StartLanguage`] of the
/// root context or, when there is none, [`Language::DEFAULT`], and returns
/// them for the root. Call it once, in the root component, with the
/// [`CatalogueHandle`] of the root context.
pub fn provide_texts(catalogue: Rc<Catalogue>) -> Texts {
    let start = try_use_context::<StartLanguage>().map_or(Language::DEFAULT, |start| start.0);
    provide_texts_in(catalogue, start)
}

/// As [`provide_texts`], with the page in `start` instead of the language of
/// the client; a test of another language opens its page with it.
pub fn provide_texts_in(catalogue: Rc<Catalogue>, start: Language) -> Texts {
    let language = use_signal(|| start);
    let context = use_context_provider(|| TextContext {
        catalogue,
        language,
    });
    texts_of(&context)
}

/// The words of the page in its language. Reading it makes the component that
/// calls it draw again when the language changes. It needs [`provide_texts`]
/// above it.
#[must_use]
pub fn texts() -> Texts {
    texts_of(&consume_context::<TextContext>())
}

fn texts_of(context: &TextContext) -> Texts {
    Texts::new(Rc::clone(&context.catalogue), (context.language)())
}

/// Changes the language of the whole page: every component that reads
/// [`texts`] draws again in `language`. It needs [`provide_texts`] above it.
pub fn set_language(language: Language) {
    let mut signal = consume_context::<TextContext>().language;
    signal.set(language);
}
