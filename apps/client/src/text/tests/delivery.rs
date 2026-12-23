// SPDX-License-Identifier: AGPL-3.0-only
//! The words under an own message, in English and in Spanish: what they never
//! say about the devices of the contact.

use std::rc::Rc;

use crate::model::shell::strings::Line;
use crate::model::shell::strings::chat::delivery_words;
use crate::port::chat::{Delivery, Rest};
use crate::text::catalogue::Catalogue;
use crate::text::shell::chat;
use crate::text::{Language, Named, Part, Texts, UserText, all_keys, load};

/// The texts in English, and in Spanish over the English catalogue.
fn both() -> [Texts; 2] {
    const FILE: &str = include_str!("../../../messages/es/shell.ftl");
    let english = load().unwrap_or_else(|error| panic!("{error}"));
    let keys: Vec<_> = all_keys().copied().collect();
    let language = Language::new("es", &[FILE]);
    let spanish =
        Catalogue::with_language(&keys, language, FILE).unwrap_or_else(|error| panic!("{error}"));
    [
        Texts::new(Rc::new(english), Language::ENGLISH),
        Texts::new(Rc::new(spanish), language),
    ]
}

/// The words of `line`, with "Ada" where the name goes.
fn said(texts: &Texts, line: Line) -> String {
    match line {
        Line::Plain(key) => texts.plain(key).to_string(),
        Line::Named(key) => texts
            .sentence(key, &Named, &[UserText::new("Ada".to_owned())])
            .iter()
            .map(|part| match part {
                Part::Words(words) => words.as_str(),
                Part::Name(name) => name.as_str(),
            })
            .collect(),
    }
}

/// Whether `text` gives a number, or a word for a device.
fn tells_of_devices(text: &str) -> bool {
    const WORDS: [&str; 9] = [
        "device",
        "phone",
        "computer",
        "laptop",
        "dispositivo",
        "teléfono",
        "móvil",
        "ordenador",
        "portátil",
    ];
    let text = text.to_lowercase();
    text.contains(|letter: char| letter.is_numeric())
        || WORDS.iter().any(|word| text.contains(word))
}

#[test]
fn no_partial_state_names_a_number_or_a_device() {
    for texts in both() {
        let mut seen = std::collections::BTreeSet::new();
        for state in [
            Delivery::Partly(Rest::Waiting),
            Delivery::Partly(Rest::NoAnswer),
            Delivery::Partly(Rest::Lost),
            Delivery::NoAnswer,
            Delivery::NotKnown,
            Delivery::NotDelivered(None),
        ] {
            let words = delivery_words(state, true);
            let short = delivery_words(state, false).line;
            let short = Some(short).filter(|short| *short != words.line);
            for line in [Some(words.line), words.more, short].into_iter().flatten() {
                let text = said(&texts, line);
                assert!(!text.is_empty(), "{state:?}");
                assert!(!tells_of_devices(&text), "{state:?}: {text}");
                assert!(seen.insert(text), "{state:?} shares its words");
            }
        }
        let above = texts.plain(chat::NOT_KNOWN_ABOVE).to_string();
        assert!(!tells_of_devices(&above), "{above}");
    }
    // The controls: what the words must not say is found.
    for planted in ["On 2 of them", "One device has it", "Falta un dispositivo"] {
        assert!(tells_of_devices(planted), "{planted}");
    }
}

#[test]
fn a_waiting_message_the_app_does_not_send_again_never_says_that_it_does() {
    // What says so, in each language.
    let keeps_trying = ["keeps trying", "sigue intentándolo"];
    for (texts, says) in both().iter().zip(keeps_trying) {
        for state in [Delivery::Waiting, Delivery::Partly(Rest::Waiting)] {
            let words = delivery_words(state, false);
            let line = said(texts, words.line);
            assert!(!line.is_empty() && !line.contains(says), "{line}");
            assert_eq!(words.more, None, "{state:?}");
            // The control: a message the app sends again says it.
            let line = said(texts, delivery_words(state, true).line);
            assert!(line.contains(says), "{line}");
        }
    }
}

#[test]
fn the_two_languages_say_the_states_in_words_of_their_own() {
    let [english, spanish] = both();
    for state in [
        Delivery::Waiting,
        Delivery::Partly(Rest::Waiting),
        Delivery::Partly(Rest::NoAnswer),
        Delivery::Partly(Rest::Lost),
        Delivery::NoAnswer,
        Delivery::NotKnown,
    ] {
        let line = delivery_words(state, true).line;
        assert_ne!(said(&english, line), said(&spanish, line), "{state:?}");
    }
}
