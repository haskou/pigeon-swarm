// SPDX-License-Identifier: AGPL-3.0-only
//! The words under an own message, in English and in Spanish: what they never
//! say about the devices of the contact.

use std::rc::Rc;

use crate::model::shell::strings::chat::{Loudness, delivery_words, short_words};
use crate::port::chat::{Delivery, Rest};
use crate::text::catalogue::Catalogue;
use crate::text::shell::chat;
use crate::text::{Language, Texts, all_keys, load};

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
            Delivery::Partly(Rest::Paused),
            Delivery::Partly(Rest::NoAnswer),
            Delivery::Partly(Rest::Lost),
            Delivery::NoAnswer,
            Delivery::NotKnown,
            Delivery::NotDelivered(None),
        ] {
            let words = delivery_words(state, true, true);
            let short = delivery_words(state, false, true).line;
            let short = Some(short).filter(|short| *short != words.line);
            for line in [Some(words.line), words.more, short].into_iter().flatten() {
                let text = texts.plain(line).to_string();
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
            let words = delivery_words(state, false, true);
            let line = texts.plain(words.line).to_string();
            assert!(!line.is_empty() && !line.contains(says), "{line}");
            assert_eq!(words.more, None, "{state:?}");
            // The control: a message the app sends again says it.
            let line = texts
                .plain(delivery_words(state, true, true).line)
                .to_string();
            assert!(line.contains(says), "{line}");
        }
    }
}

#[test]
fn the_two_languages_say_the_states_in_words_of_their_own() {
    let [english, spanish] = both();
    for state in [
        Delivery::Waiting,
        Delivery::Paused,
        Delivery::Partly(Rest::Waiting),
        Delivery::Partly(Rest::Paused),
        Delivery::Partly(Rest::NoAnswer),
        Delivery::Partly(Rest::Lost),
        Delivery::NoAnswer,
        Delivery::NotKnown,
    ] {
        let line = delivery_words(state, true, true).line;
        assert_ne!(english.plain(line), spanish.plain(line), "{state:?}");
    }
}

/// What a paused message says in each language: the state, in the chat and in the
/// list of chats, for the whole message and for some places.
const PAUSED: [[(&str, &str); 2]; 2] = [
    [
        ("This message is paused.", "Paused"),
        (
            "This message is paused for some of the places where this person uses Pigeon Swarm.",
            "Paused for some places",
        ),
    ],
    [
        ("Este mensaje está en pausa.", "En pausa"),
        (
            "Este mensaje está en pausa para algunos de los sitios donde esta persona usa Pigeon Swarm.",
            "En pausa para algunos sitios",
        ),
    ],
];

/// Why it is paused and what to do, in each language.
const PAUSED_WHY: [&str; 2] = [
    "The keys of this contact changed. Compare the number first.",
    "Las claves de este contacto cambiaron. Compara primero el número.",
];

#[test]
fn a_paused_message_promises_nothing_and_does_not_say_that_it_was_not_sent() {
    let never = [
        &["keeps trying", "waiting to send", "not sent", "will be"][..],
        &[
            "sigue intentándolo",
            "esperando",
            "no enviado",
            "se enviará",
        ],
    ];
    for (((texts, said), why), never) in both().iter().zip(PAUSED).zip(PAUSED_WHY).zip(never) {
        let states = [Delivery::Paused, Delivery::Partly(Rest::Paused)];
        for (state, (long, short)) in states.into_iter().zip(said) {
            // Whether the app sends other messages again changes nothing.
            for app_retries in [true, false] {
                let newest = delivery_words(state, app_retries, true);
                assert_eq!(texts.plain(newest.line).to_string(), long);
                let more = newest.more.expect("why it is paused");
                assert_eq!(texts.plain(more).to_string(), why);
                assert_eq!(newest.loudness, Loudness::Warn);
                let older = delivery_words(state, app_retries, false);
                assert_eq!(older.line, newest.line);
                assert_eq!((older.more, older.loudness), (None, Loudness::Quiet));
            }
            let (key, loudness) = short_words(state);
            assert_eq!(texts.plain(key).to_string(), short);
            assert_eq!(loudness, Loudness::Warn);
            for text in [long, short, why] {
                let text = text.to_lowercase();
                assert!(!never.iter().any(|words| text.contains(words)), "{text}");
            }
        }
    }
}
