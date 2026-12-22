// SPDX-License-Identifier: AGPL-3.0-only
//! What no text of the app may claim about the messages of the other devices
//! of an account: this version does not show them, and says so.

use crate::test_probes::english;
use crate::text::Language;
use crate::text::shell::chat::OTHER_DEVICES;

/// Words that would claim that the devices hold the same messages, in every
/// language of the client.
const CLAIMS: [&str; 4] = ["sync", "sincron", "all your messages", "todos tus mensajes"];

/// Starts of the words that would say when it changes.
const DATES: [&str; 17] = [
    "soon", "later", "next", "version", "will", "tomorrow", "week", "month", "year", "pronto",
    "adelante", "próxim", "versión", "será", "mañana", "semana", "año",
];

/// Whether `text` says when something happens: in digits, or in a word that
/// starts as one of [`DATES`].
fn says_when(text: &str) -> bool {
    let text = text.to_lowercase();
    text.chars().any(char::is_numeric)
        || text
            .split(|letter: char| !letter.is_alphabetic())
            .any(|word| DATES.iter().any(|date| word.starts_with(date)))
}

/// The lines of the message file `file` that hold a claim. Its comments are
/// not texts of the app.
fn claims_in(file: &str) -> Vec<String> {
    file.lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_lowercase)
        .filter(|line| CLAIMS.iter().any(|claim| line.contains(claim)))
        .collect()
}

#[test]
fn no_text_of_the_app_says_that_the_devices_hold_the_same_messages() {
    for &language in Language::ALL {
        assert!(!language.files().is_empty(), "{language:?}");
        for file in language.files() {
            assert_eq!(claims_in(file), Vec::<String>::new(), "{language:?}");
        }
    }
}

#[test]
fn the_search_for_a_claim_finds_one_in_each_language() {
    // The control of the test above.
    for planted in [
        "a = Your devices are Synchronised.",
        "a = You see all your messages here.",
        "a = Tus dispositivos están sincronizados.",
        "a = Aquí ves todos tus mensajes.",
    ] {
        assert_eq!(claims_in(planted).len(), 1, "{planted}");
    }
    assert_eq!(claims_in("# A comment about sync."), Vec::<String>::new());
}

#[test]
fn the_text_about_the_other_devices_gives_no_date() {
    for &language in Language::ALL {
        let text = english().in_language(language).plain(OTHER_DEVICES);
        assert!(!says_when(&text.to_string()), "{text}");
    }
}

#[test]
fn the_search_for_a_date_finds_one_in_words_and_one_in_digits_in_each_language() {
    // The control of the test above.
    for planted in [
        "They are shown here in a month.",
        "They are shown here from 2027.",
        "Se muestran aquí a partir de mañana.",
        "Se muestran aquí a partir de 2027.",
    ] {
        assert!(says_when(planted), "{planted}");
    }
}
