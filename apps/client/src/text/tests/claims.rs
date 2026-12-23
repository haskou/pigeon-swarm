// SPDX-License-Identifier: AGPL-3.0-only
//! What no text of the app may claim: that the devices of an account show the
//! same messages (this version does not, and says so), and what a removed
//! device cannot know: who removed it, whether its messages were read, or what
//! became of the account.

use crate::test_probes::english;
use crate::text::shell::chat::{
    OTHER_DEVICES, SEND_DEVICE_REMOVED_TEXT, SEND_DEVICE_REMOVED_TITLE,
};
use crate::text::shell::notice::OPEN_DEVICE_REMOVED_TITLE;
use crate::text::{Language, notices, removed};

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

/// Parts of a sentence that would say that messages were read, who removed the
/// device, or that the account is gone, in every language of the client.
const NOT_KNOWN: [&str; 24] = [
    "were read",
    "was read",
    "been read",
    "have read",
    "nobody read",
    "removed by",
    "removed it",
    "removed this device",
    "you removed",
    "account was deleted",
    "account was closed",
    "deleted account",
    "se leyeron",
    "se han leído",
    "ha leído tus",
    "nadie ha",
    "quitado por",
    "has quitado",
    "ha quitado",
    "quitaste",
    "la cuenta se eliminó",
    "la cuenta se borró",
    "se eliminó tu cuenta",
    "se borró tu cuenta",
];

/// The parts of [`NOT_KNOWN`] that `text` holds.
fn not_known_in(text: &str) -> Vec<&'static str> {
    let text = text.to_lowercase();
    NOT_KNOWN
        .into_iter()
        .filter(|claim| text.contains(claim))
        .collect()
}

#[test]
fn no_text_of_a_removed_device_says_who_removed_it_or_what_was_read() {
    let groups = notices::GROUPS.iter().chain(removed::GROUPS);
    let own: Vec<_> = groups.flat_map(|group| group.iter()).collect();
    assert!(own.len() > 8, "{}", own.len());
    for &language in Language::ALL {
        let texts = english().in_language(language);
        // The two files hold nothing but texts about the devices.
        for id in own.iter().map(|key| key.id) {
            let line = language
                .files()
                .iter()
                .flat_map(|file| file.lines())
                .find(|line| line.starts_with(&format!("{id} =")))
                .unwrap_or_else(|| panic!("{id} in {language:?}"));
            assert_eq!(not_known_in(line), Vec::<&str>::new(), "{line}");
        }
        for key in [
            OPEN_DEVICE_REMOVED_TITLE,
            SEND_DEVICE_REMOVED_TITLE,
            SEND_DEVICE_REMOVED_TEXT,
        ] {
            let text = texts.plain(key).to_string();
            assert_eq!(not_known_in(&text), Vec::<&str>::new(), "{text}");
        }
    }
}

#[test]
fn the_search_for_what_is_not_known_finds_one_of_each_in_each_language() {
    // The control of the test above.
    for planted in [
        "Your messages were read.",
        "This device was removed by another device.",
        "Your account was deleted.",
        "Se leyeron tus mensajes.",
        "Este dispositivo fue quitado por otra persona.",
        "Se eliminó tu cuenta.",
    ] {
        assert_eq!(not_known_in(planted).len(), 1, "{planted}");
    }
}
