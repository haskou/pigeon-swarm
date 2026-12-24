// SPDX-License-Identifier: AGPL-3.0-only
//! Spanish beside English: the start rule, the files against the keys, the
//! plural forms, the dates, and the spoken words of a seed.

use std::collections::BTreeSet;

use crate::test_probes::english;
use crate::text::arguments::{Clock, Counted, Day};
use crate::text::check::{Problem, check};
use crate::text::shell::{nodes, side, time};
use crate::text::spoken::{GROUPS, SpokenWords};
use crate::text::{Language, Texts, all_keys, first_run};

/// The words of the client in Spanish.
fn spanish() -> Texts {
    english().in_language(Language::SPANISH)
}

#[test]
fn the_start_language_is_that_of_the_system_when_it_is_english_or_spanish() {
    for (locales, expected) in [
        (vec!["es_ES.UTF-8"], Language::SPANISH),
        (vec!["es_MX"], Language::SPANISH),
        (vec!["es"], Language::SPANISH),
        (vec!["ES-es"], Language::SPANISH),
        (vec!["en_US.UTF-8"], Language::ENGLISH),
        (vec!["en"], Language::ENGLISH),
    ] {
        assert_eq!(
            Language::from_locales(locales.clone()),
            expected,
            "{locales:?}"
        );
    }
}

#[test]
fn any_other_or_missing_locale_starts_in_english() {
    for locales in [
        vec![],
        vec![""],
        vec!["C"],
        vec!["POSIX"],
        vec!["fr_FR.UTF-8"],
        vec!["de_DE"],
        vec!["esperanto"],
        vec!["e"],
    ] {
        assert_eq!(
            Language::from_locales(locales.clone()),
            Language::ENGLISH,
            "{locales:?}"
        );
    }
}

#[test]
fn the_first_locale_that_is_not_empty_decides() {
    // `LC_ALL` over `LC_MESSAGES` over `LANG`; an empty value is as good as none.
    assert_eq!(
        Language::from_locales(["", "es_ES", "en_US"]),
        Language::SPANISH
    );
    assert_eq!(
        Language::from_locales(["en_US", "es_ES", "es_ES"]),
        Language::ENGLISH
    );
    assert_eq!(
        Language::from_locales(["fr_FR", "es_ES", "es_ES"]),
        Language::ENGLISH,
        "a language the client does not ship is English, not the next locale"
    );
}

#[test]
fn a_tag_names_the_shipped_language_exactly_or_none() {
    for language in Language::ALL {
        assert_eq!(Language::from_tag(language.tag()), Some(*language));
    }
    for tag in ["", "ES", "es_ES", "fr", " es"] {
        assert_eq!(Language::from_tag(tag), None, "{tag:?}");
    }
}

#[test]
fn spanish_is_shipped_and_english_stays_the_default() {
    assert!(Language::ALL.contains(&Language::SPANISH));
    assert_eq!(Language::SPANISH.tag(), "es");
    assert_eq!(Language::DEFAULT, Language::ENGLISH);
}

/// The person who switches nodes is told that the old one still sees each start,
/// and how to end that.
#[test]
fn the_text_on_switching_nodes_says_in_both_languages_that_the_old_node_is_checked_until_it_is_removed()
 {
    use crate::text::shell::nodes::SWITCHING_TEXT;

    assert!(english().plain(SWITCHING_TEXT).as_str().ends_with(
        " Pigeon Swarm still checks your old node once at each start, so its owner can see when \
         and from which internet address you start it. After you switch, you can remove the old \
         node on this page."
    ));
    assert!(spanish().plain(SWITCHING_TEXT).as_str().ends_with(
        " Pigeon Swarm sigue comprobando tu nodo anterior una vez en cada arranque, así que su \
         propietario puede ver cuándo y desde qué dirección de internet lo arrancas. Después de \
         cambiar, puedes quitar el nodo anterior en esta página."
    ));
}

/// The ids of the messages in `source`, one per line that starts a message.
fn ids_of(source: &str) -> BTreeSet<&str> {
    source
        .lines()
        .filter(|line| !line.starts_with([' ', '#', '\n']))
        .filter_map(|line| line.split_once(" =").map(|(id, _)| id))
        .collect()
}

#[test]
fn the_spanish_files_hold_the_message_of_every_english_one_and_no_other() {
    let english: BTreeSet<&str> = Language::ENGLISH
        .files()
        .iter()
        .flat_map(|f| ids_of(f))
        .collect();
    let spanish: BTreeSet<&str> = Language::SPANISH
        .files()
        .iter()
        .flat_map(|f| ids_of(f))
        .collect();
    assert_eq!(english.len(), all_keys().count());
    assert_eq!(
        english.difference(&spanish).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "an English message with no Spanish one"
    );
    assert_eq!(
        spanish.difference(&english).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "a Spanish message with no English one"
    );
}

#[test]
fn a_spanish_message_with_a_value_its_key_does_not_take_is_a_problem() {
    let keys: Vec<_> = all_keys().copied().collect();
    let files: Vec<String> = Language::SPANISH
        .files()
        .iter()
        .map(|file| {
            file.replace(
                "first-run-steps-step = Paso { $step } de { $total }",
                "first-run-steps-step = Paso { $step } de { $total } { $extra }",
            )
        })
        .collect();
    let sources: Vec<&str> = files.iter().map(String::as_str).collect();
    assert_eq!(
        check(&sources, &keys),
        [Problem::UndeclaredArgument {
            id: "first-run-steps-step".to_owned(),
            name: "extra".to_owned(),
        }]
    );
}

#[test]
fn a_spanish_message_without_a_value_its_key_takes_is_a_problem() {
    let keys: Vec<_> = all_keys().copied().collect();
    let files: Vec<String> = Language::SPANISH
        .files()
        .iter()
        .map(|file| {
            file.replace(
                "first-run-steps-step = Paso { $step } de { $total }",
                "first-run-steps-step = Paso { $step }",
            )
        })
        .collect();
    let sources: Vec<&str> = files.iter().map(String::as_str).collect();
    assert_eq!(
        check(&sources, &keys),
        [Problem::UnusedArgument {
            id: "first-run-steps-step".to_owned(),
            name: "total",
        }]
    );
}

#[test]
fn a_spanish_file_with_a_message_less_leaves_a_key_without_text() {
    let keys: Vec<_> = all_keys().copied().collect();
    let files: Vec<String> = Language::SPANISH
        .files()
        .iter()
        .map(|file| file.replace("common-close = Cerrar\n", ""))
        .collect();
    let sources: Vec<&str> = files.iter().map(String::as_str).collect();
    assert_eq!(
        check(&sources, &keys),
        [Problem::KeyWithoutText { id: "common-close" }]
    );
}

#[test]
fn a_count_picks_the_spanish_singular_and_plural() {
    let said = spanish();
    assert_eq!(
        said.words(side::UNREADABLE, &Counted { count: 1 }).as_str(),
        "1 contacto no se puede leer en este dispositivo"
    );
    assert_eq!(
        said.words(side::UNREADABLE, &Counted { count: 3 }).as_str(),
        "3 contactos no se pueden leer en este dispositivo"
    );
}

#[test]
fn a_day_is_written_in_spanish_with_its_own_names() {
    let said = spanish();
    let day = Day {
        weekday: 1,
        day: 5,
        month: 1,
        year: 2026,
    };
    assert_eq!(
        said.words(time::DAY, &day).as_str(),
        "lunes, 5 de enero de 2026"
    );
    let clock = Clock::new(7, 5);
    assert_eq!(said.words(time::CLOCK, &clock).as_str(), "07:05");
}

#[test]
fn the_spanish_spoken_words_are_all_spanish_complete_and_all_different() {
    let words = SpokenWords::of(&spanish());
    assert_eq!(words.language(), Language::SPANISH);
    assert_eq!(
        words.closed_words(),
        [
            "cero",
            "uno",
            "dos",
            "tres",
            "cuatro",
            "cinco",
            "seis",
            "siete",
            "ocho",
            "nueve",
            "letra o",
            "letra ele",
            "i griega",
            "be",
            "uve"
        ]
    );
    // Zero and the letter o, one and the letter l are four words that differ.
    assert_ne!(words.word('0'), words.word('o'));
    assert_ne!(words.word('1'), words.word('l'));
    assert_eq!(words.word('O'), words.word('o'));
    assert_eq!(words.word('L'), words.word('l'));
    let labels: Vec<&str> = (1..=GROUPS).map(|n| words.group_label(n)).collect();
    assert_eq!(labels[0], "Grupo 1");
    assert_eq!(labels[15], "Grupo 16");
    assert_eq!(labels.iter().collect::<BTreeSet<_>>().len(), 16);
}

#[test]
fn the_texts_of_the_saved_node_name_the_next_unlock_and_the_account_in_both_languages() {
    let rows = [
        (
            nodes::SAVED_TEXT,
            "Pigeon Swarm connects through this node the next time you unlock it. ",
            "Pigeon Swarm se conectará por este nodo la próxima vez que lo desbloquees. ",
        ),
        (
            nodes::STAYING_TEXT,
            "Pigeon Swarm keeps using your current entry node until you save the new one and unlock again. ",
            "Pigeon Swarm sigue usando tu nodo de entrada actual hasta que guardes el nuevo y vuelvas a desbloquear. ",
        ),
        (
            nodes::UNREADABLE_TEXT,
            "Pigeon Swarm could not read the saved node of this account. Choose a node below and it will be saved in its place.",
            "Pigeon Swarm no pudo leer el nodo guardado de esta cuenta. Elige un nodo más abajo y se guardará en su lugar.",
        ),
        (
            first_run::node::ERROR_NOT_SAVED_TEXT,
            "Pigeon Swarm could not save this node, so it will not use it. Check that the profile folder is yours and closed to other users, then try again.",
            "Pigeon Swarm no pudo guardar este nodo, así que no lo usará. Comprueba que la carpeta del perfil es tuya y está cerrada a otros usuarios, y vuelve a intentarlo.",
        ),
    ];
    for (key, in_english, in_spanish) in rows {
        let said = english().plain(key).to_string();
        assert!(said.starts_with(in_english), "{said}");
        let said = spanish().plain(key).to_string();
        assert!(said.starts_with(in_spanish), "{said}");
    }
}

/// The letters of the seed alphabet whose Spanish name a voice does not say
/// for the bare letter: a bare `y` is read as the conjunction, which sounds
/// like the letter `i`, and a bare `b` and `v` sound the same in many voices.
const AMBIGUOUS_IN_SPANISH: [char; 3] = ['y', 'b', 'v'];

#[test]
fn every_letter_with_an_ambiguous_spanish_name_has_a_word_of_its_own() {
    let words = SpokenWords::of(&spanish());
    for letter in AMBIGUOUS_IN_SPANISH {
        let word = words.word(letter).expect("a word of its own");
        assert!(!word.is_empty() && word != letter.to_string(), "{letter}");
        assert_eq!(
            words.word(letter.to_ascii_uppercase()),
            Some(word),
            "{letter}"
        );
    }
    assert_eq!(words.word('y'), Some("i griega"));
    assert_eq!(words.word('b'), Some("be"));
    assert_eq!(words.word('v'), Some("uve"));
}

#[test]
fn the_spanish_forms_of_all_36_characters_are_pairwise_different() {
    use crate::port::first_run::seed::spell_group;
    let words = SpokenWords::of(&spanish());
    let forms: BTreeSet<String> = ('0'..='9')
        .chain('a'..='z')
        .map(|character| spell_group(&character.to_string(), &words).to_string())
        .collect();
    assert_eq!(forms.len(), 36, "{forms:?}");
    // The bare letter `i` stays what it is, and `y` is not said like it.
    assert!(forms.contains("i") && forms.contains("i griega"));
}
