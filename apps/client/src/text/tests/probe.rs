// SPDX-License-Identifier: AGPL-3.0-only
//! The test language: long, from right to left, with the six plural forms of
//! Arabic. It is made from the list of keys, so a key added to the client has a
//! message in it at once.

use crate::test_probes::english;
use crate::text::arguments::Counted;
use crate::text::leftovers::english_left;
use crate::text::probe::{self, source, texts};
use crate::text::shell::{side, time};
use crate::text::spoken::SpokenWords;
use crate::text::{Language, all_keys};

/// The check of the message files, over the source of the test language.
#[test]
fn the_test_language_passes_the_check_of_the_message_files() {
    let keys: Vec<_> = all_keys().copied().collect();
    let problems = crate::text::check::check(&[&source()], &keys);
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn every_message_of_the_test_language_is_longer_than_the_english_one() {
    let said = texts();
    let plain = english();
    for info in all_keys().filter(|info| info.declared.is_empty()) {
        let own = said.plain(crate::text::Key::<crate::text::NoArgs>::new(info.id));
        let theirs = plain.plain(crate::text::Key::<crate::text::NoArgs>::new(info.id));
        assert!(
            own.chars().count() > theirs.chars().count(),
            "{}: {own} / {theirs}",
            info.id
        );
        assert!(
            english_left(&format!("<p>{own}</p>")).is_empty(),
            "{}: {own}",
            info.id
        );
    }
}

#[test]
fn the_test_language_picks_one_of_the_six_plural_forms() {
    let said = texts();
    for (count, word) in [
        (0, "صفر"),
        (1, "واحد"),
        (2, "اثنان"),
        (5, "قليل"),
        (11, "كثير"),
        (100, "آخر"),
    ] {
        let text = said.words(side::UNREADABLE, &Counted { count });
        assert!(text.contains(word), "{count}: {text}");
        assert!(text.contains(&count.to_string()), "{count}: {text}");
    }
}

#[test]
fn the_test_language_writes_the_time_with_twelve_hours_and_its_own_names() {
    use crate::model::shell::time::{clock, day_line};
    use pigeon_platform::utc_offset::UtcOffset;
    let evening = 1_794_441_600_000 + (17 * 60 + 55) * 60_000;
    let said = texts();
    assert_eq!(
        said.words(time::CLOCK, &clock(evening, UtcOffset::UTC)),
        "5:55 م"
    );
    assert_eq!(
        said.words(time::CLOCK, &clock(1_794_441_600_000, UtcOffset::UTC)),
        "12:00 ص"
    );
    assert_eq!(
        said.words(time::DAY, &day_line(evening, UtcOffset::UTC)),
        "الخميس، 12 نوفمبر 2026"
    );
    // The English of the same moment is not the same text.
    assert_eq!(
        english().words(time::CLOCK, &clock(evening, UtcOffset::UTC)),
        "17:55"
    );
}

#[test]
fn the_spoken_words_of_the_test_language_are_fifteen_words_and_sixteen_labels() {
    let words = SpokenWords::of(&texts());
    assert_eq!(words.language(), Language::PROBE);
    let closed = words.closed_words();
    let different: std::collections::BTreeSet<_> = closed.iter().collect();
    assert_eq!(different.len(), 15);
    assert!(closed.iter().all(|word| !word.is_empty()));
    assert_eq!(words.word('0'), Some(closed[0]));
    assert_eq!(words.word('o'), Some(closed[10]));
    assert_eq!(words.word('L'), Some(closed[11]));
    assert!((1..=16).all(|number| !words.group_label(number).is_empty()));
    assert!(words.group_label(3).contains('3'));
    assert_eq!(words.group_label(0), "");
    assert_eq!(words.group_label(17), "");
}

#[test]
fn one_missing_spoken_word_makes_the_whole_table_english() {
    for missing in ["first-run-spoken-seven", "first-run-spoken-check-letter"] {
        let without = source()
            .lines()
            .filter(|line| !line.starts_with(missing))
            .collect::<Vec<_>>()
            .join("\n");
        let catalogue = probe::with_source(&without);
        let page = crate::text::Texts::new(catalogue, Language::PROBE);
        let words = SpokenWords::of(&page);
        assert_eq!(words.language(), Language::ENGLISH, "{missing}");
        assert_eq!(words, SpokenWords::of(&english()), "{missing}");
        // The label element carries the language of the table, so a screen
        // reader reads the English words with English sounds.
        assert_eq!(words.language().tag(), "en", "{missing}");
    }
}
