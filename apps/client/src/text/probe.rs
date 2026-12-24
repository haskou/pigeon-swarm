// SPDX-License-Identifier: AGPL-3.0-only
//! A language of the tests only: long, written from right to left, with the six
//! plural forms of Arabic.
//!
//! It is made here from the list of keys of the client and is no file that
//! ships. Every message is a long Arabic text that uses each value its key
//! declares, so a screen drawn in it shows every message of the screen at
//! three times the length of the English one or more, and any English word left
//! on the screen is a text that did not go through the layer.

use std::fmt::Write as _;
use std::rc::Rc;

use super::arguments::Kind;
use super::{Catalogue, KeyInfo, Language, Texts, all_keys};

impl Language {
    /// The language the tests make for themselves. It has no file and is in no
    /// list of languages; the tag is the one whose plural forms it uses.
    pub(crate) const PROBE: Self = Self::new("ar", &[]);
}

/// The filler of a message: Arabic words, with no English in it.
const LONG: &str = "هذا نص اختبار طويل جدا يملأ المكان ويمتد على أكثر من سطر \
                    ليختبر تخطيط الشاشة عندما تكون اللغة أطول بكثير من الإنجليزية \
                    وتكتب من اليمين إلى اليسار";

/// The words that tell the plural forms apart, in the order of the forms.
const FORMS: [(&str, &str); 5] = [
    ("zero", "صفر"),
    ("one", "واحد"),
    ("two", "اثنان"),
    ("few", "قليل"),
    ("many", "كثير"),
];

/// The default form of a count.
const OTHER: &str = "آخر";

/// The names of the days of the week, from Monday.
const WEEKDAYS: [&str; 7] = [
    "الاثنين",
    "الثلاثاء",
    "الأربعاء",
    "الخميس",
    "الجمعة",
    "السبت",
    "الأحد",
];

/// The names of the months, from January.
const MONTHS: [&str; 12] = [
    "يناير",
    "فبراير",
    "مارس",
    "أبريل",
    "مايو",
    "يونيو",
    "يوليو",
    "أغسطس",
    "سبتمبر",
    "أكتوبر",
    "نوفمبر",
    "ديسمبر",
];

/// The message file of the language: one message for every key.
pub(crate) fn source() -> String {
    let mut file = String::new();
    for (index, info) in all_keys().enumerate() {
        file.push_str(&message(index, info));
    }
    file
}

thread_local! {
    /// The messages of the client with the test language added, made once: a
    /// test draws many pages, and to read every message again takes longer than
    /// to draw one. Nothing can change them.
    static CATALOGUE: Rc<Catalogue> = with_source(&source());
}

/// The messages of the client with the test language added.
pub(crate) fn catalogue() -> Rc<Catalogue> {
    CATALOGUE.with(Rc::clone)
}

/// The messages of the client with the test language made of `source`.
pub(crate) fn with_source(source: &str) -> Rc<Catalogue> {
    let keys: Vec<KeyInfo> = all_keys().copied().collect();
    let catalogue = Catalogue::with_language(&keys, Language::PROBE, source)
        .unwrap_or_else(|error| panic!("{error}"));
    Rc::new(catalogue)
}

/// The words of the client in the test language.
pub(crate) fn texts() -> Texts {
    Texts::new(catalogue(), Language::PROBE)
}

/// The message of the key `info`, the `index`-th of the list.
fn message(index: usize, info: &KeyInfo) -> String {
    match info.id {
        "shell-time-clock" => clock(info.id),
        "shell-time-day" => day(info.id),
        _ => generic(&ordinal(index), info),
    }
}

/// `index` in the digits of the language, so that no two messages are alike.
fn ordinal(index: usize) -> String {
    index
        .to_string()
        .chars()
        .filter_map(|digit| digit.to_digit(10))
        .filter_map(|digit| char::from_u32(0x0660 + digit))
        .collect()
}

/// A long text that uses every value of the key, and one text for each plural
/// form when the key has a count.
fn generic(ordinal: &str, info: &KeyInfo) -> String {
    let counter = info
        .declared
        .iter()
        .find(|declared| matches!(declared.kind, Kind::Count));
    let rest = |text: &mut String| {
        let others = info
            .declared
            .iter()
            .filter(|declared| Some(declared.name) != counter.map(|found| found.name));
        for declared in others {
            match declared.kind {
                Kind::Word(words) => push_word_choice(text, declared.name, words),
                Kind::Count | Kind::Figure | Kind::Slot => {
                    let _ = write!(text, " {{ ${} }}", declared.name);
                }
            }
        }
    };
    let mut message = String::new();
    let Some(counter) = counter else {
        let _ = write!(
            message,
            "{} = {LONG} {LONG} {LONG} {LONG} {ordinal}",
            info.id
        );
        rest(&mut message);
        message.push('\n');
        return message;
    };
    let _ = writeln!(message, "{} =\n    {{ ${} ->", info.id, counter.name);
    for (form, word) in FORMS {
        let _ = write!(
            message,
            "        [{form}] {word} {LONG} {ordinal} {{ ${} }}",
            counter.name
        );
        rest(&mut message);
        message.push('\n');
    }
    let _ = write!(
        message,
        "       *[other] {OTHER} {LONG} {ordinal} {{ ${} }}",
        counter.name
    );
    rest(&mut message);
    message.push_str("\n    }\n");
    message
}

/// A text for each word of the closed list `words`, chosen by `$name`.
fn push_word_choice(text: &mut String, name: &str, words: &[&str]) {
    let _ = writeln!(text, " {{ ${name} ->");
    for (index, word) in words.iter().enumerate() {
        let mark = if index + 1 == words.len() { "*" } else { " " };
        let _ = writeln!(text, "            {mark}[{word}] {}", ordinal(index));
    }
    text.push_str("        }");
}

/// The clock of 12 hours with the half of the day after it.
fn clock(id: &str) -> String {
    let mut message = format!("{id} =\n    {{ $hour ->\n");
    for hour in 0..23_u8 {
        let shown = if hour % 12 == 0 { 12 } else { hour % 12 };
        let half = if hour < 12 { "ص" } else { "م" };
        let _ = writeln!(message, "        [{hour}] {shown}:{{ $minute }} {half}");
    }
    message.push_str("       *[23] 11:{ $minute } م\n    }\n");
    message
}

/// The day with the name of the weekday first, then the day, the month and
/// the year.
fn day(id: &str) -> String {
    let mut message = format!("{id} = {{ $weekday ->\n");
    push_names(&mut message, &WEEKDAYS);
    message.push_str("    }، { $day } { $month ->\n");
    push_names(&mut message, &MONTHS);
    message.push_str("    } { $year }\n");
    message
}

/// The choices of a list of names, numbered from 1; the last is the default.
fn push_names(message: &mut String, names: &[&str]) {
    for (index, name) in names.iter().enumerate() {
        let number = index + 1;
        let mark = if number == names.len() { "*" } else { " " };
        let _ = writeln!(message, "       {mark}[{number}] {name}");
    }
}
