// SPDX-License-Identifier: AGPL-3.0-only
//! The words a screen reader says for the characters of a seed or an account
//! number, and the label of a group of the seed.
//!
//! The words are closed and the same for every seed: the ten digit words,
//! "letter o", "letter l", the words of the letters y, b and v, the name of the
//! check letter, and the sixteen labels "Group n". [`SpokenWords::of`]
//! formats all of them at once, in a fixed order, from one language, and
//! nothing else formats a spoken word. The caller makes the table before the
//! call that reveals a seed and hands it to the code that spells; that code
//! picks words from it and joins them. No seed character, group or spoken form
//! is an argument, a place or a choice of the formatter, so the formatter, the
//! logs and the catalogue test never hold one (ADR 0037 section 2.7).
//!
//! The whole table comes from one language. When one word fails in the
//! language of the page, the whole table is the English one and
//! [`SpokenWords::language`] says so, so the element that carries a label can
//! declare it.

use zeroize::Zeroizing;

use super::arguments::Numbered;
use super::first_run::spoken;
use super::language::Language;
use super::shown::Message;
use super::{Key, NoArgs, Texts};

/// How many groups a seed has: the labels `Group 1` to `Group 16`.
pub const GROUPS: u8 = 16;

/// The keys of the ten digit words, from zero to nine.
const DIGITS: [Key<NoArgs>; 10] = [
    spoken::ZERO,
    spoken::ONE,
    spoken::TWO,
    spoken::THREE,
    spoken::FOUR,
    spoken::FIVE,
    spoken::SIX,
    spoken::SEVEN,
    spoken::EIGHT,
    spoken::NINE,
];

/// The spoken words of one language, all formatted before any seed exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpokenWords {
    language: Language,
    digits: [Message; 10],
    letter_o: Message,
    letter_l: Message,
    letter_y: Message,
    letter_b: Message,
    letter_v: Message,
    check_letter: Message,
    groups: Vec<Message>,
}

impl SpokenWords {
    /// Formats the whole table in the language of `texts`, in a fixed order:
    /// the digits from zero, "letter o", "letter l", the letters y, b and v,
    /// the name of the check letter, then the groups from 1.
    /// When one word has no message in that language the whole table is the
    /// English one.
    #[must_use]
    pub fn of(texts: &Texts) -> Self {
        Self::strict(texts)
            .or_else(|| Self::strict(&texts.in_language(Language::ENGLISH)))
            .unwrap_or_else(|| Self::fallback(&texts.in_language(Language::ENGLISH)))
    }

    /// The table in the language of `texts` alone, or `None` when a word is
    /// missing there.
    fn strict(texts: &Texts) -> Option<Self> {
        let [zero, one, two, three, four, five, six, seven, eight, nine] = DIGITS;
        let digits = [
            texts.strict(zero)?,
            texts.strict(one)?,
            texts.strict(two)?,
            texts.strict(three)?,
            texts.strict(four)?,
            texts.strict(five)?,
            texts.strict(six)?,
            texts.strict(seven)?,
            texts.strict(eight)?,
            texts.strict(nine)?,
        ];
        let letter_o = texts.strict(spoken::LETTER_O)?;
        let letter_l = texts.strict(spoken::LETTER_L)?;
        let letter_y = texts.strict(spoken::LETTER_Y)?;
        let letter_b = texts.strict(spoken::LETTER_B)?;
        let letter_v = texts.strict(spoken::LETTER_V)?;
        let check_letter = texts.strict(spoken::CHECK_LETTER)?;
        let groups = (1..=u64::from(GROUPS))
            .map(|number| texts.strict_words(spoken::GROUP, &Numbered { number }))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            language: texts.language(),
            digits,
            letter_o,
            letter_l,
            letter_y,
            letter_b,
            letter_v,
            check_letter,
            groups,
        })
    }

    /// The table when even English has no formatted word: each word is what
    /// the layer shows for a message that cannot be formatted, its id.
    fn fallback(texts: &Texts) -> Self {
        let [zero, one, two, three, four, five, six, seven, eight, nine] = DIGITS;
        Self {
            language: texts.language(),
            digits: [
                texts.plain(zero),
                texts.plain(one),
                texts.plain(two),
                texts.plain(three),
                texts.plain(four),
                texts.plain(five),
                texts.plain(six),
                texts.plain(seven),
                texts.plain(eight),
                texts.plain(nine),
            ],
            letter_o: texts.plain(spoken::LETTER_O),
            letter_l: texts.plain(spoken::LETTER_L),
            letter_y: texts.plain(spoken::LETTER_Y),
            letter_b: texts.plain(spoken::LETTER_B),
            letter_v: texts.plain(spoken::LETTER_V),
            check_letter: texts.plain(spoken::CHECK_LETTER),
            groups: (1..=u64::from(GROUPS))
                .map(|number| texts.words(spoken::GROUP, &Numbered { number }))
                .collect(),
        }
    }

    /// The language every word of the table is in. It is the language of the
    /// page unless the table fell back to English as a whole.
    #[must_use]
    pub const fn language(&self) -> Language {
        self.language
    }

    /// The word for `character`, or `None` for a character that is read as it
    /// is. The digits 0 to 9 have their word, `o` and `O` "letter o", `l` and
    /// `L` "letter l", and `y`, `b` and `v` (capitals too) the word of the
    /// language: a voice reads a bare `y` as the conjunction and a bare `b` and
    /// `v` alike in many languages. A language whose word for one of those
    /// letters is the bare letter itself, as English, has no word for it: the
    /// character is read as it is, with the case it has.
    #[must_use]
    pub fn word(&self, character: char) -> Option<&str> {
        let word = match character {
            'o' | 'O' => &self.letter_o,
            'l' | 'L' => &self.letter_l,
            'y' | 'Y' => return Self::unless_bare(&self.letter_y, 'y'),
            'b' | 'B' => return Self::unless_bare(&self.letter_b, 'b'),
            'v' | 'V' => return Self::unless_bare(&self.letter_v, 'v'),
            digit => {
                let index = digit.to_digit(10)?;
                self.digits.get(usize::try_from(index).ok()?)?
            }
        };
        Some(word.as_str())
    }

    /// `word` as a spoken word, or `None` when it is only `letter` itself.
    fn unless_bare(word: &Message, letter: char) -> Option<&str> {
        let mut bare = [0_u8; 4];
        (word.as_str() != &*letter.encode_utf8(&mut bare)).then_some(word.as_str())
    }

    /// What the check letter of a group is called, such as `check letter`. It
    /// names the letter and holds none.
    #[must_use]
    pub fn check_letter(&self) -> &str {
        self.check_letter.as_str()
    }

    /// The label of the group `number`, from 1 to 16, such as `Group 3`; an
    /// empty text for a number outside that range.
    #[must_use]
    pub fn group_label(&self, number: u8) -> &str {
        usize::from(number)
            .checked_sub(1)
            .and_then(|index| self.groups.get(index))
            .map_or("", Message::as_str)
    }

    /// The fifteen closed words of the characters, for a test that compares
    /// them: the digits from zero, then the letters o, l, y, b and v.
    #[must_use]
    pub fn closed_words(&self) -> Vec<&str> {
        self.digits
            .iter()
            .chain([
                &self.letter_o,
                &self.letter_l,
                &self.letter_y,
                &self.letter_b,
                &self.letter_v,
            ])
            .map(Message::as_str)
            .collect()
    }
}

/// What a screen reader hears between two characters of a group.
pub(crate) const SEPARATOR: &str = ", ";

/// The characters of `data` one by one, for a screen reader: `three, m, y,
/// six`. The digit 0 is `zero` and the letter o is `letter o`; the digit 1 is
/// `one` and the letter l is `letter l`. Every other digit is its word and
/// every other character is itself. The words are those of `words`, formatted
/// before any seed existed; this function only picks them and joins them with
/// a separator of its own.
///
/// The result is as secret as `data` is: it is wiped when it is dropped, and it
/// is written into a buffer of its exact size, so no smaller buffer that held a
/// part of it is freed on the way.
#[must_use]
pub fn spell_group(data: &str, words: &SpokenWords) -> Zeroizing<String> {
    let spoken_length =
        |character: char| words.word(character).map_or(character.len_utf8(), str::len);
    let separators = SEPARATOR.len() * data.chars().count().saturating_sub(1);
    let length = data.chars().map(spoken_length).sum::<usize>() + separators;
    let mut spoken = Zeroizing::new(String::with_capacity(length));
    for character in data.chars() {
        if !spoken.is_empty() {
            spoken.push_str(SEPARATOR);
        }
        match words.word(character) {
            Some(word) => spoken.push_str(word),
            None => spoken.push(character),
        }
    }
    spoken
}
