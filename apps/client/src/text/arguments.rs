// SPDX-License-Identifier: AGPL-3.0-only
//! The values a message takes, by type.
//!
//! A message takes four kinds of value and no other: an unsigned integer, a
//! figure (an unsigned integer written with the grouping of the language), a
//! closed word (a `&'static str` of the program) and a [`Slot`], the place of
//! a text from another person. There is no value that holds a `String`, so
//! text of another person cannot reach the message format by mistake: it
//! reaches the screen after the sentence is formatted (see [`super::pieces`]).
//!
//! An argument set is a small struct with one shape per set of values. It
//! lists the names of its values once, in [`Arguments::DECLARED`], and gives
//! them in the same order in [`Arguments::values`]. A key is typed by its
//! argument set, so a call with a wrong, missing or extra value does not
//! compile.

use super::shown::UserText;

/// What a declared value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An unsigned integer: a count or a number. It selects plural forms.
    Count,
    /// An unsigned integer written as a person reads it, with the grouping of
    /// the language ("1,000", "1.000"). It selects no plural form.
    Figure,
    /// A word of the program that a message can select on: one of this closed
    /// list, and no other.
    Word(&'static [&'static str]),
    /// The place of a text from another person.
    Slot,
}

/// One value of an argument set: its name in the message and its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared {
    /// The name after the `$` in the message.
    pub name: &'static str,
    /// What the value is.
    pub kind: Kind,
}

impl Declared {
    /// A declared value.
    #[must_use]
    pub const fn new(name: &'static str, kind: Kind) -> Self {
        Self { name, kind }
    }
}

/// The place of a text from another person inside a sentence.
///
/// The message gets one noncharacter for the place; the sentence is cut at it
/// before any name is there ([`super::pieces`]). There are at most
/// [`Slot::LIMIT`] places in one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot(u8);

impl Slot {
    /// The most places one message can have: the noncharacters U+FDD0 to
    /// U+FDEF are 32.
    pub const LIMIT: u8 = 32;
    /// The first place.
    pub const FIRST: Self = Self(0);
    /// The second place.
    pub const SECOND: Self = Self(1);

    /// The place `index`, or `None` from [`Slot::LIMIT`] on.
    #[must_use]
    pub const fn new(index: u8) -> Option<Self> {
        if index < Self::LIMIT {
            Some(Self(index))
        } else {
            None
        }
    }

    /// The place as a number from 0: the place of the name in the list the
    /// screen holds.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// The one character the message holds for this place.
    #[must_use]
    pub const fn marker(self) -> char {
        match char::from_u32(0xFDD0 + self.0 as u32) {
            Some(marker) => marker,
            None => '\u{FDD0}',
        }
    }

    /// The place a character stands for, when it is one of the markers below
    /// `limit` places.
    #[must_use]
    pub fn of_marker(marker: char, limit: usize) -> Option<Self> {
        let offset = u32::from(marker).checked_sub(0xFDD0)?;
        let index = u8::try_from(offset).ok()?;
        Self::new(index).filter(|slot| slot.index() < limit)
    }

    /// Whether `character` is one of the 32 markers, in a place or not.
    #[must_use]
    pub fn is_marker(character: char) -> bool {
        ('\u{FDD0}'..='\u{FDEF}').contains(&character)
    }
}

/// A value as the catalogue gives it to the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// An unsigned integer.
    Count(u64),
    /// An unsigned integer written with the grouping of the language.
    Figure(u64),
    /// A closed word.
    Word(&'static str),
    /// A place for a name.
    Slot(Slot),
}

impl Value {
    /// Whether this value is one a value of `kind` can be: a number for a
    /// count, a word of the list for a word, a place for a place.
    #[must_use]
    pub fn fits(self, kind: Kind) -> bool {
        match (self, kind) {
            (Self::Count(_), Kind::Count)
            | (Self::Figure(_), Kind::Figure)
            | (Self::Slot(_), Kind::Slot) => true,
            (Self::Word(word), Kind::Word(words)) => words.contains(&word),
            _ => false,
        }
    }
}

/// The values of one shape of message.
pub trait Arguments {
    /// The names and kinds of the values, in the order of [`Self::values`].
    const DECLARED: &'static [Declared];

    /// The values, in the order of [`Self::DECLARED`], one for each.
    fn values(&self) -> Vec<Value>;
}

/// A shape with no place for a name: its sentence is one text.
pub trait Plain: Arguments {}

/// A shape with places for names: one name for each place, in the order of
/// [`Slot`]. The names are the type of the call, so a sentence with a missing
/// name does not compile. The length of the array is written by hand for each
/// shape; a test binds it to the number of places the shape declares.
pub trait Places: Arguments {
    /// The names, one for each place: an array of that length. It is
    /// `Default` so the test can read its length.
    type Names: AsRef<[UserText]> + Default;
}

/// A message with no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoArgs;

impl Arguments for NoArgs {
    const DECLARED: &'static [Declared] = &[];

    fn values(&self) -> Vec<Value> {
        Vec::new()
    }
}

impl Plain for NoArgs {}

/// A message that counts: `$count` selects the plural form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// How many.
    pub count: u64,
}

impl Arguments for Counted {
    const DECLARED: &'static [Declared] = &[Declared::new("count", Kind::Count)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Count(self.count)]
    }
}

impl Plain for Counted {}

/// A message with one figure that counts nothing a plural could change: `$count`,
/// written with the grouping of the language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figured {
    /// The figure.
    pub count: u64,
}

impl Arguments for Figured {
    const DECLARED: &'static [Declared] = &[Declared::new("count", Kind::Figure)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Figure(self.count)]
    }
}

impl Plain for Figured {}

/// A message about a share of something, in whole percent: `$percent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Percent {
    /// The share, from 0 to 100.
    pub percent: u64,
}

impl Arguments for Percent {
    const DECLARED: &'static [Declared] = &[Declared::new("percent", Kind::Figure)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Figure(self.percent)]
    }
}

impl Plain for Percent {}

/// A message about the two ends of a range: `$min` and `$max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The lowest figure.
    pub min: u64,
    /// The highest figure.
    pub max: u64,
}

impl Arguments for Limits {
    const DECLARED: &'static [Declared] = &[
        Declared::new("min", Kind::Figure),
        Declared::new("max", Kind::Figure),
    ];

    fn values(&self) -> Vec<Value> {
        vec![Value::Figure(self.min), Value::Figure(self.max)]
    }
}

impl Plain for Limits {}

/// A message with the place of one name: `$name`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named;

impl Arguments for Named {
    const DECLARED: &'static [Declared] = &[Declared::new("name", Kind::Slot)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Slot(Slot::FIRST)]
    }
}

impl Places for Named {
    type Names = [UserText; 1];
}

/// A message with the place of the last characters of an id: `$end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended;

impl Arguments for Ended {
    const DECLARED: &'static [Declared] = &[Declared::new("end", Kind::Slot)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Slot(Slot::FIRST)]
    }
}

impl Places for Ended {
    type Names = [UserText; 1];
}

/// A message with the place of a list of group numbers: `$groups`. The list is
/// written by the client ([`super::Texts::listing`]); it is no count, so it
/// selects no plural form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Groups;

impl Arguments for Groups {
    const DECLARED: &'static [Declared] = &[Declared::new("groups", Kind::Slot)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Slot(Slot::FIRST)]
    }
}

impl Places for Groups {
    type Names = [UserText; 1];
}

/// A message about one numbered thing: `$number`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Numbered {
    /// Its number.
    pub number: u64,
}

impl Arguments for Numbered {
    const DECLARED: &'static [Declared] = &[Declared::new("number", Kind::Count)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Count(self.number)]
    }
}

impl Plain for Numbered {}

/// A message about a place in a series: `$step` of `$total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// The place, from 1.
    pub step: u64,
    /// How many places there are.
    pub total: u64,
}

impl Arguments for Position {
    const DECLARED: &'static [Declared] = &[
        Declared::new("step", Kind::Count),
        Declared::new("total", Kind::Count),
    ];

    fn values(&self) -> Vec<Value> {
        vec![Value::Count(self.step), Value::Count(self.total)]
    }
}

impl Plain for Position {}

/// The unit an [`Amount`] is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryUnit {
    /// Whole megabytes.
    Megabytes,
    /// Gigabytes with one decimal.
    Gigabytes,
}

impl MemoryUnit {
    /// The words of the units, as a message selects on them.
    const WORDS: &'static [&'static str] = &["megabytes", "gigabytes"];

    const fn word(self) -> &'static str {
        match self {
            Self::Megabytes => "megabytes",
            Self::Gigabytes => "gigabytes",
        }
    }
}

/// An amount of memory as a person reads it: whole megabytes below a
/// gigabyte, gigabytes with one decimal from there on. The message holds the
/// unit sign and the decimal separator, so each language writes them its own
/// way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Amount {
    unit: MemoryUnit,
    whole: u64,
    tenth: u64,
}

impl Amount {
    const MEGABYTE: u64 = 1_000_000;
    const GIGABYTE: u64 = 1_000_000_000;

    /// The amount of `bytes`, rounded to the nearest megabyte below a
    /// gigabyte and to the nearest tenth of a gigabyte from there on.
    #[must_use]
    pub const fn of_bytes(bytes: u64) -> Self {
        if bytes < Self::GIGABYTE {
            Self {
                unit: MemoryUnit::Megabytes,
                whole: bytes.saturating_add(Self::MEGABYTE / 2) / Self::MEGABYTE,
                tenth: 0,
            }
        } else {
            let tenths = bytes.saturating_add(Self::GIGABYTE / 20) / (Self::GIGABYTE / 10);
            Self {
                unit: MemoryUnit::Gigabytes,
                whole: tenths / 10,
                tenth: tenths % 10,
            }
        }
    }

    /// The unit, the whole part and the tenth, in the order of three values.
    fn values(self) -> [Value; 3] {
        [
            Value::Word(self.unit.word()),
            Value::Count(self.whole),
            Value::Count(self.tenth),
        ]
    }
}

/// A message about two amounts of memory: what is needed and what is free.
/// Each amount is three values: `$needed_unit`, `$needed_whole` and
/// `$needed_tenth`, and the same for `$available`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What is needed.
    pub needed: Amount,
    /// What is free.
    pub available: Amount,
}

impl Arguments for Memory {
    const DECLARED: &'static [Declared] = &[
        Declared::new("needed_unit", Kind::Word(MemoryUnit::WORDS)),
        Declared::new("needed_whole", Kind::Count),
        Declared::new("needed_tenth", Kind::Count),
        Declared::new("available_unit", Kind::Word(MemoryUnit::WORDS)),
        Declared::new("available_whole", Kind::Count),
        Declared::new("available_tenth", Kind::Count),
    ];

    fn values(&self) -> Vec<Value> {
        let mut values = self.needed.values().to_vec();
        values.extend(self.available.values());
        values
    }
}

impl Plain for Memory {}

/// The two-digit words of the minutes, `"00"` to `"59"`. The format library
/// writes no leading zero, so the program gives the minute as one of these
/// closed words and the message only places it.
const MINUTE_WORDS: &[&str] = &[
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15",
    "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31",
    "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47",
    "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59",
];

/// A time of day: `$hour` from 0 to 23 as a count, which a message may select
/// on to write the hours its own way (24 hours, or 12 with a half of the day),
/// and `$minute` as a two-digit word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    hour: u8,
    minute: u8,
}

impl Clock {
    /// The time `hour`:`minute`. An hour from 24 on is read as 23 and a
    /// minute from 60 on as 59: no caller makes one.
    #[must_use]
    pub const fn new(hour: u8, minute: u8) -> Self {
        Self {
            hour: if hour > 23 { 23 } else { hour },
            minute: if minute > 59 { 59 } else { minute },
        }
    }
}

impl Arguments for Clock {
    const DECLARED: &'static [Declared] = &[
        Declared::new("hour", Kind::Count),
        Declared::new("minute", Kind::Word(MINUTE_WORDS)),
    ];

    fn values(&self) -> Vec<Value> {
        let minute = MINUTE_WORDS
            .get(usize::from(self.minute))
            .copied()
            .unwrap_or("00");
        vec![Value::Count(u64::from(self.hour)), Value::Word(minute)]
    }
}

impl Plain for Clock {}

/// A day: `$weekday` from 1 (Monday) to 7 (Sunday), `$day` of the month,
/// `$month` from 1 to 12 and `$year`. The message picks the names, the order
/// and the separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Day {
    /// From 1 (Monday) to 7 (Sunday).
    pub weekday: u64,
    /// The day of the month, from 1.
    pub day: u64,
    /// From 1 (January) to 12 (December).
    pub month: u64,
    /// The year.
    pub year: u64,
}

impl Arguments for Day {
    const DECLARED: &'static [Declared] = &[
        Declared::new("weekday", Kind::Count),
        Declared::new("day", Kind::Count),
        Declared::new("month", Kind::Count),
        Declared::new("year", Kind::Count),
    ];

    fn values(&self) -> Vec<Value> {
        vec![
            Value::Count(self.weekday),
            Value::Count(self.day),
            Value::Count(self.month),
            Value::Count(self.year),
        ]
    }
}

impl Plain for Day {}

/// A day named by its weekday alone: `$weekday`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Weekday {
    /// From 1 (Monday) to 7 (Sunday).
    pub weekday: u64,
}

impl Arguments for Weekday {
    const DECLARED: &'static [Declared] = &[Declared::new("weekday", Kind::Count)];

    fn values(&self) -> Vec<Value> {
        vec![Value::Count(self.weekday)]
    }
}

impl Plain for Weekday {}

/// A day of a year that needs no name: `$day` and `$month`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthDay {
    /// The day of the month, from 1.
    pub day: u64,
    /// From 1 (January) to 12 (December).
    pub month: u64,
}

impl Arguments for MonthDay {
    const DECLARED: &'static [Declared] = &[
        Declared::new("day", Kind::Count),
        Declared::new("month", Kind::Count),
    ];

    fn values(&self) -> Vec<Value> {
        vec![Value::Count(self.day), Value::Count(self.month)]
    }
}

impl Plain for MonthDay {}

/// A day with its year and no weekday: `$day`, `$month` and `$year`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    /// The day of the month, from 1.
    pub day: u64,
    /// From 1 (January) to 12 (December).
    pub month: u64,
    /// The year.
    pub year: u64,
}

impl Arguments for Date {
    const DECLARED: &'static [Declared] = &[
        Declared::new("day", Kind::Count),
        Declared::new("month", Kind::Count),
        Declared::new("year", Kind::Count),
    ];

    fn values(&self) -> Vec<Value> {
        vec![
            Value::Count(self.day),
            Value::Count(self.month),
            Value::Count(self.year),
        ]
    }
}

impl Plain for Date {}
