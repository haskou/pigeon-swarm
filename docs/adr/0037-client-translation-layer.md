<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0037 — The translation layer of the desktop client: typed message keys, Fluent files, names that stay outside the formatter

- Status: **Accepted** (2026-12-13). Built for the first-run screens; the screens of the chat shell still use a
  literal-text bridge (section 2.8), and plurals, dates and the choice of language are not built (section 5).
- Custom construction: **yes, one, not cryptographic.** The cut of a message at the places of the names (section 2.4)
  is ours; no library does it. It is the reason a name from another person cannot change a message.
- Spec: rule 10 of `docs/security/desktop-client.md` (untrusted text is rendered as text) and rules 36 and 37 there
  (the client reads no environment variable; the window title is a constant).
- Related: ADR 0004 section 6 item 5 (the direct dependency and the packages it adds), ADR 0011 section 2.6 (names
  are isolated), ADR 0007 (the UI runtime).
- Date: 2026-12-13

## 1. Context

The first-run and shell screens held their English text as constants in Rust and built a few sentences with
`format!`. A second language needs the texts outside the code, a check that every text exists in every language,
and a way to put a name that another person chose inside a sentence whose word order is the language's, without that
name being able to change the sentence. A message with a name in the middle ("Ask Ada to confirm.") cannot be two
strings glued around a name in every language.

## 2. Decision

### 2.1 Project Fluent through `fluent-bundle`, no wrapper crate

The messages are Project Fluent files, `apps/client/messages/<language>/*.ftl`, read at build time with
`include_str!`. The client reads no path, no environment variable and no network for them. The library is
`fluent-bundle` 0.16.0 (`=0.16.0`, `default-features = false`) as a dependency and `fluent-syntax` 0.12.0
(`=0.12.0`) as a dev-dependency, for the syntax tree that the catalogue test walks. No wrapper crate sits between
them and the client.

The two add nine packages to `Cargo.lock` and move no version of a package already in it: `fluent-bundle`,
`fluent-syntax`, `fluent-langneg`, `intl-memoizer`, `intl_pluralrules`, `self_cell`, `type-map`, `unic-langid` and
`unic-langid-impl`. The closure of the two is 20 packages; the other 11 were in the lock already. All nine are
`Apache-2.0 OR MIT`, except `self_cell` (`Apache-2.0 OR GPL-2.0-only`, taken as Apache-2.0); every licence is on the
allow list of `deny.toml`, and no licence is new. No package has a build script or a procedural macro. None depends
on Dioxus, so a Dioxus update does not touch them. The two that export macros (`self_cell`, `unic-langid`) carry a
`listed-only` reason in `deny.toml`; the other seven export none.

Facts at the time of the decision (2026-12-13, crates.io): the project repository is active (last push 2026-09-27)
and is not archived; `fluent-bundle` 0.16.0 is of 2025-05-22; the weakest link is `intl_pluralrules`, last released
2022-10-19 with CLDR 37. `unsafe` code is in `self_cell` (it holds the source string and the tree of a parsed file in
one value), in `unic-langid-impl` and in `intl_pluralrules` (unchecked language subtags from constant tables); it
is reached only with the files compiled into the client. One advisory exists for the nine, RUSTSEC-2023-0070 on
`self_cell`, which is patched from 1.0.2; the locked version is 1.3.0, and `just deny` reports it clean.

### 2.2 Rejected

- `fluent-typed` (typed functions): +10 packages; its code generator is a `build.rs` that runs on every build host
  and writes into `src/`; the slots of one message must come in the same order in every language, which forbids a
  word order.
- `i18n-embed` with `i18n-embed-fl`: about 29 new packages, three procedural-macro families, a third `toml`;
  returns one `String`, so a name has no place of its own; its embedding reads the files from disk in a debug
  build.
- `fluent-templates`: about 18 new packages and procedural macros; string keys; no place for a name.
- `dioxus-i18n`: about 17 new packages; string keys; panics on a missing key; can load a file from a path; its next
  release wants a Dioxus the client does not use.
- `rust-i18n`: about 28 new packages; its own file format.
- `gettext`: last release 2019; reads binary catalogues; the English text is the key.
- `es-fluent` (about 57 new packages), `fluent-static`, `fluent-zero`: code generation or procedural macros, one
  publisher, little use.

### 2.3 Typed keys

All code lives in `apps/client/src/text`, plain Rust without Dioxus; it is the only place that names
`fluent_bundle`. A key is a constant `Key<A>` with the message id; `A` is the set of arguments of the message, one
small type per shape (none, a count, a name, a count and a name, a number, a step of a total, an amount of
memory). The type lists the argument names once and fills them, so a call with a wrong, missing or extra argument
does not compile, and an unknown key has no constant. One `macro_rules!` declares the constants of a group and the
list of that group together, so no key of a group can miss its list; a group left out of the list of groups of its file
leaves its texts without a key, which the catalogue check below reports. There is no `build.rs`, no procedural macro
and no scan of the source.

Argument values are of three kinds only: an unsigned integer, a closed word (a `&'static str` of the program) and a
place for a name. No argument takes a `String`, so text from another person cannot reach the formatter by mistake.
A closed word carries its list (`Kind::Word`), and a value that is not on it is refused. The names of a sentence are
typed by the shape: only a shape with places for names (`Places`) can make a sentence, and its names are an array
with one entry for each place, so a sentence whose name is missing does not compile; the length is written by hand
for each shape, and a test binds it to the number of places the shape declares.

One pure function checks a catalogue: file text and key list in, a list of problems out. It walks the syntax tree,
every plural variant included. The problems: a file that does not parse; a duplicate id; a key without a text; a
text without a key; an argument used and not declared, or declared and not used, in any variant; a place for a
name that is not exactly once in each variant that can be shown, or that selects a variant; a reference to another
message; a character the client's own texts never hold (a direction control, a control character, a line break,
U+FDD0 to U+FDEF); an escaped character; a function (the format registers none, so the text would show the id of the
message, or, as a selector, always the default form); a term, written or used (the check does not walk terms, and the
format shows a value used in one as its own name); an attribute of a message (no key names one); two keys with one
id; and a form of a choice that its value can never select (a word outside the closed list, or a count form that is
neither a number nor a plural category), which would show the default form in silence. A test runs it over every
shipped language, so a new language gets the check with no new code, and each problem has a planted file.

### 2.4 Names are never given to the formatter

The isolation `fluent-bundle` offers writes a first-strong isolate, the raw value and a pop of the isolate, and
filters nothing, so a name that holds a pop of the isolate would end it. The layer turns the isolation off and does
this instead:

1. A place for a name is passed to the formatter as one noncharacter, U+FDD0 for the first place, U+FDD1 for the
   second, and so on (at most 32 places).
2. The formatted text is cut at those characters before any name exists. The result is a list of pieces, each
   either `Words(text)` or `Name(place)`, in the order of the language. A place inside a plural variant works.
3. The name is put at its piece after the cut (`Texts::sentence`), giving parts `Words(text)` and `Name(text)`. The
   screen draws `Words` as a text node and each name as `Untrusted`, so a name is never parsed and never scanned:
   `{ $count }`, `{"x"}`, U+FDD0 or a line `key = value` inside it is shown as it is.
4. A value of an attribute (`aria-label`, `title`, `placeholder`) joins the same parts and passes each name through
   `attr_text`: one function, one isolate.

A message with no name is formatted to a plain `String`. A text the program wrote itself, such as the name of a part
that is not built, may fill a place of a message with `with_own`; text from another person never does.

### 2.5 Names lose their direction controls

`Untrusted` and `attr_text` call one function, `plain_name`: it drops every direction control and turns U+2028 and
U+2029 into a space. The profile rules let direction controls through, and a name such as `Bob` followed by a pop of
an isolate and an override would end the isolate that the page puts around the name and turn the words after it (a
sentence about trust or about a change of keys, for example). The zero-width joiners stay: they belong to the
spelling of some names. `MessageBody` is unchanged: each line of a message is its own paragraph.

A name with no character a reader sees (white space, control characters, direction controls, the zero-width
characters U+200B to U+200D, U+2060 and U+FEFF) is no name: `first_visible` finds the first character that is seen,
and the backend shows the username the person was found by, else the hex of the account, in place of a signed name
that has none; the avatar shows `#`. The three functions are in `text/names.rs`, plain Rust that the backend, the
catalogue check and the components all use. Every value that comes from another person or from a node, the address
of a node on the last screen of the first run included, is drawn through `Untrusted`.

### 2.6 Language and fallback

The catalogue is built once at start, before the window opens. A file that does not parse, or a key with no English
text, is a typed start error and the client opens no window (a test makes it unreachable for the shipped files).
`Language` is a closed enum (English today). One value sits at the root; the screens read it from context, and the
models return keys and arguments, never formatted text, so a change of language redraws. The root element carries
`lang`. A message that fails in the chosen language is shown in English, and one that fails in English is shown as
its key id; nothing panics and nothing unwraps.

### 2.7 The spoken seed

The accessible labels of the seed grid (`screens/first_run/seed_slot.rs`) and of the number on the ready screen
(`ready.rs`) spell each character in words ("zero", "letter o"). The spelling is `spell_group` in
`port/first_run/seed.rs`, and it stays in English code for now. The seed is a secret and must not enter the
catalogue or the formatter, where the formatter, the logs and the catalogue test could hold it. The account number
on the ready screen is not secret (the screen shows it); it stays in code only because it shares `spell_group`.

The rule for translating them, for the day a second language ships: the words are closed and the same for every
seed. The ten digit words, "letter o", "letter l" and the sixteen labels "Group { $number }" (a number from 1 to 16,
not secret) are formatted all at once, in a fixed order, before the call that reveals the seed, into one value that
is passed to the screens as a parameter, not read later from a context. `spell_group` only picks words from that
value and joins them, in a buffer of the exact size. No seed character, group or spoken form is ever an argument,
a place, a key chosen at format time or a log line, and no formatter call is made per character or per group. The
whole table comes from one language: if one word fails, the whole table is English and the element that carries the
label has `lang="en"`. The separators stay in code. Tests: English output byte-equal to today for all 36
characters; in each language the twelve words are not empty and pairwise different (zero and "letter o", one and
"letter l" that sound alike would give a wrong paper seed); the capacity equals the length with the longest words;
the table is complete with no seed in the process.

### 2.8 The bridge for the shell

The screens of the chat shell build their notices and their not-built parts from literal text. Until they use keys,
they keep two types of their own, `Notice` and `NotBuilt`, in `model/shell/bridge.rs`, with matching components in
`screens/shell/bridge.rs`; the first-run flow uses the key-based types of the same names in
`model/first_run/strings.rs`. The tone enum is shared.

## 3. What the tests prove

Each rule has a test with a planted case that must fail without the rule: keys and texts match both ways;
declared and used arguments match in every variant; counts 0, 1 and 2 give the literal English text; a name at the
start, in the middle, at the end and inside a plural variant keeps its place, and two places come out in the order
of the language; a name that looks like syntax is shown whole in one isolate, and a formatter that put the name in
first and cut after would fail on U+FDD0; every direction control (U+202A to U+202E, U+2066 to U+2069, U+200E,
U+200F, U+061C) is dropped from a name in an element, in an attribute and in a sentence; the thirteen planted
payloads of the untrusted-text rule go through a whole message as an element and as an attribute; no text of the
client holds a hidden control character; a number in a message equals its plain literal (a bundle with isolation on
differs); a broken message falls back to English. The English first-run texts are unchanged; the first-run tests keep
every literal.

## 4. Consequences

- A change to a text is a change to a `.ftl` file and, for a new text, one line of the key list.
- A new language is a folder of files and a `Language` variant; the catalogue test covers it.
- The client has one direct dependency more and nine packages more in the lock.

## 5. Not decided here

- **Plurals.** The library gives the CLDR categories through selectors; `*[other]` is mandatory in the syntax, so
  newer categories fall to it. The shapes with a count exist and are tested with planted files; no shipped message
  has a plural form yet.
- **Dates.** The library has no date formatting and formats numbers without grouping or a decimal comma. Dates will
  be message-driven: the code gives the day, month, weekday, year, hour and a two-digit minute, and the message
  picks names, order and 12 or 24 hours with selectors. Amounts of memory already go as a whole part and a tenth,
  the separator being in the message. `icu_datetime` was measured (17 new packages with data for two languages) and
  is reopened when a shipped language needs another calendar or digit set.
- **Choosing the language.** A setting, else the system language through a function of `pigeon-platform`, else
  English; an unknown system language falls to English; an unknown value of the setting is a typed error.
- **The shell.** Moving the shell texts to keys and removing the bridge of section 2.8.
