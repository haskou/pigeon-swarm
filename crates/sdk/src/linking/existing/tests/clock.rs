// SPDX-License-Identifier: AGPL-3.0-only
//! The LV10 clock (ADR 0025 section 2.8.4; review SL-PS233 F2): the production
//! `ExistingDevice` times the wait on `SuspendCountingClock`, and no product
//! `MonotonicClock` in this crate wraps the `Instant` of `std`, which does not
//! count a suspend on Linux, Android, macOS and iOS.
//!
//! The scan is an allowlist over the crate's non-test sources: the only
//! product file allowed to build a clock for a deadline is named, and a file
//! that implements `MonotonicClock` or names `Instant` fails. Planted fixtures
//! prove every shape the scan names is flagged.

use std::{path::Path, time::Duration};

use super::scene::Scene;
use crate::linking::PENDING_LINKING_TIMEOUT;

/// The product files that may name `SuspendCountingClock`: the profile's unlock
/// environment (which the new device's draft shares, PS-742) and the production
/// linking device.
const MAY_START_THE_PLATFORM_CLOCK: [&str; 2] = ["profile/environment.rs", "linking/existing.rs"];

/// The product files that may name the `MonotonicClock` trait at all, each as a
/// consumer of a clock it is given (a closed, reviewed list; review SL-PS697,
/// LOW). A file that is not here and names the trait fails, so a new
/// implementation cannot hide behind a rename or a line break; a file added
/// here is reviewed for `impl MonotonicClock`, which the scan also refuses.
const MAY_NAME_THE_MONOTONIC_CLOCK: [&str; 6] = [
    "profile/environment.rs",
    "linking/existing.rs",
    "linking/existing/step_four/listing.rs",
    "linking/new_device.rs",
    // The handle on the one linking state and the messenger that makes it for a
    // vault that is no profile: both pass on the clock they are given (PS-730).
    "linking/own.rs",
    "messenger.rs",
];

/// A file name that is test code.
fn is_test_file(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    relative.split('/').any(|part| part == "tests")
        || name == "tests.rs"
        || name == "test_support.rs"
        || name == "source_tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("test_")
}

fn product_files(root: &Path, dir: &Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("the source folder is readable") {
        let path = entry.expect("a folder entry").path();
        if path.is_dir() {
            product_files(root, &path, found);
            continue;
        }
        if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path.strip_prefix(root).expect("under the root");
            let relative = relative.to_string_lossy().replace('\\', "/");
            if !is_test_file(&relative) {
                found.push(relative);
            }
        }
    }
}

/// The code lines of `source`: whole-line comments are dropped, nothing else is
/// normalised, so a token inside a string on a code line is still found (the
/// scan fails closed).
fn code_lines(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn contains_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(start, _)| {
        let before = code[..start].chars().next_back();
        let after = code[start + word.len()..].chars().next();
        let boundary = |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        boundary(before) && boundary(after)
    })
}

/// Whether `word` stands alone in `text` (no letter, digit or `_` next to it).
fn has_word(text: &str, word: &str) -> bool {
    contains_word(text, word)
}

/// One token of a source file, as far as this scan needs to tell them apart.
#[derive(Debug, PartialEq, Eq)]
enum Token {
    /// An identifier or a keyword.
    Word(String),
    /// A string or a character literal; its content is never read as code.
    Literal,
    /// Any other character.
    Punct(char),
}

/// Where the end of the block comment that starts at `at` is (they nest).
fn after_block_comment(chars: &[char], mut at: usize) -> usize {
    let mut depth = 0_usize;
    while at < chars.len() {
        match (chars[at], chars.get(at + 1)) {
            ('/', Some('*')) => {
                depth += 1;
                at += 2;
            }
            ('*', Some('/')) => {
                depth -= 1;
                at += 2;
                if depth == 0 {
                    return at;
                }
            }
            _ => at += 1,
        }
    }
    at
}

/// Where the string whose opening quote is before `at` ends. `hashes` is the
/// number of `#` of a raw string, and `None` for an ordinary one with escapes.
fn after_string(chars: &[char], mut at: usize, hashes: Option<usize>) -> usize {
    while at < chars.len() {
        match (chars[at], hashes) {
            ('\\', None) => at += 2,
            ('"', None) => return at + 1,
            ('"', Some(count)) if chars[at + 1..].iter().take(count).all(|c| *c == '#') => {
                return at + 1 + count;
            }
            _ => at += 1,
        }
    }
    at
}

/// A `'` is a character literal (`'x'`, `'\n'`) or the start of a lifetime.
/// Returns where the literal ends, or `None` for a lifetime.
fn after_character(chars: &[char], at: usize) -> Option<usize> {
    if chars.get(at + 1) == Some(&'\\') {
        let closing = chars.get(at + 3..)?.iter().position(|c| *c == '\'')?;
        return Some(at + 3 + closing + 1);
    }
    (chars.get(at + 2) == Some(&'\'')).then_some(at + 3)
}

/// The tokens of `source` without its comments. Strings and characters are
/// skipped as wholes, so a quote, a `//` or a `use` inside one is never read as
/// code and a quote in a character literal never swallows code (planted
/// fixtures below).
fn tokens(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let (c, next) = (chars[at], chars.get(at + 1));
        if c.is_whitespace() {
            at += 1;
        } else if c == '/' && next == Some(&'/') {
            at += chars[at..]
                .iter()
                .position(|c| *c == '\n')
                .unwrap_or(chars.len());
        } else if c == '/' && next == Some(&'*') {
            at = after_block_comment(&chars, at);
        } else if c == '"' {
            at = after_string(&chars, at + 1, None);
            tokens.push(Token::Literal);
        } else if c == '\'' {
            if let Some(end) = after_character(&chars, at) {
                at = end;
                tokens.push(Token::Literal);
            } else {
                at += 1;
                tokens.push(Token::Punct(c));
            }
        } else if c.is_alphanumeric() || c == '_' {
            let length = chars[at..]
                .iter()
                .take_while(|c| c.is_alphanumeric() || **c == '_')
                .count();
            let word: String = chars[at..at + length].iter().collect();
            at += length;
            let hashes = chars[at..].iter().take_while(|c| **c == '#').count();
            let raw =
                ["r", "br", "cr"].contains(&word.as_str()) && chars.get(at + hashes) == Some(&'"');
            if raw {
                at = after_string(&chars, at + hashes + 1, Some(hashes));
                tokens.push(Token::Literal);
            } else {
                tokens.push(Token::Word(word));
            }
        } else {
            at += 1;
            tokens.push(Token::Punct(c));
        }
    }
    tokens
}

fn is_word(token: &Token, word: &str) -> bool {
    matches!(token, Token::Word(found) if found == word)
}

/// Whether `statement` (the tokens between `use` and `;`) is a plain import
/// tree: names, `::`, `,`, `*` and braces, with no two names side by side (so
/// no `as` rename, `as _` included). Anything else is not a plain import, so
/// what it holds is not excused.
fn is_plain_import(statement: &[Token]) -> bool {
    let only_path_tokens = statement.iter().all(|token| match token {
        Token::Word(_) => true,
        Token::Punct(c) => matches!(c, ':' | '{' | '}' | ',' | '*'),
        Token::Literal => false,
    });
    let names_side_by_side = statement
        .windows(2)
        .any(|pair| matches!(pair, [Token::Word(_), Token::Word(_)]));
    only_path_tokens && !names_side_by_side
}

/// Whether the token at `index` sits inside the arguments of a macro call
/// (`name!( .. )`, `name! { .. }`, `name![ .. ]`, at any depth). A macro can
/// turn `use MonotonicClock;` or `dyn MonotonicClock` in its arguments into an
/// `impl`, so neither excused form counts there.
fn inside_macro_arguments(tokens: &[Token], index: usize) -> bool {
    let mut open_macro_delimiters: Vec<bool> = Vec::new();
    for (at, token) in tokens[..index].iter().enumerate() {
        match token {
            Token::Punct('(' | '[' | '{') => {
                let after_bang = at > 0 && tokens[at - 1] == Token::Punct('!');
                open_macro_delimiters.push(after_bang);
            }
            Token::Punct(')' | ']' | '}') => {
                open_macro_delimiters.pop();
            }
            _ => {}
        }
    }
    open_macro_delimiters.contains(&true)
}

/// Whether the `MonotonicClock` at `index` sits in a plain `use` statement.
fn in_plain_import(tokens: &[Token], index: usize) -> bool {
    let Some(start) = tokens[..index]
        .iter()
        .rposition(|token| is_word(token, "use"))
    else {
        return false;
    };
    let Some(length) = tokens[start..]
        .iter()
        .position(|token| *token == Token::Punct(';'))
    else {
        return false;
    };
    index < start + length && is_plain_import(&tokens[start + 1..start + length])
}

/// Whether `source` names `MonotonicClock` in any way other than as a trait
/// object type (`dyn MonotonicClock`) or in a plain import, outside macro
/// arguments. The two excused forms cannot implement the trait or hide it
/// behind another name, so every other shape (an `impl` header of any layout,
/// a bound, a rename, a macro argument, a qualified path) is refused without
/// reading its structure.
fn names_the_monotonic_clock_beyond_dyn_and_import(source: &str) -> bool {
    let tokens = tokens(source);
    tokens.iter().enumerate().any(|(index, token)| {
        let excused =
            (index > 0 && is_word(&tokens[index - 1], "dyn")) || in_plain_import(&tokens, index);
        is_word(token, "MonotonicClock") && (inside_macro_arguments(&tokens, index) || !excused)
    })
}

/// What `source` does that a product clock for a deadline must not.
fn clock_violations(relative: &str, source: &str) -> Vec<&'static str> {
    let code = code_lines(source);
    let mut found = Vec::new();
    if has_word(&code, "Instant") {
        found.push("names Instant");
    }
    if has_word(&code, "MonotonicClock") && !MAY_NAME_THE_MONOTONIC_CLOCK.contains(&relative) {
        found.push("names MonotonicClock outside the allowlist");
    }
    if names_the_monotonic_clock_beyond_dyn_and_import(source) {
        found.push("names MonotonicClock beyond a dyn type or a plain import");
    }
    if has_word(&code, "SuspendCountingClock") && !MAY_START_THE_PLATFORM_CLOCK.contains(&relative)
    {
        found.push("names SuspendCountingClock outside the allowlist");
    }
    found
}

#[test]
fn no_product_source_wraps_instant_or_implements_a_monotonic_clock() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    product_files(&root, &root, &mut files);
    assert!(files.len() > 40, "the scan must find the sources");
    for relative in files {
        let source = std::fs::read_to_string(root.join(&relative)).expect("readable source");
        assert_eq!(
            clock_violations(&relative, &source),
            Vec::<&str>::new(),
            "{relative}"
        );
    }
}

/// A product file that may name the trait, for fixtures that plant one shape.
const ALLOWED: &str = "linking/existing.rs";
/// The finding for a file that names the trait without being on the list.
const OUTSIDE: &str = "names MonotonicClock outside the allowlist";
/// The finding for a name that is neither a `dyn` type nor a plain import.
const BEYOND: &str = "names MonotonicClock beyond a dyn type or a plain import";

/// Shapes that implement the trait, hide it behind a name, or name it in a way
/// the scan does not excuse, in a file that may name the trait. Each one is
/// refused. The first ten are the escapes of reviews SL-PS697 rounds 1 to 3;
/// the real implementations among them were compiled with rustc in the review
/// probe (all shapes marked "real impl").
const REFUSED: &[&str] = &[
    // round 3: a nested use group with a rename; a `;` in the bounds; a const
    // argument with braces in the bounds
    "use pigeon_crypto::{clock::Clock, local_protection::{MonotonicClock as Mono}};\nimpl Mono for W {}",
    "impl<T: Fn() -> [u8; 3]> MonotonicClock for W<T> {}",
    "impl<T: Tr<{ 1 }>> MonotonicClock for W<T> {}",
    // round 1 and 2: renames, line breaks, tabs, comments
    "use m::MonotonicClock as Mono;\nimpl Mono for Wrapped { }",
    "impl m::MonotonicClock\n    for Wrapped { }",
    "impl m::MonotonicClock  for Wrapped { }",
    "impl\tMonotonicClock \n\t for Wrapped { }",
    "impl MonotonicClock /* x */ for Wrapped {}",
    "impl MonotonicClock // x\n    for Wrapped {}",
    "impl<T: Send> MonotonicClock for Wrapped<T> where T: Sync {",
    // adversarial shapes of round 3
    "use m::local_protection::{self as lp};\nimpl lp::MonotonicClock for W {}",
    "use m::local_protection::*;\nuse m::local_protection::MonotonicClock as _;",
    "impl<T> MonotonicClock for W<T> where T: Fn() -> [u8; 3] {}",
    "impl<const N: usize> MonotonicClock for W<N> {}",
    "impl<F> MonotonicClock for W<F> where for<'a> F: Fn(&'a u8) {}",
    "macro_rules! mk { ($t:ty) => { impl MonotonicClock for $t {} }; }",
    "unsafe impl MonotonicClock for W {}",
    "impl<'a> MonotonicClock for &'a W {}",
    "#[allow(dead_code)] #[derive(Debug)] struct W; #[inline] impl MonotonicClock for W {}",
    "impl crate::local_protection::MonotonicClock for W {}",
    "impl super::MonotonicClock for W {}",
    "impl ::pigeon_crypto::local_protection::MonotonicClock for W {}",
    "impl<T> m::MonotonicClock for Box<T> where Box<T>: Sized, T: Tr<[u8; 2]> {}",
    // strings, characters and comments must not hide or end anything
    "let c = '\"'; impl MonotonicClock for W {} let d = '\"';",
    "let s = \"//\"; impl MonotonicClock for W {}",
    "let s = \"/*\"; impl MonotonicClock for W {} let t = \"*/\";",
    "/* \" */ impl MonotonicClock for W {}",
    "/* a /* nested */ \" */ impl MonotonicClock for W {}",
    "let r = r#\"\"#; impl MonotonicClock for W {} let q = r##\"\"#\"##;",
    "let _ = (\"use \", { struct S; impl MonotonicClock for S {} });",
    "let _ = '\\''; impl MonotonicClock for W {} let _ = '\\\\';",
    "let _: &'static str = \"\"; impl<'a> MonotonicClock for W<'a> {}",
    "impl r#MonotonicClock for W {}",
    "let c = b'\"'; impl MonotonicClock for W {} let d = br#\"\"#;",
    // a raw string holds a backslash and a quote that must not end anything
    "let r = r#\"\\\"#; impl MonotonicClock for W {} let s = \"x\";",
    "let r = r#\"a \" b\"#; impl MonotonicClock for W {} let s = r#\"c \" d\"#;",
    "let s = \"a\\\"b\"; impl MonotonicClock for W {} let t = \"c\";",
    "let q = r##\"a\"#b\"##; impl MonotonicClock for W {} let t = \"x\";",
    // a macro can turn an import or a dyn type in its arguments into an impl
    "mk! { use MonotonicClock; }",
    "mk! { use MonotonicClock };",
    "mk!(dyn MonotonicClock);",
    "mk![dyn MonotonicClock];",
    "outer!(inner!({ use MonotonicClock; }));",
    "mk! { use a::{self, MonotonicClock}; }",
    // not an impl, but not a dyn type or a plain import either
    "fn tick<C: MonotonicClock>(clock: &C) {}",
    "let now = <W as MonotonicClock>::now(&w);",
    "trait Sub: MonotonicClock {}",
    "pub use m::{MonotonicClock as Clk, Other};",
    "use m::MonotonicClock; impl MonotonicClock for W {}",
];

/// Shapes that only consume the trait or only look like a use of it. None is
/// refused.
const CLEAN: &[&str] = &[
    "fn given(clock: &dyn MonotonicClock) {}",
    "struct S { clock: Arc<dyn MonotonicClock + Send> }",
    "let b: Box<dyn /* c */ MonotonicClock> = x;",
    "let b: Box<dyn\n    MonotonicClock> = x;",
    "use m::MonotonicClock;",
    "pub use m::MonotonicClock;",
    "use m::{self, MonotonicClock, Other};",
    "use pigeon_crypto::{clock::Clock, local_protection::{MonotonicClock, PasswordRule}};",
    "use m::{a::MonotonicClock, c::{d, e}, f::*};",
    "impl Wrapped { fn given(&self, c: &dyn MonotonicClock) {} }",
    "impl Other for dyn MonotonicClock {}",
    "let text = \"impl MonotonicClock for W {}\";",
    "let text = \"use a::MonotonicClock as M;\";",
    "let text = r#\"impl MonotonicClock for W {}\"#;",
    "/* impl MonotonicClock for W {} */",
    "/* a /* impl MonotonicClock for W {} */ b */",
    "// impl MonotonicClock for W {}",
    "/// impl MonotonicClock for W {}",
    "let c = '\"'; fn f(c: &dyn MonotonicClock) {}",
    "let r = r#\"a \" impl MonotonicClock for W {} b\"#;",
    "let s = \"\\\" impl MonotonicClock for W {} \";",
    "mk!(x); use m::MonotonicClock; mk!(y);",
    "fn f() { mk!(1); let b: &dyn MonotonicClock = c; mk!(2); }",
    "let forward = MonotonicClockForward; let asked = 1;",
    "use m::MonotonicClock; use n::X as Y; impl Y for W {}",
];

#[test]
fn the_scan_refuses_every_shape_that_names_the_trait_beyond_dyn_and_import() {
    for source in REFUSED {
        assert_eq!(clock_violations(ALLOWED, source), vec![BEYOND], "{source}");
    }
}

#[test]
fn the_scan_passes_the_shapes_that_only_consume_the_trait() {
    for source in CLEAN {
        assert_eq!(
            clock_violations(ALLOWED, source),
            Vec::<&str>::new(),
            "{source}"
        );
    }
}

#[test]
fn a_plain_import_is_only_names_separators_and_braces() {
    let plain = ["m::A", "m::{a, b::C, d::*}", "::m::{self, A}", "A"];
    for statement in plain {
        assert!(is_plain_import(&tokens(statement)), "{statement}");
    }
    let not_plain = [
        "m::A as B",
        "m::A as _",
        "m::{A as B}",
        "m::A B",
        "\"x\", MonotonicClock",
        "m::A; n::B",
        "m::A()",
        "m::<A>",
    ];
    for statement in not_plain {
        assert!(!is_plain_import(&tokens(statement)), "{statement}");
    }
}

#[test]
fn the_scan_flags_the_other_shapes_it_names() {
    let planted: [(&str, &str, Vec<&str>); 10] = [
        (
            "linking/x.rs",
            "struct W(std::time::Instant);",
            vec!["names Instant"],
        ),
        (
            "linking/x.rs",
            "let now = Instant::now();",
            vec!["names Instant"],
        ),
        (
            "linking/x.rs",
            "use std::time::Instant as Clockwork;",
            vec!["names Instant"],
        ),
        (
            "linking/x.rs",
            "let text = \"Instant\";",
            vec!["names Instant"],
        ),
        (
            "linking/x.rs",
            "fn given(clock: &dyn MonotonicClock) {}",
            vec![OUTSIDE],
        ),
        (
            "linking/x.rs",
            "use m::MonotonicClock as Mono;",
            vec![OUTSIDE, BEYOND],
        ),
        (
            "linking/x.rs",
            "let c = SuspendCountingClock::start();",
            vec!["names SuspendCountingClock outside the allowlist"],
        ),
        (
            "linking/existing.rs",
            "let c = SuspendCountingClock::start();",
            vec![],
        ),
        // PS-742: the draft's drafter shares the profile's environment and is
        // off both lists; naming either again fails.
        (
            "new_device_draft/drafter.rs",
            "let c = SuspendCountingClock::start();",
            vec!["names SuspendCountingClock outside the allowlist"],
        ),
        (
            "new_device_draft/drafter.rs",
            "fn given(clock: &dyn MonotonicClock) {}",
            vec![OUTSIDE],
        ),
    ];
    for (file, source, expected) in planted {
        assert_eq!(clock_violations(file, source), expected, "{source}");
    }
    let clean = [
        ("linking/x.rs", "// an Instant does not count a suspend"),
        ("linking/x.rs", "/// MonotonicClock for the wait"),
        ("linking/x.rs", "let instantly = 1; let Instantiate = 2;"),
    ];
    for (file, source) in clean {
        assert_eq!(
            clock_violations(file, source),
            Vec::<&str>::new(),
            "{source}"
        );
    }
}

#[test]
fn the_production_existing_device_is_built_on_the_suspend_counting_clock() {
    let code = code_lines(include_str!("../../existing.rs"));
    assert!(
        code.contains("Self::new(clock, Arc::new(SuspendCountingClock::start()))"),
        "with_platform_clock must pass SuspendCountingClock to ExistingDevice::new"
    );
}

#[tokio::test]
async fn a_suspend_counted_by_the_clock_ends_the_pending_linking() {
    let mut scene = Scene::linking(Vec::new()).await;
    let key = super::scene::permanent_key();
    scene.held_and_confirmed(&key, &[]);
    // The device sleeps through the wait: a clock that counts the suspend reads
    // the full timeout later, with the wall clock untouched.
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert_eq!(
        scene.apply().await.map(|linked| linked.is_some()).ok(),
        Some(false)
    );
    assert!(scene.device.pending().is_none());
    assert!(
        scene.node.requests().is_empty(),
        "nothing is sent after the timeout"
    );
}

#[tokio::test]
async fn a_clock_that_stops_while_suspended_would_not_end_the_wait() {
    // The control of the test above: the same wait, with no suspend counted,
    // is still pending and step four runs.
    let mut scene = Scene::linking(Vec::new()).await;
    let key = super::scene::permanent_key();
    scene.held_and_confirmed(&key, &[]);
    scene.monotonic.advance(
        PENDING_LINKING_TIMEOUT
            .checked_sub(Duration::from_secs(1))
            .expect("longer than a second"),
    );
    assert!(scene.apply().await.expect("applied").is_some());
}
