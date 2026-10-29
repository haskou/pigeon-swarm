// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::UnhedgedDeviceKey`](crate::Rule::UnhedgedDeviceKey) (PS-724, ADR
//! 0013 row 9): a device authentication key made from the operating system
//! generator alone (`DeviceAuthKey::generate`) appears only where no profile
//! is unlocked ([`UNHEDGED_SITES`]); every other production key comes from
//! `DeviceAuthKey::generate_hedged`, hedged with the client hedge key `HK`.
//!
//! The rule is positive: it lists the forms that are allowed and reports
//! every other occurrence of the names it watches, in non-test code of every
//! member (the same test code as [`crate::testcode`] and [`crate::scope`]
//! give the other source rules: `#[cfg(test)]` items, `#![cfg(test)]` files,
//! `tests/`, and files reached only through `#[cfg(test)] mod`). Comments are
//! not code and string literals are tokens, so text in either never matches;
//! a raw identifier (`r#generate`) is the same identifier.
//!
//! # The name `generate`
//!
//! Every identifier `generate`, and every identifier of another row of
//! [`ASSOCIATED_FUNCTIONS`] that restricts its callers (`zeroed`,
//! `fill_in_place`), must be one of:
//! - a definition, `fn generate`;
//! - a name that is not the last segment of a path: a free function, a
//!   local, a method or a field (an inherent associated function of
//!   `DeviceAuthKey` without `self` cannot be imported or called with method
//!   syntax, so it is never reached this way);
//! - the last segment of a path whose every segment is a plain identifier
//!   other than `DeviceAuthKey` (`$crate` included, other `$` fragments not),
//!   and whose every angle group (`<T as Trait>::`, `Path::<T>::`,
//!   `<W<T> as Trait>::Out::`) names neither `DeviceAuthKey`, nor `Self` of
//!   it, nor a macro fragment (`RootKey::generate`, `kem::KeyPair::generate`,
//!   `T::generate`, `<SigningKey<MlDsa65> as Generate>::generate`,
//!   `Secret::<[u8; 32]>::zeroed`). The type cannot hide behind another
//!   identifier, because every way Rust has to give a type a second name is
//!   refused below, and a trait function cannot be the inherent one: a trait
//!   `impl` for the type builds the key only through the functions and
//!   constructors checked below;
//! - `DeviceAuthKey::generate` (or `Self::generate` where `Self` may be the
//!   type), only in a file its row allows ([`UNHEDGED_SITES`] for
//!   `generate`).
//!
//! Anything else is reported: `<DeviceAuthKey>::generate`,
//! `<DeviceAuthKey as Trait>::generate`, `<W<DeviceAuthKey> as
//! Trait>::Out::generate`, `Holder::<DeviceAuthKey>::generate` (an accepted
//! false positive), `<$t>::generate` and `$t::generate` in a macro,
//! `[<…>]::generate` built by `paste!`, and a bare `::generate`. The guard
//! cannot see which type such a path names.
//!
//! # The type `DeviceAuthKey`
//!
//! The identifier `DeviceAuthKey`, and `Self` where it may be the type, may
//! be written as a type anywhere, with the exceptions below. `Self` may be
//! the type inside an `impl` whose self type names `DeviceAuthKey` anywhere,
//! angle brackets included (`impl Trait for Id<DeviceAuthKey>` with
//! `type Id<T> = T;` is an `impl` of the type; `impl Wrapper<DeviceAuthKey>`
//! is an accepted false positive), and inside every `macro_rules!` body,
//! which can expand in such an `impl` (`Self` is not hygienic) ([`structure`]).
//! The exceptions are the ways Rust has to give a type a second name or to
//! reach its functions:
//! - followed by `::`: the next identifier must be an associated function
//!   of [`ASSOCIATED_FUNCTIONS`], named in a file its row allows; any name
//!   not in the table, a turbofish (`DeviceAuthKey::<>::`) or a group is
//!   reported. The table lists every associated function of the type, so a
//!   new constructor is reported at every caller until it is reviewed;
//! - followed by `as`: a `use` rename or a qualified path (`as _` binds
//!   nothing and is fine);
//! - on the value side of a `type` alias, free or associated (`type K =
//!   DeviceAuthKey;`, `type Output = Self;`);
//! - in the value of a generic binding ([`binding`]): an associated-type
//!   binding (`T: Tr<Out = DeviceAuthKey>`, in a bound, a `where` clause, a
//!   supertrait, `impl Tr<…>` or `dyn Tr<…>`), a generic default
//!   (`struct W<T = DeviceAuthKey>`, `trait G<T = DeviceAuthKey>`) or the
//!   output of the `Fn(…) -> DeviceAuthKey` sugar, which binds `Output`.
//!   Each names the type as `T::Out`, `<T as Tr>::Out`, `<T::Out>`,
//!   `<W as Tr>::Out` or `F::Output` with no path that names it;
//! - inside a macro invocation, an attribute or a `macro_rules!` body, as an
//!   identifier or as a word of a string literal: the guard does not expand
//!   macros, so it cannot see the name a macro gives the type;
//! - in [`DEFINING_FILE`], everywhere except its `struct` definition, an
//!   `impl` header, a function of [`FIELD_CONSTRUCTORS`] written directly in
//!   an inherent `impl DeviceAuthKey` (not a free function, a trait function
//!   or a nested function of the same name) and the `::` paths above.
//!
//! The private field is visible in the defining module: the defining file,
//! its descendant modules and the code it includes. The rule reports every
//! non-test `mod` item and every function-like macro invocation in
//! [`DEFINING_FILE`] (`include!`, and a macro from another file whose body
//! declares `mod $name;`), so the defining module is that one file and
//! rustc's privacy check refuses the field everywhere else. A new
//! way to build the key from its field (`DeviceAuthKey(…)`, `Self(…)`,
//! `Self { 0: … }`, `.map(Self)`) is then reported until it is reviewed,
//! and so is a trait `impl` that builds the key (`Default`, `From`, or a
//! trait function named like a constructor).
//!
//! # Known limitations
//!
//! The scan is lexical, like [`crate::drawsite`] and [`crate::rngimpl`].
//! These forms are open, each pinned as a pass in
//! `fixtures/adversarial/device-key-escapes` (`limits.rs`) or named here:
//! - procedural macros are not expanded. A function-like macro can
//!   assemble both names from pieces (`paste!`'s
//!   `[<Device AuthKey>]::[<gen erate>]()`), and a derive or attribute macro
//!   receives the item it annotates and can emit `<FieldType>::generate()`
//!   for a field or a return type of type `DeviceAuthKey`
//!   (`#[derive(Make)] struct Holder { key: DeviceAuthKey }`,
//!   `#[unhedged] fn key() -> DeviceAuthKey`); all three are pinned;
//! - the `Fn(…) -> …` sugar is read by the trait's name: after
//!   `use std::ops::FnOnce as Make;`, `F: Make() -> DeviceAuthKey` binds
//!   `Output` without being reported, and `F::Output::generate()` makes an
//!   unhedged key (pinned). Only the type itself is followed through `use`
//!   renames, not the `Fn` traits;
//! - the sites are whole files: a function in a site file that returns the
//!   key it made with `DeviceAuthKey::generate`, or a trait `impl` there
//!   whose function calls it, hands an unhedged key to any caller, which the
//!   guard cannot see without following types (follow-up PS-739);
//! - the crate-private methods that write an existing key block
//!   (`fill_in_place` through method syntax) are not followed; only the
//!   crypto crate can call them and its review covers them.
//!
//! The second names checked against rustc 1.99.1 (PS-724 review), each
//! reported and pinned in the unit tests or the fixtures:
//! - `use … as` and a `type` alias in any file, including a generic alias
//!   `type Id<T> = T;` reached as `Id::<DeviceAuthKey>::` or
//!   `impl … for Id<DeviceAuthKey>`;
//! - an associated type in a trait `impl` (`type Out = DeviceAuthKey;`,
//!   `type Out = Self;`);
//! - an associated-type binding in a bound, a `where` clause, a supertrait,
//!   `impl Tr<…>` or `dyn Tr<…>`, including a generic associated type with
//!   arguments (`Lend<Out<u8> = DeviceAuthKey>`, `Out<'a> = …`);
//! - a generic default of a type or a trait;
//! - the sugar of `Fn`, `FnMut`, `FnOnce` and the `AsyncFn` traits under
//!   their own names;
//! - a generic associated type reached with a turbofish and a projection
//!   `<W<DeviceAuthKey> as Tr>::Out::`;
//! - an associated constant holding `DeviceAuthKey::generate`;
//! - a declarative macro that declares any of these (the type is named in
//!   its body or its call).

pub use table::{
    ASSOCIATED_FUNCTIONS, AssociatedFunction, Callers, DEFINING_FILE, FIELD_CONSTRUCTORS,
    SourceFile, TYPE_NAME, UNHEDGED_CONSTRUCTOR, UNHEDGED_SITES,
};

use crate::lexer::{Token, TokenKind, tokens};
use crate::testcode::test_code;
use binding::Binding;
use structure::Structure;

/// One occurrence the rule does not allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeyFinding {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// Every occurrence of `generate` and `DeviceAuthKey` in non-test code of
/// `src` that the rule does not allow, in line order. `crate_name` and `file`
/// (relative to the crate directory, `/` separators) name the file, so the
/// sites of the tables apply.
#[must_use]
pub fn findings(src: &str, crate_name: &str, file: &str) -> Vec<DeviceKeyFinding> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let scan = Scan {
        tokens: &tokens,
        structure: Structure::of(&tokens),
        crate_name,
        file,
    };
    let mut out: Vec<DeviceKeyFinding> = (0..tokens.len())
        .filter(|index| !test.contains(*index))
        .filter_map(|index| scan.finding(index))
        .collect();
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

/// The names of the functions defined directly in the bodies of the `impl`
/// blocks of `DeviceAuthKey` in non-test code of `src`, in file order: what
/// [`ASSOCIATED_FUNCTIONS`] must list (`tests/device_key.rs`).
#[must_use]
pub fn associated_functions(src: &str) -> Vec<String> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let structure = Structure::of(&tokens);
    structure
        .functions
        .iter()
        .filter(|function| !test.contains(function.span.start))
        .filter(|function| {
            structure
                .impls
                .iter()
                .filter(|block| block.body.contains(&function.span.start))
                .max_by_key(|block| block.body.start)
                .is_some_and(|block| {
                    block.of_the_type
                        && !structure.functions.iter().any(|outer| {
                            outer.span.start > block.body.start
                                && outer.span.start < function.span.start
                                && outer.span.contains(&function.span.start)
                        })
                })
        })
        .map(|function| function.name.clone())
        .collect()
}

/// The scan of one file.
struct Scan<'a> {
    tokens: &'a [Token],
    structure: Structure,
    crate_name: &'a str,
    file: &'a str,
}

impl Scan<'_> {
    fn finding(&self, index: usize) -> Option<DeviceKeyFinding> {
        let module = if self.is_defining_file() {
            self.module_finding(index)
        } else {
            None
        };
        let detail = if module.is_some() {
            module
        } else if self.is_the_type(index) {
            self.type_finding(index)
        } else if let Some(name) = self.restricted_name(index) {
            self.path_finding(index, name)
        } else {
            self.string_finding(index)
        }?;
        Some(DeviceKeyFinding {
            line: self.tokens[index].line,
            detail,
        })
    }

    /// Whether the token at `index` names the type: `DeviceAuthKey`, or
    /// `Self` inside an `impl` of it.
    fn is_the_type(&self, index: usize) -> bool {
        let token = &self.tokens[index];
        token.ident() == Some(TYPE_NAME)
            || (token.is_keyword("Self") && self.structure.self_is_the_type(index))
    }

    /// The identifier at `index` when it is the name of an associated
    /// function whose row restricts its callers (`generate`, `zeroed`,
    /// `fill_in_place`).
    fn restricted_name(&self, index: usize) -> Option<&'static str> {
        let name = self.tokens[index].ident()?;
        table::associated_function(name)
            .filter(|row| matches!(row.callers, Callers::Only(_)))
            .map(|row| row.name)
    }

    fn is_defining_file(&self) -> bool {
        self.crate_name == DEFINING_FILE.crate_name && self.file == DEFINING_FILE.file
    }

    fn is_path_separator(&self, first: usize) -> bool {
        let colon = |at: usize| self.tokens.get(at).is_some_and(|token| token.is_punct(':'));
        colon(first) && colon(first + 1)
    }

    fn spelled(&self, index: usize) -> &str {
        self.tokens[index].ident().unwrap_or(TYPE_NAME)
    }

    /// The forms of the type name; see "The type `DeviceAuthKey`".
    fn type_finding(&self, index: usize) -> Option<String> {
        let spelled = self.spelled(index);
        if self.structure.in_macro_group(index) {
            return Some(format!(
                "`{spelled}` (the device key type) is named inside a macro call, an attribute or a `macro_rules!` body: the guard does not expand macros, so it cannot see the name the macro gives the type or the function it calls (ADR 0013 row 9); name the type outside the macro"
            ));
        }
        if self.structure.in_alias_value(index) {
            return Some(format!(
                "`{spelled}` (the device key type) is given a second name by a `type` alias: `Alias::generate()` would make an unhedged key the guard cannot see (ADR 0013 row 9); write `{TYPE_NAME}` itself"
            ));
        }
        if let Some(binding) = binding::binding_around(self.tokens, index) {
            let form = match binding {
                Binding::Value => {
                    "an associated-type binding or a generic default (`Tr<Out = …>`, `W<T = …>`)"
                }
                Binding::FnOutput => "the output of the `Fn(…) -> …` sugar, which binds `Output`",
            };
            return Some(format!(
                "`{spelled}` (the device key type) is given a second name by {form}: `T::Out::generate()` or `F::Output::generate()` would make an unhedged key the guard cannot see (ADR 0013 row 9); name the type itself where it is used"
            ));
        }
        let next = self.tokens.get(index + 1);
        if next.is_some_and(|token| token.is_keyword("as"))
            && self
                .tokens
                .get(index + 2)
                .is_none_or(|token| token.ident() != Some("_"))
        {
            return Some(format!(
                "`{spelled} as …` renames the device key type or reaches it through a qualified path, which hides `generate` from the guard (ADR 0013 row 9); import and call it by its own name"
            ));
        }
        if self.is_path_separator(index + 1) {
            return self.associated_finding(index, spelled);
        }
        self.defining_file_finding(index, spelled)
    }

    /// `DeviceAuthKey::name`: the name must be a row of the table, named in a
    /// file the row allows.
    fn associated_finding(&self, index: usize, spelled: &str) -> Option<String> {
        let Some(name) = self.tokens.get(index + 3).and_then(Token::ident) else {
            return Some(format!(
                "`{spelled}::` is followed by something other than a function name (a turbofish or a group): the guard cannot see which function it reaches (ADR 0013 row 9)"
            ));
        };
        let Some(row) = table::associated_function(name) else {
            return Some(format!(
                "`{spelled}::{name}` is not a reviewed function of the device key type: add it to `ASSOCIATED_FUNCTIONS` in tools/guards/src/devicekey/table.rs after a security review of whether it makes an unhedged key (ADR 0013 row 9)"
            ));
        };
        match row.callers {
            Callers::Anywhere => None,
            Callers::Only(files) if table::lists(files, self.crate_name, self.file) => None,
            Callers::Only(files) if name == UNHEDGED_CONSTRUCTOR => Some(format!(
                "`{spelled}::generate` makes a device key without the client hedge key outside the files where no profile is unlocked ({}): use `DeviceAuthKey::generate_hedged(&root_key)` (ADR 0013 row 9)",
                places(files)
            )),
            Callers::Only(files) => Some(format!(
                "`{spelled}::{name}` hands out a key block that is filled outside the drawing constructors; only {} may name it (ADR 0013 row 9)",
                places(files)
            )),
        }
    }

    /// In the defining file, the type is allowed only in its `struct`
    /// definition, `impl` headers and the field constructors: the functions
    /// of [`FIELD_CONSTRUCTORS`] written directly in an inherent
    /// `impl DeviceAuthKey` (a free function, a trait function or a nested
    /// function of the same name is not one).
    fn defining_file_finding(&self, index: usize, spelled: &str) -> Option<String> {
        if !self.is_defining_file() {
            return None;
        }
        let is_definition = index
            .checked_sub(1)
            .is_some_and(|before| self.tokens[before].is_keyword("struct"));
        let in_constructor = self
            .structure
            .inherent_function_around(index)
            .is_some_and(|name| FIELD_CONSTRUCTORS.contains(&name));
        if is_definition || in_constructor || self.structure.in_impl_header(index) {
            return None;
        }
        Some(format!(
            "`{spelled}` is named in the defining file outside the reviewed constructors (the functions {} of an inherent `impl {TYPE_NAME}`): only this file can build the key from its field, so a new way to build it needs a row in `FIELD_CONSTRUCTORS` after a security review (ADR 0013 row 9)",
            FIELD_CONSTRUCTORS.join(", ")
        ))
    }

    /// The forms of a restricted name (`generate`, `zeroed`,
    /// `fill_in_place`); see "The name `generate`".
    fn path_finding(&self, index: usize, name: &str) -> Option<String> {
        if index
            .checked_sub(1)
            .is_some_and(|before| self.tokens[before].is_keyword("fn"))
        {
            return None;
        }
        let separator = index.checked_sub(2)?;
        if !self.is_path_separator(separator) {
            return None;
        }
        let Some(qualifier) = index.checked_sub(3) else {
            return Some(unreadable_path(name));
        };
        if self.is_the_type(qualifier) {
            // Reported, or allowed, as `DeviceAuthKey::name`.
            return None;
        }
        match self.qualifier(qualifier) {
            Qualifier::Readable => None,
            Qualifier::AroundTheType => Some(format!(
                "`{name}` is reached through a path with `{TYPE_NAME}`, `Self` of it or a macro fragment inside `<…>` (`<{TYPE_NAME}>::`, `<W<{TYPE_NAME}> as Trait>::Out::`, `Holder::<{TYPE_NAME}>::`): the guard cannot see that this is not `{TYPE_NAME}::{name}` (ADR 0013 row 9); name the type directly"
            )),
            Qualifier::Unreadable => Some(unreadable_path(name)),
        }
    }

    /// Reads the path before `::name` backwards from `end`, the last token of
    /// the segment just before the name, up to the start of the path.
    fn qualifier(&self, mut end: usize) -> Qualifier {
        let mut first = true;
        loop {
            let token = &self.tokens[end];
            if structure::closes_angle(self.tokens, end) {
                let Some(open) = structure::matching_open_angle(self.tokens, end) else {
                    return Qualifier::Unreadable;
                };
                if (open..end).any(|at| self.is_the_type(at) || self.tokens[at].is_punct('$')) {
                    return Qualifier::AroundTheType;
                }
                // `Path::<…>` or `Path<…>`: the segment goes on before the
                // `<`; a qualified path `<…>` starts the path.
                let turbofish = open >= 2 && self.is_path_separator(open - 2);
                let segment_end = if turbofish {
                    open.checked_sub(3)
                } else {
                    open.checked_sub(1)
                };
                match segment_end {
                    Some(before) if self.tokens[before].ident().is_some() => end = before,
                    _ if turbofish => return Qualifier::Unreadable,
                    _ => return Qualifier::Readable,
                }
                continue;
            }
            let Some(segment) = token.ident() else {
                // Before the first segment: `]::`, `)::` or a bare `::name`.
                // Before a later one: a leading `::` of an absolute path,
                // unless a built name or a group ends there.
                let built = token.is_punct(']') || token.is_punct(')');
                return if first || built {
                    Qualifier::Unreadable
                } else {
                    Qualifier::Readable
                };
            };
            if self.is_the_type(end) {
                return Qualifier::AroundTheType;
            }
            let metavariable = end
                .checked_sub(1)
                .is_some_and(|before| self.tokens[before].is_punct('$'));
            if metavariable && segment != "crate" {
                return Qualifier::Unreadable;
            }
            // `$crate` starts the path, like a segment with no `::` before it.
            let path_goes_on = end >= 2 && self.is_path_separator(end - 2);
            let Some(before) = end.checked_sub(3).filter(|_| path_goes_on && !metavariable) else {
                return Qualifier::Readable;
            };
            end = before;
            first = false;
        }
    }

    /// In the defining file, a `mod` item or a function-like macro
    /// invocation: the private field is visible in every descendant module
    /// and in the code a macro expands to (`include!`, or a macro from
    /// another file whose body declares `mod $name;`), which the rule would
    /// not read as the defining file.
    fn module_finding(&self, index: usize) -> Option<String> {
        let token = &self.tokens[index];
        let is_module =
            token.is_keyword("mod") && self.tokens.get(index + 1).and_then(Token::ident).is_some();
        let is_macro = self.structure.macro_invocations.contains(&index);
        (is_module || is_macro).then(|| {
            format!(
                "the defining file of `{TYPE_NAME}` declares a module or invokes a macro: code there can build the key from its private field without being read as the defining file (ADR 0013 row 9); keep `{}` one file with no non-test `mod` item and no function-like macro call",
                DEFINING_FILE.file
            )
        })
    }

    /// A string literal inside a macro group or an attribute that holds the
    /// type name as a word: a procedural macro can turn it into the type.
    fn string_finding(&self, index: usize) -> Option<String> {
        let TokenKind::Str(Some(text)) = &self.tokens[index].kind else {
            return None;
        };
        let names_the_type = text
            .split(|character: char| !(character.is_alphanumeric() || character == '_'))
            .any(|word| word == TYPE_NAME);
        (names_the_type && self.structure.in_macro_group(index)).then(|| {
            format!(
                "a string inside a macro call or an attribute names `{TYPE_NAME}`: a procedural macro can turn it into the device key type and call `generate`, which the guard cannot see (ADR 0013 row 9); keep the name out of the macro"
            )
        })
    }
}

/// What the path before a restricted name is.
enum Qualifier {
    /// Plain segments and angle groups that name neither the type nor a
    /// macro fragment.
    Readable,
    /// An angle group, or a segment, names the type or a macro fragment.
    AroundTheType,
    /// A macro fragment, a built name, a group, or nothing.
    Unreadable,
}

/// The message for a path before a restricted name whose type the guard
/// cannot read.
fn unreadable_path(name: &str) -> String {
    format!(
        "`{name}` is reached through a path whose type the guard cannot read (a macro fragment `$t::`, a built name `[<…>]::`, a group, or a bare `::{name}`): write the type's own name before `::{name}` so the device key's restricted functions cannot hide (ADR 0013 row 9)"
    )
}

/// The files of a row, for messages.
fn places(files: &[SourceFile]) -> String {
    files
        .iter()
        .map(|file| format!("{}: {}", file.crate_name, file.file))
        .collect::<Vec<_>>()
        .join("; ")
}

mod binding;
mod structure;
mod table;

#[cfg(test)]
mod tests;
