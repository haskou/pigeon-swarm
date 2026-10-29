// SPDX-License-Identifier: AGPL-3.0-only
//! The lexical structure the device-key rule needs from one file (see
//! [`super`]): the `impl` blocks and how their self type names
//! `DeviceAuthKey`, the functions with their names, the token groups a macro
//! receives or defines, and the value side of every `type` alias.
//!
//! Every range is of token indices. Where the structure cannot be read, the
//! choice is the one that makes the rule report more, never less: a
//! function body found too early only shortens the range the defining file
//! may build the key in, and an `impl` header is read with its angle brackets
//! so a `{ … }` const argument inside it does not end it.

use super::table::TYPE_NAME;
use crate::lexer::{Token, TokenKind};
use std::ops::Range;

/// Words that can stand before a `!` that is a negation, not a macro call
/// (`if !(a && b)`): keywords, so none can be a macro name. A word missing
/// here only makes the rule treat a negated group as a macro call, which
/// reports more.
const KEYWORDS_BEFORE_NEGATION: &[&str] = &[
    "if", "else", "while", "match", "return", "in", "break", "continue", "yield", "as", "let",
    "loop", "unsafe", "async", "move", "mut", "ref", "where", "impl", "dyn", "const", "static",
    "fn", "use", "mod", "pub", "struct", "enum", "type", "trait", "union", "for", "await",
];

/// One `impl` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ImplBlock {
    /// From the `impl` keyword to the token before the body's `{`.
    pub(super) header: Range<usize>,
    /// From the body's `{` to its `}`, both included.
    pub(super) body: Range<usize>,
    /// The self type names `DeviceAuthKey` outside any angle brackets
    /// (`DeviceAuthKey`, `&DeviceAuthKey`, `crate::device_auth::DeviceAuthKey`):
    /// the block is an `impl` of the type, whose functions the table lists.
    pub(super) of_the_type: bool,
    /// The self type names `DeviceAuthKey` anywhere, angle brackets included
    /// (`Id<DeviceAuthKey>` with `type Id<T> = T;` is the type itself), so
    /// `Self` in the body may be the type. `impl Wrapper<DeviceAuthKey>` is
    /// an accepted false positive.
    pub(super) names_the_type: bool,
    /// No trait: `impl Type { … }`, not `impl Trait for Type { … }`.
    pub(super) inherent: bool,
}

/// One `fn` item, with or without a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Function {
    /// The function name.
    pub(super) name: String,
    /// From the `fn` keyword to the end of the body (or the `;`).
    pub(super) span: Range<usize>,
}

/// The structure of one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Structure {
    /// Every `impl` block whose header the rule could read.
    pub(super) impls: Vec<ImplBlock>,
    /// Every `fn` item.
    pub(super) functions: Vec<Function>,
    /// The token groups of macro invocations (`name!(…)`), attributes
    /// (`#[…]`, `#![…]`) and `macro_rules!` definitions, brackets included.
    pub(super) macro_groups: Vec<Range<usize>>,
    /// The bodies of the `macro_rules!` definitions, brackets included: a
    /// `Self` there is the type of whichever `impl` the macro expands in
    /// (`Self` is not hygienic).
    pub(super) macro_rules_bodies: Vec<Range<usize>>,
    /// The name token of every function-like macro invocation (`name!(…)`,
    /// `macro_rules! name {…}` included; attributes are not invocations).
    pub(super) macro_invocations: Vec<usize>,
    /// The tokens after the `=` of a `type` item, up to its `;`.
    pub(super) alias_values: Vec<Range<usize>>,
}

impl Structure {
    /// Reads the structure of the file whose tokens are `tokens`.
    pub(super) fn of(tokens: &[Token]) -> Self {
        let mut out = Self::default();
        for index in 0..tokens.len() {
            if let Some(block) = impl_block(tokens, index) {
                out.impls.push(block);
            }
            if let Some(function) = function(tokens, index) {
                out.functions.push(function);
            }
            if let Some(group) = macro_group(tokens, index) {
                if tokens[index].ident() == Some("macro_rules") {
                    out.macro_rules_bodies.push(group.clone());
                }
                if tokens[index].ident().is_some() {
                    out.macro_invocations.push(index);
                }
                out.macro_groups.push(group);
            }
            if let Some(value) = alias_value(tokens, index) {
                out.alias_values.push(value);
            }
        }
        out
    }

    /// Whether `Self` at `index` may be `DeviceAuthKey`: the innermost
    /// `impl` body around it has a self type that names the type anywhere,
    /// or `index` is in a `macro_rules!` body, which can expand inside such
    /// an `impl`.
    pub(super) fn self_is_the_type(&self, index: usize) -> bool {
        self.macro_rules_bodies
            .iter()
            .any(|body| body.contains(&index))
            || self
                .innermost_impl(index)
                .is_some_and(|block| block.names_the_type)
    }

    /// The innermost `impl` body around `index`.
    fn innermost_impl(&self, index: usize) -> Option<&ImplBlock> {
        self.impls
            .iter()
            .filter(|block| block.body.contains(&index))
            .max_by_key(|block| block.body.start)
    }

    /// The name of the innermost function around `index` when that function
    /// is an associated function written directly in an inherent
    /// `impl DeviceAuthKey` body: not a free function, not a function of a
    /// trait `impl`, not a function nested in another function.
    pub(super) fn inherent_function_around(&self, index: usize) -> Option<&str> {
        let function = self
            .functions
            .iter()
            .filter(|function| function.span.contains(&index))
            .max_by_key(|function| function.span.start)?;
        let block = self.innermost_impl(function.span.start)?;
        let nested = self.functions.iter().any(|outer| {
            outer.span.start > block.body.start
                && outer.span.start < function.span.start
                && outer.span.contains(&function.span.start)
        });
        (block.inherent && block.of_the_type && !nested).then_some(function.name.as_str())
    }

    /// Whether `index` is in the header of an `impl`.
    pub(super) fn in_impl_header(&self, index: usize) -> bool {
        self.impls.iter().any(|block| block.header.contains(&index))
    }

    /// Whether `index` is inside a macro invocation, an attribute or a
    /// `macro_rules!` definition.
    pub(super) fn in_macro_group(&self, index: usize) -> bool {
        self.macro_groups.iter().any(|group| group.contains(&index))
    }

    /// Whether `index` is on the value side of a `type` alias.
    pub(super) fn in_alias_value(&self, index: usize) -> bool {
        self.alias_values.iter().any(|value| value.contains(&index))
    }
}

/// Index just after the group opened at `open`, or the end of the file.
pub(super) fn group_end(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        match token.kind {
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']' | '}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

/// Whether the `>` at `index` closes an angle bracket: not the `>` of `->`
/// or `=>`.
pub(super) fn closes_angle(tokens: &[Token], index: usize) -> bool {
    tokens[index].is_punct('>')
        && !index
            .checked_sub(1)
            .and_then(|before| tokens.get(before))
            .is_some_and(|before| before.is_punct('-') || before.is_punct('='))
}

/// Whether the `impl` keyword at `index` starts an item: the first token of
/// the file, or after `;`, `{`, `}`, an attribute's `]`, `unsafe` or
/// `default`. Anywhere else (`x: impl Fn()`, `-> impl Trait`) it is a type.
fn impl_starts_item(tokens: &[Token], index: usize) -> bool {
    let Some(before) = index.checked_sub(1).map(|before| &tokens[before]) else {
        return true;
    };
    matches!(before.kind, TokenKind::Punct(';' | '{' | '}' | ']'))
        || before.is_keyword("unsafe")
        || before.is_keyword("default")
}

/// The `impl` block that starts at `index`, if its header ends at a body.
fn impl_block(tokens: &[Token], index: usize) -> Option<ImplBlock> {
    if !tokens[index].is_keyword("impl") || !impl_starts_item(tokens, index) {
        return None;
    }
    let mut cursor = index + 1;
    if tokens.get(cursor).is_some_and(|token| token.is_punct('<')) {
        cursor = angle_group_end(tokens, cursor)?;
    }
    let header_start = cursor;
    let mut angle = 0usize;
    while cursor < tokens.len() {
        let token = &tokens[cursor];
        match token.kind {
            TokenKind::Punct('<') => angle += 1,
            TokenKind::Punct('>') if closes_angle(tokens, cursor) => {
                angle = angle.saturating_sub(1);
            }
            TokenKind::Punct('{') if angle == 0 => {
                let body = cursor..group_end(tokens, cursor);
                let self_type = SelfType::of(&tokens[header_start..cursor]);
                return Some(ImplBlock {
                    header: index..cursor,
                    body,
                    of_the_type: self_type.of_the_type,
                    names_the_type: self_type.names_the_type,
                    inherent: self_type.inherent,
                });
            }
            TokenKind::Punct('(' | '[' | '{') => cursor = group_end(tokens, cursor) - 1,
            TokenKind::Punct(';') => return None,
            _ => {}
        }
        cursor += 1;
    }
    None
}

/// Index just after the angle group opened at `open` (the generics of an
/// `impl`), or `None` when it never closes.
fn angle_group_end(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut cursor = open;
    while cursor < tokens.len() {
        match tokens[cursor].kind {
            TokenKind::Punct('<') => depth += 1,
            TokenKind::Punct('>') if closes_angle(tokens, cursor) => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(cursor + 1);
                }
            }
            TokenKind::Punct('(' | '[' | '{') => cursor = group_end(tokens, cursor) - 1,
            TokenKind::Punct(';') => return None,
            _ => {}
        }
        cursor += 1;
    }
    None
}

/// How the self type of an `impl` header names `DeviceAuthKey`.
struct SelfType {
    of_the_type: bool,
    names_the_type: bool,
    inherent: bool,
}

impl SelfType {
    /// Reads the header of an `impl` (the tokens after the `impl` generics, up
    /// to the body). The self type is what follows the last `for` outside
    /// brackets (not a `for<'a>` binder), or the whole header for an inherent
    /// `impl`; a `where` clause outside brackets ends it.
    fn of(header: &[Token]) -> Self {
        let mut angle = 0usize;
        let mut self_start = None;
        let mut self_end = header.len();
        for (index, token) in header.iter().enumerate() {
            match token.kind {
                TokenKind::Punct('<') => angle += 1,
                TokenKind::Punct('>') if closes_angle(header, index) => {
                    angle = angle.saturating_sub(1);
                }
                _ if angle == 0 && token.is_keyword("where") => {
                    self_end = index;
                    break;
                }
                _ if angle == 0
                    && token.is_keyword("for")
                    && !header.get(index + 1).is_some_and(|next| next.is_punct('<')) =>
                {
                    self_start = Some(index + 1);
                }
                _ => {}
            }
        }
        let start = self_start.unwrap_or(0);
        let mut angle = 0usize;
        let mut of_the_type = false;
        let mut names_the_type = false;
        for (offset, token) in header[start..self_end.max(start)].iter().enumerate() {
            match token.kind {
                TokenKind::Punct('<') => angle += 1,
                TokenKind::Punct('>') if closes_angle(header, start + offset) => {
                    angle = angle.saturating_sub(1);
                }
                _ => {}
            }
            if token.ident() == Some(TYPE_NAME) {
                names_the_type = true;
                of_the_type |= angle == 0;
            }
        }
        Self {
            of_the_type,
            names_the_type,
            inherent: self_start.is_none(),
        }
    }
}

/// The `fn` item that starts at `index`: its name and its span up to the end
/// of its body. The body is the first `{` outside parentheses and brackets
/// (a `{ … }` const argument in the generics ends the span early, which
/// only reports more); a `;` there means a function without a body.
fn function(tokens: &[Token], index: usize) -> Option<Function> {
    if !tokens[index].is_keyword("fn") {
        return None;
    }
    let name = tokens.get(index + 1)?.ident()?.to_owned();
    let mut cursor = index + 2;
    while cursor < tokens.len() {
        match tokens[cursor].kind {
            TokenKind::Punct('{') => {
                return Some(Function {
                    name,
                    span: index..group_end(tokens, cursor),
                });
            }
            TokenKind::Punct('(' | '[') => cursor = group_end(tokens, cursor) - 1,
            TokenKind::Punct(';') => {
                return Some(Function {
                    name,
                    span: index..cursor + 1,
                });
            }
            _ => {}
        }
        cursor += 1;
    }
    Some(Function {
        name,
        span: index..tokens.len(),
    })
}

/// The token group of a macro invocation (`path::name!(…)`, `name![…]`,
/// `name!{…}`), an attribute (`#[…]`, `#![…]`) or a `macro_rules! name {…}`
/// definition that starts at `index`, brackets included.
fn macro_group(tokens: &[Token], index: usize) -> Option<Range<usize>> {
    let opens = |at: usize| {
        tokens
            .get(at)
            .is_some_and(|token| matches!(token.kind, TokenKind::Punct('(' | '[' | '{')))
    };
    let token = &tokens[index];
    if token.is_punct('#') {
        let bracket = if tokens.get(index + 1).is_some_and(|next| next.is_punct('!')) {
            index + 2
        } else {
            index + 1
        };
        return tokens
            .get(bracket)
            .filter(|next| next.is_punct('['))
            .map(|_| bracket..group_end(tokens, bracket));
    }
    let name = token.ident()?;
    if !tokens.get(index + 1).is_some_and(|next| next.is_punct('!')) {
        return None;
    }
    if name == "macro_rules" {
        let open = index + 3;
        return (tokens.get(index + 2).and_then(Token::ident).is_some() && opens(open))
            .then(|| open..group_end(tokens, open));
    }
    let negation = !matches!(token.kind, TokenKind::Ident { raw: true, .. })
        && KEYWORDS_BEFORE_NEGATION.contains(&name);
    (opens(index + 2) && !negation).then(|| index + 2..group_end(tokens, index + 2))
}

/// The value side of the `type` item that starts at `index`: the tokens after
/// its `=` (outside brackets) up to its `;`. `type Name;` and `type Name:
/// Bound;` (no value) give nothing.
fn alias_value(tokens: &[Token], index: usize) -> Option<Range<usize>> {
    if !tokens[index].is_keyword("type") {
        return None;
    }
    let mut cursor = index + 1;
    let mut value_start = None;
    while cursor < tokens.len() {
        match tokens[cursor].kind {
            TokenKind::Punct('=') if value_start.is_none() => value_start = Some(cursor + 1),
            TokenKind::Punct('(' | '[' | '{') => cursor = group_end(tokens, cursor) - 1,
            TokenKind::Punct(';' | '}') => return value_start.map(|start| start..cursor),
            _ => {}
        }
        cursor += 1;
    }
    value_start.map(|start| start..tokens.len())
}

/// Index of the `<` that the `>` at `close` closes, walking back over nested
/// angle brackets and bracket groups, or `None` when there is none (or the
/// walk meets the start of a statement first).
pub(super) fn matching_open_angle(tokens: &[Token], close: usize) -> Option<usize> {
    let mut angle = 0usize;
    let mut groups = 0usize;
    let mut cursor = close;
    loop {
        let token = &tokens[cursor];
        match token.kind {
            TokenKind::Punct(')' | ']' | '}') => groups += 1,
            TokenKind::Punct('(' | '[' | '{') => groups = groups.checked_sub(1)?,
            TokenKind::Punct(';') if groups == 0 => return None,
            TokenKind::Punct('>') if groups == 0 && closes_angle(tokens, cursor) => angle += 1,
            TokenKind::Punct('<') if groups == 0 => {
                angle = angle.checked_sub(1)?;
                if angle == 0 {
                    return Some(cursor);
                }
            }
            _ => {}
        }
        cursor = cursor.checked_sub(1)?;
    }
}
