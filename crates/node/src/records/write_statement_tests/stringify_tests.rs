// SPDX-License-Identifier: AGPL-3.0-only
//! `stringify!( ... )` for the Rust lexer: the bare tokens inside it are a
//! string at run time, so the lexer turns them into one text.

use super::rust_lexer_tests::Token;
use super::scan_error_tests::ScanError;

/// The text `stringify!` makes of the bare `tokens` between its brackets, with
/// `joints` as [`lex`] records them: the words apart, a punctuation character
/// joined to the next one only when the source had them joined (`--` is a SQL
/// comment, `- -` is two minus signs, and the macro prints each as written),
/// and a string literal with its quotes.
fn stringified(tokens: &[Token], joints: &[bool]) -> String {
    let mut text = String::new();
    for (token, joint) in tokens.iter().zip(joints) {
        match token {
            Token::Word(word) => text.extend([" ", word, " "]),
            Token::Text(literal) => text.extend([" ", &format!("{literal:?}"), " "]),
            Token::Punct(character) => {
                text.push(*character);
                if !joint {
                    text.push(' ');
                }
            }
        }
    }
    text
}

/// The index after the bracket that closes the one at `tokens[open]`.
fn bracket_end(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0_usize;
    for (at, token) in tokens.iter().enumerate().skip(open) {
        match token {
            Token::Punct('(' | '[' | '{') => depth += 1,
            Token::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            Token::Word(_) | Token::Text(_) | Token::Punct(_) => {}
        }
    }
    None
}

/// Replaces every `stringify!( ... )` by one [`Token::Text`]: its bare tokens
/// are a string at run time, so `stringify!(INSERT OR REPLACE INTO t)` is a
/// statement even though no string literal holds it.
pub(super) fn fold_stringify(tokens: &[Token], joints: &[bool]) -> Result<Vec<Token>, ScanError> {
    let mut folded = Vec::with_capacity(tokens.len());
    let mut at = 0;
    while at < tokens.len() {
        let opens_macro = matches!(
            &tokens[at..],
            [Token::Word(name), Token::Punct('!'), Token::Punct('(' | '[' | '{'), ..]
                if name == "stringify"
        );
        if opens_macro {
            let end = bracket_end(tokens, at + 2).ok_or(ScanError::UnbalancedMacro)?;
            let inside = at + 3..end - 1;
            folded.push(Token::Text(stringified(
                &tokens[inside.clone()],
                &joints[inside],
            )));
            at = end;
        } else {
            folded.push(tokens[at].clone());
            at += 1;
        }
    }
    Ok(folded)
}

#[cfg(test)]
mod tests {
    use super::super::rust_lexer_tests::{Token, lex};
    use super::super::scan_error_tests::ScanError;
    use super::super::statement_scan_tests::literals_per_statement;

    #[test]
    fn stringify_makes_one_string_of_its_bare_tokens() {
        assert_eq!(
            lex("a stringify!(INSERT OR (x [y]) \"z\") b"),
            Ok(vec![
                Token::Word("a".to_owned()),
                Token::Text(" INSERT  OR (  x [  y ] )  \"z\" ".to_owned()),
                Token::Word("b".to_owned()),
            ])
        );
        // The semicolon and the braces inside it split no Rust statement.
        assert_eq!(
            literals_per_statement(&lex("f(stringify!{ a; b }, \"c\")").unwrap()).len(),
            1
        );
        assert_eq!(lex("stringify!(a (b)"), Err(ScanError::UnbalancedMacro));
        assert_eq!(lex("stringify![a"), Err(ScanError::UnbalancedMacro));
        // A name that is not followed by `!(` is no macro call.
        assert_eq!(
            lex("stringify = 1"),
            Ok(vec![
                Token::Word("stringify".to_owned()),
                Token::Punct('='),
                Token::Word("1".to_owned()),
            ])
        );
    }
}
