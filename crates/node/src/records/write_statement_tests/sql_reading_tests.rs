// SPDX-License-Identifier: AGPL-3.0-only
//! Every way a text of SQL can be read from a fresh start (PS-428).
//!
//! The scan joins the string literals of one Rust statement into one text and
//! must see a replacing statement in any run of adjacent literals, even when an
//! earlier literal opened a comment or a quote that the whole text closes
//! later (`"/*", "INSERT O", "R REPLACE", "*/"`). Reading every run is cubic.
//! The same set of readings comes from far fewer. A run starts at a literal and
//! ends at a literal (a cut), and is read as SQLite would read that text alone:
//!
//! - a reader starts at the start of every literal and reads to the end;
//! - a reader that jumped over a closed comment or quote also starts just after
//!   its opener, because a run that ends inside the comment or quote reads the
//!   opener as one token and goes on. That reader stops at the last cut before
//!   the closer, where the longest such run ends, and not at the end of the
//!   text: what is past it is in a run that closes the comment;
//! - a word that a cut falls inside is also read as the part before the cut,
//!   because a run that ends there ends the word there, and so is the `{` of an
//!   escaped `{{` that a cut falls inside, which a run that ends there reads as
//!   a placeholder;
//! - a reader that arrives at an index an earlier reader of the same end
//!   already passed reads on only as far as a statement is long, since the
//!   rest was read before. That holds for a reader that starts there too.
//!
//! So each index is read about once per end. The cost is linear in the text,
//! except that a comment, quote or bracket that never closes is searched for its
//! closer to the end of the text each time it is met (the tokenizer does this),
//! which makes a text of thousands of such openers quadratic: 600 of them take
//! well under a second, and no real statement has them.

use std::collections::HashSet;

use super::sql_tokenizer_tests::{SqlToken, Step, step};

/// The most words a replacing statement has (`on conflict replace`): a chain of
/// this many tokens is all a match needs.
const LONGEST_STATEMENT_IN_WORDS: usize = 3;

/// Reads `text` from each of `starts` (character indexes) and calls `visit`
/// with the tokens each reader saw. Whatever statement any run of `text` has,
/// from a start to a cut or to the end (`cuts` are the sorted character
/// indexes where a literal ends), is in some chain visited: see the module docs.
pub(super) fn visit_readings(
    text: &str,
    starts: &[usize],
    cuts: &[usize],
    placeholders: bool,
    mut visit: impl FnMut(&[SqlToken]),
) {
    let characters: Vec<char> = text.chars().collect();
    let end = characters.len();
    let mut pending: Vec<Reader> = starts
        .iter()
        .rev()
        .map(|&start| Reader {
            start,
            limit: end,
            lead: Vec::new(),
        })
        .collect();
    // The `(index, limit)` that some reader has passed.
    let mut passed: HashSet<(usize, usize)> = HashSet::new();
    while let Some(reader) = pending.pop() {
        let text = &characters[..reader.limit];
        let mut reading = Reading::starting_with(reader.lead);
        let mut at = reader.start;
        while at < reader.limit {
            let joined = !passed.insert((at, reader.limit));
            let step = step(text, at, placeholders);
            // Even a step that an earlier reader passed starts the readers of
            // its own: what comes before it in this run is not what came before
            // it in that one.
            pending.extend(cut_off_reader(&step, &reading, cuts));
            if let Some(token) = split_pair_token(&step, at, cuts) {
                visit(&reading.chain_ending_with(token));
            }
            if let Some(token) = step.token
                && !reading.push(token, at, step.next, joined)
            {
                break;
            }
            at = step.next;
        }
        reading.visit_with_cut_words(&characters, cuts, &mut visit);
    }
}

/// The token that a run ending between the two characters of the step at `at`
/// reads in its place, if some run does.
fn split_pair_token(step: &Step, at: usize, cuts: &[usize]) -> Option<SqlToken> {
    let token = step.split_pair.clone()?;
    cuts.binary_search(&(at + 1)).is_ok().then_some(token)
}

/// A reader still to run.
struct Reader {
    /// The index where it starts.
    start: usize,
    /// The index where its text ends.
    limit: usize,
    /// The tokens it starts with: those that came before in the run it stands for.
    lead: Vec<SqlToken>,
}

/// The reader to start after a step that jumped over a comment or a quote that
/// closes: just after its opener, up to the last cut before the closer. `None`
/// when no cut falls inside it, which is when every run holds it whole. It
/// starts with the tokens before the opener and the opener, as the run that ends
/// inside it reads them.
fn cut_off_reader(step: &Step, reading: &Reading, cuts: &[usize]) -> Option<Reader> {
    let cut_off = step.cut_off.as_ref()?;
    let before_closer = cuts.partition_point(|&cut| cut < step.next);
    let limit = cuts[..before_closer].last().copied()?;
    if limit < cut_off.at {
        return None;
    }
    let lead = reading.chain_ending_with(cut_off.opener.clone());
    Some(Reader {
        start: cut_off.at,
        limit,
        lead,
    })
}

/// The tokens one reader reads, with where each one lies in the text.
struct Reading {
    tokens: Vec<SqlToken>,
    /// The `from..to` character range of each token.
    ranges: Vec<(usize, usize)>,
    /// How many tokens were read after the reader joined an earlier one.
    after_join: usize,
}

impl Reading {
    /// A reading that starts with the tokens `lead`, which lie in no range of the
    /// text: no cut falls inside them.
    fn starting_with(lead: Vec<SqlToken>) -> Self {
        Self {
            ranges: vec![(0, 0); lead.len()],
            tokens: lead,
            after_join: 0,
        }
    }

    /// The last tokens read, then `token`: the chain of a run that ends with it.
    fn chain_ending_with(&self, token: SqlToken) -> Vec<SqlToken> {
        let mut chain = self.last_tokens(LONGEST_STATEMENT_IN_WORDS - 1);
        chain.push(token);
        chain
    }

    /// The last `count` tokens.
    fn last_tokens(&self, count: usize) -> Vec<SqlToken> {
        self.tokens[self.tokens.len().saturating_sub(count)..].to_vec()
    }

    /// Adds a token; `false` when the reader has read enough, which is when it
    /// is one statement's length past the point where it joined an earlier one.
    fn push(&mut self, token: SqlToken, from: usize, to: usize, joined: bool) -> bool {
        if joined {
            if self.after_join == LONGEST_STATEMENT_IN_WORDS - 1 {
                return false;
            }
            self.after_join += 1;
        }
        self.tokens.push(token);
        self.ranges.push((from, to));
        true
    }

    /// Visits the tokens, and for every word a cut falls inside the chain that
    /// ends with the part of that word before the cut.
    fn visit_with_cut_words(
        &self,
        characters: &[char],
        cuts: &[usize],
        visit: &mut impl FnMut(&[SqlToken]),
    ) {
        if self.tokens.is_empty() {
            return;
        }
        visit(&self.tokens);
        for (index, &(from, to)) in self.ranges.iter().enumerate() {
            if !matches!(self.tokens[index], SqlToken::Word(_)) {
                continue;
            }
            let first_inside = cuts.partition_point(|&cut| cut <= from);
            let cuts_inside = cuts[first_inside..].iter().take_while(|&&cut| cut < to);
            let chain_start = index.saturating_sub(LONGEST_STATEMENT_IN_WORDS - 1);
            for &cut in cuts_inside {
                let part: String = characters[from..cut].iter().collect();
                let mut chain = self.tokens[chain_start..index].to_vec();
                chain.push(SqlToken::Word(part.to_lowercase()));
                visit(&chain);
            }
        }
    }
}

#[test]
fn a_reader_that_joins_an_earlier_one_stops_a_statement_later() {
    // One start per character: the readers after the first join it at once.
    let text = "a b c d e f";
    let starts: Vec<usize> = (0..text.len()).collect();
    let mut lengths = Vec::new();
    visit_readings(text, &starts, &[], true, |tokens| {
        lengths.push(tokens.len());
    });
    assert_eq!(lengths[0], 6, "the first reader reads all of it");
    assert!(
        lengths[1..].iter().all(|&length| length <= 2),
        "the others read what a statement can still need of it: {lengths:?}"
    );
}

#[test]
fn a_cut_inside_a_word_gives_the_word_up_to_the_cut() {
    let mut chains = Vec::new();
    visit_readings("insert orreplace", &[0], &[9, 11], true, |tokens| {
        chains.push(tokens.to_vec());
    });
    let word = |text: &str| SqlToken::Word(text.to_owned());
    assert_eq!(
        chains,
        [
            vec![word("insert"), word("orreplace")],
            vec![word("insert"), word("or")],
            vec![word("insert"), word("orre")],
        ]
    );
}

#[test]
fn a_quote_that_closes_later_is_also_read_as_if_it_did_not() {
    let mut chains = Vec::new();
    visit_readings("x ' or replace '", &[0], &[14], true, |tokens| {
        chains.push(tokens.to_vec());
    });
    let word = |text: &str| SqlToken::Word(text.to_owned());
    // The first reader jumps over the quote. The one after the opener starts
    // with the token before it and the opener, and reads what is inside, up to
    // the cut that ends a run inside the quote.
    assert_eq!(
        chains,
        [
            vec![word("x"), SqlToken::Other],
            vec![word("x"), SqlToken::Other, word("or"), word("replace")],
        ]
    );
}

#[test]
fn a_placeholder_that_closes_later_is_a_word_of_the_statement_before_it() {
    let mut chains = Vec::new();
    visit_readings("on {a replace}", &[0], &[13], true, |tokens| {
        chains.push(tokens.to_vec());
    });
    let word = |text: &str| SqlToken::Word(text.to_owned());
    assert_eq!(chains[0], [word("on"), SqlToken::Placeholder]);
    assert_eq!(
        chains[1],
        [
            word("on"),
            SqlToken::Placeholder,
            word("a"),
            word("replace")
        ]
    );
}

#[test]
fn a_cut_between_two_braces_gives_a_placeholder_for_the_run_that_ends_there() {
    let chains = |cuts: &[usize]| {
        let mut chains = Vec::new();
        visit_readings("replace{{x", &[0], cuts, true, |tokens| {
            chains.push(tokens.to_vec());
        });
        chains
    };
    let word = |text: &str| SqlToken::Word(text.to_owned());
    // Whole, `{{` is one escaped brace and nothing a statement can use.
    assert_eq!(
        chains(&[]),
        [vec![word("replace"), SqlToken::Other, word("x")]]
    );
    // A run that ends between the braces holds a lone `{`.
    assert!(chains(&[8]).contains(&vec![word("replace"), SqlToken::Placeholder]));
}
