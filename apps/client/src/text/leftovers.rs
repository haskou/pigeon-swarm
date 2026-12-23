// SPDX-License-Identifier: AGPL-3.0-only
//! Finds the English a page still shows after it was drawn in the test
//! language.
//!
//! The test language has no letter of the English alphabet, so a letter of it
//! in a text node or in the text of a name attribute is a text that did not go
//! through the layer. What may hold such letters is not the words of the
//! client: a text of a person (inside `bdi`, or in the elements of a message,
//! an initial, a card, a fingerprint, the text of a multi-line field or the
//! characters of a seed) and, in a name attribute, what sits between the two
//! marks of an isolate.

/// The classes of the elements whose text is data of a person or of an
/// account, not words of the client.
const DATA_CLASSES: [&str; 9] = [
    "avatar",
    "seed-chars",
    "seed-check",
    "found-fingerprint",
    "card-text",
    "message-body",
    "code-value",
    "request-number",
    "field-text",
];

/// The attributes whose value is read out or shown.
const NAMING: [&str; 4] = ["aria-label", "title", "placeholder", "alt"];

/// The texts of `html` that hold a letter of the English alphabet and are not
/// data: each text node and each naming attribute, as one text.
pub(crate) fn english_left(html: &str) -> Vec<String> {
    let mut left = Vec::new();
    let mut skipping: Option<(String, usize)> = None;
    let mut rest = html;
    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            check_text(rest, skipping.is_some(), &mut left);
            break;
        };
        check_text(&rest[..open], skipping.is_some(), &mut left);
        let Some(length) = rest[open..].find('>') else {
            left.push(rest[open..].to_owned());
            break;
        };
        let tag = &rest[open + 1..open + length];
        rest = &rest[open + length + 1..];
        let closing = tag.starts_with('/');
        let name: String = tag
            .trim_start_matches('/')
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        if let Some((held, depth)) = skipping.as_mut()
            && *held == name
        {
            if closing {
                *depth -= 1;
            } else {
                *depth += 1;
            }
            if *depth == 0 {
                skipping = None;
            }
        }
        if closing {
            continue;
        }
        check_attributes(tag, &mut left);
        let class = attribute(tag, "class").unwrap_or_default();
        let data = name == "bdi" || class.split(' ').any(|one| DATA_CLASSES.contains(&one));
        if skipping.is_none() && data && !tag.ends_with('/') {
            skipping = Some((name, 1));
        }
    }
    left
}

/// The words that are the same in every language: the name of the product and
/// the name of each language in its own language.
const SAME_IN_EVERY_LANGUAGE: [&str; 3] = ["Pigeon Swarm", "English", "Español"];

/// The texts that `page`, drawn in a language other than English, still shows
/// as `english`, the same page in English, does: words of the client that did
/// not go through the layer, or a message with no text of its own.
pub(crate) fn still_english(page: &str, english: &str) -> Vec<String> {
    let in_english = english_left(english);
    english_left(page)
        .into_iter()
        .filter(|text| {
            in_english.contains(text) && !SAME_IN_EVERY_LANGUAGE.contains(&text.as_str())
        })
        .collect()
}

/// The value of the attribute `name` in `tag`.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    let length = tag[start..].find('"')?;
    Some(&tag[start..start + length])
}

/// Adds the naming attributes of `tag` that hold English.
fn check_attributes(tag: &str, left: &mut Vec<String>) {
    let class = attribute(tag, "class").unwrap_or_default();
    // The characters of a seed or of a number are spelled one by one, so the
    // name of those elements holds the letters themselves.
    let spelled = ["seed-group", "code-value", "request-number"]
        .iter()
        .any(|one| class.contains(one));
    for name in NAMING {
        let Some(value) = attribute(tag, name) else {
            continue;
        };
        let value = if spelled {
            value
                .split([' ', ',', ';', ':'])
                .filter(|word| word.chars().count() != 1)
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            value.to_owned()
        };
        check_text(&value, false, left);
    }
}

/// Adds `text` to `left` when it holds a letter outside the isolates and is
/// not data.
fn check_text(text: &str, data: bool, left: &mut Vec<String>) {
    if data {
        return;
    }
    let mut outside = String::new();
    let mut depth = 0_usize;
    let mut entity = false;
    for character in text.chars() {
        match character {
            '\u{2068}' => depth += 1,
            '\u{2069}' => depth = depth.saturating_sub(1),
            '&' if depth == 0 => entity = true,
            ';' if entity => entity = false,
            _ if depth == 0 && !entity => outside.push(character),
            _ => {}
        }
    }
    if outside
        .chars()
        .any(|character| character.is_ascii_alphabetic())
    {
        left.push(text.to_owned());
    }
}
