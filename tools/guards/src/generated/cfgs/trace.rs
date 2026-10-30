// SPDX-License-Identifier: AGPL-3.0-only
//! Reads the `#[cfg]` of an item as rustdoc JSON writes it into `attrs`:
//! `#[attr = CfgTrace([Any([NameValue { name: "unix", value: None, span: .. },
//! ..], span)])]`, the Debug form of the compiler's own attribute. The text is
//! turned into the predicate syntax [`super::Predicate::parse`] reads.
//!
//! A sysroot item exists on the real target when its `cfg` holds with `doc`
//! false (std writes `cfg(any(unix, doc))` so the platform modules appear in
//! the docs). A form this reader does not know is an error, never "present".

/// The predicate text of a `#[attr = CfgTrace([...])]` attribute, with one
/// conjunct per element of the list.
///
/// # Errors
/// If the attribute is not in the form the reader knows.
pub fn conjuncts(attr: &str) -> Result<Vec<String>, String> {
    let body = attr
        .strip_prefix("#[attr = CfgTrace(")
        .and_then(|rest| rest.strip_suffix(")]"))
        .ok_or_else(|| format!("`{attr}` is not a CfgTrace attribute"))?;
    let mut reader = Reader { text: body, at: 0 };
    reader.expect('[')?;
    let mut found = Vec::new();
    while !reader.eat(']') {
        found.push(reader.predicate()?);
        reader.eat(',');
    }
    Ok(found)
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    fn rest(&self) -> &str {
        &self.text[self.at..]
    }

    fn skip_space(&mut self) {
        let trimmed = self.rest().trim_start();
        self.at = self.text.len() - trimmed.len();
    }

    fn eat(&mut self, expected: char) -> bool {
        self.skip_space();
        if self.rest().starts_with(expected) {
            self.at += expected.len_utf8();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: char) -> Result<(), String> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(format!(
                "CfgTrace: expected `{expected}` before `{}`",
                self.rest().chars().take(30).collect::<String>()
            ))
        }
    }

    fn word(&mut self) -> String {
        self.skip_space();
        let end = self
            .rest()
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.rest().len());
        let word = self.rest()[..end].to_owned();
        self.at += end;
        word
    }

    fn quoted(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let end = self
            .rest()
            .find('"')
            .ok_or("CfgTrace: a string is not closed")?;
        let value = self.rest()[..end].to_owned();
        self.at += end + 1;
        Ok(value)
    }

    /// Skips a source span `path:l:c: l:c (#n)`.
    fn skip_span(&mut self) -> Result<(), String> {
        let marker = self
            .rest()
            .find("(#")
            .ok_or("CfgTrace: a span does not end in (#n)")?;
        let close = self.rest()[marker..]
            .find(')')
            .ok_or("CfgTrace: a span is not closed")?;
        self.at += marker + close + 1;
        Ok(())
    }

    fn predicate(&mut self) -> Result<String, String> {
        let kind = self.word();
        match kind.as_str() {
            "NameValue" => self.name_value(),
            "Bool" => {
                self.expect('(')?;
                let value = self.word();
                self.expect(',')?;
                self.skip_span()?;
                self.expect(')')?;
                match value.as_str() {
                    "true" => Ok("all()".to_owned()),
                    "false" => Ok("any()".to_owned()),
                    other => Err(format!("CfgTrace: Bool({other})")),
                }
            }
            "Any" | "All" => {
                self.expect('(')?;
                self.expect('[')?;
                let mut parts = Vec::new();
                while !self.eat(']') {
                    parts.push(self.predicate()?);
                    self.eat(',');
                }
                self.expect(',')?;
                self.skip_span()?;
                self.expect(')')?;
                let name = kind.to_ascii_lowercase();
                Ok(format!("{name}({})", parts.join(", ")))
            }
            "Not" => {
                self.expect('(')?;
                let inner = self.predicate()?;
                self.expect(',')?;
                self.skip_span()?;
                self.expect(')')?;
                Ok(format!("not({inner})"))
            }
            other => Err(format!("CfgTrace: unknown predicate `{other}`")),
        }
    }

    fn name_value(&mut self) -> Result<String, String> {
        self.expect('{')?;
        let (mut name, mut value) = (None, None);
        while !self.eat('}') {
            let key = self.word();
            self.expect(':')?;
            match key.as_str() {
                "name" => name = Some(self.quoted()?),
                "value" => {
                    value = match self.word().as_str() {
                        "None" => None,
                        "Some" => {
                            self.expect('(')?;
                            let text = self.quoted()?;
                            self.expect(')')?;
                            Some(text)
                        }
                        other => return Err(format!("CfgTrace: value `{other}`")),
                    };
                }
                "span" => self.skip_span()?,
                other => return Err(format!("CfgTrace: unknown field `{other}`")),
            }
            self.eat(',');
        }
        let name = name.ok_or("CfgTrace: a NameValue has no name")?;
        Ok(match value {
            Some(value) => format!("{name} = \"{value}\""),
            None => name,
        })
    }
}

#[cfg(test)]
mod tests;
