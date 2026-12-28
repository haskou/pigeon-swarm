// SPDX-License-Identifier: AGPL-3.0-only
//! The one read of a submitted form of the shell with no secret field. A search,
//! a pasted card and a typed safety number are no secret, so they are plain
//! text. A form with a secret field is read by the readers of the first run
//! ([`crate::screens::first_run::forms`]) alone, which wipe every text of it.

use dioxus::prelude::{FormData, FormValue};

/// The text of the field `name` of `form`, read once through `values()`, or
/// an empty text when the submit does not carry it. A file is no text.
#[must_use]
pub fn take(form: &FormData, name: &str) -> String {
    form.values()
        .into_iter()
        .find_map(|(field, value)| match value {
            FormValue::Text(text) if field == name => Some(text),
            FormValue::Text(_) | FormValue::File(_) => None,
        })
        .unwrap_or_default()
}
