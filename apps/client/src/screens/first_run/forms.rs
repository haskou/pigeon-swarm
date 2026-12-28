// SPDX-License-Identifier: AGPL-3.0-only
//! The fields of the first-run forms, and the one read of a submitted form. The
//! shell reads its forms with a secret field with the same functions
//! ([`take_seed`], [`take_change`]).
//!
//! Every function here reads the values of the event once. That read gives a
//! copy of every value: the event of the UI runtime keeps its own. The copy of
//! a secret field goes, with no further copy, into a type that wipes it; every
//! other text of a form with a secret field goes the same way and is dropped
//! at once. The copies inside the event are the UI runtime copy's own: its
//! form data wipes its value, its keys and its texts when it is dropped, each
//! clone a listener gets included. Not wiped: the text in the page and in the
//! helper processes of the webview, which this process cannot reach. A form
//! without a secret field gives plain text.
//!
//! A field that is missing from a submit reads as an empty text. The checks
//! that follow then refuse it as they refuse an empty field.

use dioxus::prelude::{FormData, FormValue};

use crate::components::checkbox::TICKED;
use crate::model::first_run::NamesEntry;
use crate::port::chat::Findable;
use crate::port::first_run::{DisplayName, NodeEntry, UsernameText};
use crate::secret::{PasswordEntry, SecretText};

/// The name of the node address field.
pub const NODE_ADDRESS: &str = "node-address";
/// The name of the password field, and of a new password.
pub const PASSWORD: &str = "password";
/// The name of the field that takes the password again.
pub const PASSWORD_REPEAT: &str = "password-repeat";
/// The name of the field that takes the password that opens the account now.
pub const CURRENT_PASSWORD: &str = "password-current";
/// The name of the tick "I have written down all 16 groups".
pub const WRITTEN_DOWN: &str = "written-down";
/// The name of the tick that says what using a node without the account means.
pub const UNDERSTOOD: &str = "understood";
/// The name of the field that takes the seed group back.
pub const GROUP_ANSWER: &str = "group-answer";
/// The name of the field that takes a whole recovery seed.
pub const RECOVERY_SEED: &str = "recovery-seed";
/// The name of the display name field.
pub const DISPLAY_NAME: &str = "display-name";
/// The name of the username field.
pub const USERNAME: &str = "username";
/// The name of the choice of who can find the person.
pub const FINDABLE: &str = "findable";

/// The three choices of who can find the person, in the order of the design.
pub const FINDABLE_CHOICES: [Findable; 3] = [
    Findable::NotPublished,
    Findable::FullUsernameOnly,
    Findable::ByName,
];

/// The value a submit carries for the choice `findable`, in the first run and
/// on the page of the own username.
#[must_use]
pub const fn findable_value(findable: Findable) -> &'static str {
    match findable {
        Findable::NotPublished => "not-published",
        Findable::FullUsernameOnly => "full-username",
        Findable::ByName => "by-name",
    }
}

/// The choice that a submit carried, or `None` when it carried none of the
/// three: no choice is ever made for the person.
#[must_use]
pub fn findable_of(sent: &str) -> Option<Findable> {
    FINDABLE_CHOICES
        .into_iter()
        .find(|findable| findable_value(*findable) == sent)
}

/// An empty secret, for a field that is missing from a submit.
fn no_secret() -> SecretText {
    SecretText::from_field(String::new())
}

/// The secrets in the fields `fields` of a submit, in that order.
fn take_secrets<const N: usize>(form: &FormData, fields: [&str; N]) -> [SecretText; N] {
    let mut secrets = [const { None::<SecretText> }; N];
    for (name, value) in form.values() {
        let FormValue::Text(text) = value else {
            continue;
        };
        // Every text of this form is wiped, also one of a field nobody named.
        let text = SecretText::from_field(text);
        for (field, secret) in fields.iter().zip(&mut secrets) {
            if name == *field {
                *secret = Some(text);
                break;
            }
        }
    }
    secrets.map(|secret| secret.unwrap_or_else(no_secret))
}

/// The two password fields of a submit of the protect form.
#[must_use]
pub fn take_passwords(form: &FormData) -> PasswordEntry {
    let [password, repeat] = take_secrets(form, [PASSWORD, PASSWORD_REPEAT]);
    PasswordEntry::new(password, repeat)
}

/// The current password, and the two fields of the new one, of a submit of the
/// form that changes the password.
#[must_use]
pub fn take_change(form: &FormData) -> (SecretText, PasswordEntry) {
    let fields = [CURRENT_PASSWORD, PASSWORD, PASSWORD_REPEAT];
    let [current, password, repeat] = take_secrets(form, fields);
    (current, PasswordEntry::new(password, repeat))
}

/// The one secret field `field` of a submit.
fn take_one(form: &FormData, field: &str) -> SecretText {
    let [secret] = take_secrets(form, [field]);
    secret
}

/// The password field of a submit of the unlock form.
#[must_use]
pub fn take_password(form: &FormData) -> SecretText {
    take_one(form, PASSWORD)
}

/// The typed recovery seed of a submit of the restore form, or of the check of
/// the paper copy in the settings.
#[must_use]
pub fn take_seed(form: &FormData) -> SecretText {
    take_one(form, RECOVERY_SEED)
}

/// The typed seed group of a submit of the check form.
#[must_use]
pub fn take_answer(form: &FormData) -> SecretText {
    take_one(form, GROUP_ANSWER)
}

/// The texts of a form that has no secret field, by field name.
struct Texts(Vec<(String, String)>);

impl Texts {
    /// Reads the values of `form` once.
    fn of(form: &FormData) -> Self {
        let texts = form
            .values()
            .into_iter()
            .filter_map(|(name, value)| match value {
                FormValue::Text(text) => Some((name, text)),
                FormValue::File(_) => None,
            })
            .collect();
        Self(texts)
    }

    /// Takes the text of the field `name` out, or an empty text.
    fn take(&mut self, name: &str) -> String {
        self.0
            .iter()
            .position(|(field, _)| field == name)
            .map_or_else(String::new, |at| self.0.swap_remove(at).1)
    }
}

/// The node address of a submit of an address form, as typed.
#[must_use]
pub fn node_entry(form: &FormData) -> NodeEntry {
    NodeEntry::typed(Texts::of(form).take(NODE_ADDRESS))
}

/// `true` when the submit carries the tick "I have written down all 16
/// groups".
#[must_use]
pub fn written_down(form: &FormData) -> bool {
    Texts::of(form).take(WRITTEN_DOWN) == TICKED
}

/// `true` when the submit carries the tick of the question about a node that does
/// not have the account.
#[must_use]
pub fn understood(form: &FormData) -> bool {
    Texts::of(form).take(UNDERSTOOD) == TICKED
}

/// What the person typed and chose on the names form, or `None` when the submit
/// carried no choice of the form.
#[must_use]
pub fn names_entry(form: &FormData) -> Option<NamesEntry> {
    let mut texts = Texts::of(form);
    let findable = findable_of(&texts.take(FINDABLE))?;
    Some(NamesEntry {
        display_name: DisplayName::typed(texts.take(DISPLAY_NAME)),
        username: UsernameText::typed(texts.take(USERNAME)),
        findable,
    })
}
