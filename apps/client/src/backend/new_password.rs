// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of a new password, asked of the account library before a typed
//! password is handed on.
//!
//! The library makes the check that it makes when a password is set, and
//! nothing else: no file is read, no key is derived and no copy stays. The two
//! backends give the same answer, because it depends on the text alone.

use pigeon_sdk::NewPassword;

use super::chat::SdkChatBackend;
use super::mapping;
use super::sdk_first_run::SdkFirstRunBackend;
use crate::port::password::{BrokenRule, PasswordRules};
use crate::secret::SecretText;

/// The rule that `new` breaks. The form the library checked is wiped here.
fn broken_rule(new: &SecretText) -> Option<BrokenRule> {
    let refused = NewPassword::new(new.as_str()).err()?;
    mapping::broken_rule(&refused)
}

impl PasswordRules for SdkFirstRunBackend {
    fn broken_rule(&self, new: &SecretText) -> Option<BrokenRule> {
        broken_rule(new)
    }
}

impl PasswordRules for SdkChatBackend {
    fn broken_rule(&self, new: &SecretText) -> Option<BrokenRule> {
        broken_rule(new)
    }
}

#[cfg(test)]
mod tests {
    use super::broken_rule;
    use crate::port::password::BrokenRule;
    use crate::secret::SecretText;

    /// The answer for the typed text `new`.
    fn asked(new: &str) -> Option<BrokenRule> {
        broken_rule(&SecretText::from_field(new.to_owned()))
    }

    #[test]
    fn the_rules_are_those_of_the_account_library() {
        // The shortest password the library takes, and one character less.
        assert_eq!(asked("fifteen letters"), None);
        assert_eq!(asked("fourteen chars"), Some(BrokenRule::TooShort));
        assert_eq!(asked(""), Some(BrokenRule::TooShort));
        assert_eq!(asked(&"a".repeat(100_000)), Some(BrokenRule::Refused));
        // A space at an end breaks no rule: the client tells of it by itself.
        assert_eq!(asked(" a long password "), None);
    }

    #[test]
    fn a_character_that_no_password_holds_is_named_by_its_place() {
        let rule = asked("a new one with \u{e000} in it");
        let Some(BrokenRule::Character(place)) = rule else {
            panic!("no place in {rule:?}");
        };
        assert_eq!(place.get(), 16);
        // The place does not reach a log.
        assert!(!format!("{rule:?}").contains("16"), "{rule:?}");
    }
}
