// SPDX-License-Identifier: AGPL-3.0-only
//! A typed secret on its way through the shell: from the submit of its form to
//! the one port call that takes it.
//!
//! The events and the effects of the shell model can be printed, copied and
//! compared, so no secret is in one. It travels beside the effect, in
//! [`Asked`], through the handler, the task and the driver, each of which moves
//! it on; no signal, no prop and no context holds one. The driver matches the
//! effect and the secret together: a pair that does not belong reaches no port.
//! Whoever drops the value wipes the text: the handler when the model refuses
//! the submit, and a lock when it stops the task before the call.
//!
//! The app of a removed device has a model and effects of its own, and the
//! password that confirms its deletion goes the same way.

use crate::model::shell::ShellEffect;
use crate::secret::{ChangeEntry, SecretText};

/// The secret beside an effect. It has no `Debug`, no `Clone` and no
/// `PartialEq`, on purpose.
pub enum ShellCarried {
    /// No secret.
    Nothing,
    /// The seed typed from the paper copy, for
    /// [`ShellEffect::CheckPaperCopy`].
    Seed(SecretText),
    /// The current and the new password, for [`ShellEffect::ChangePassword`].
    Passwords(ChangeEntry),
    /// The password that confirms the deletion of the account data, for
    /// [`RemovedEffect::DeleteProfile`](crate::model::removed::RemovedEffect::DeleteProfile).
    Deletion(SecretText),
}

/// What the driver performs, with the secret it needs.
pub struct Asked<Effect = ShellEffect> {
    /// The effect of the model.
    pub effect: Effect,
    /// The secret beside it.
    pub carried: ShellCarried,
}

impl<Effect> Asked<Effect> {
    /// Whether a secret is on its way.
    #[must_use]
    pub const fn carries(&self) -> bool {
        match self.carried {
            ShellCarried::Nothing => false,
            ShellCarried::Seed(_) | ShellCarried::Passwords(_) | ShellCarried::Deletion(_) => true,
        }
    }
}

/// An effect that needs no secret: every press, and what follows an answer.
impl<Effect> From<Effect> for Asked<Effect> {
    fn from(effect: Effect) -> Self {
        Self {
            effect,
            carried: ShellCarried::Nothing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Asked, ChangeEntry, ShellCarried};
    use crate::test_probes::implements;
    use std::fmt::{Debug, Display};

    #[test]
    fn a_secret_on_its_way_cannot_be_printed_copied_or_compared() {
        // The control: the check says yes for a type that has them.
        assert!(implements!(String: Clone));
        assert!(implements!(String: PartialEq));
        assert!(!implements!(ShellCarried: Debug));
        assert!(!implements!(ShellCarried: Display));
        assert!(!implements!(ShellCarried: Clone));
        assert!(!implements!(ShellCarried: PartialEq));
        assert!(!implements!(ChangeEntry: Debug));
        assert!(!implements!(ChangeEntry: Display));
        assert!(!implements!(ChangeEntry: Clone));
        assert!(!implements!(ChangeEntry: PartialEq));
        assert!(!implements!(Asked: Debug));
        assert!(!implements!(Asked: Display));
        assert!(!implements!(Asked: Clone));
        assert!(!implements!(Asked: PartialEq));
    }
}
