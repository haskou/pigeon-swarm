// SPDX-License-Identifier: AGPL-3.0-only
//! Protect this device: the password of the new profile.
//!
//! The password itself never comes here. The submit handler reads the two
//! fields into wiping types, judges them, and hands this model the verdict.
//! The model answers with the effect that sends the password to the backend,
//! or with a notice; either way the two fields are replaced by empty ones.

use super::{Effect, Next, NodeStep, Refusal, SeedGate, Session, Stage, Step};
use crate::port::first_run::{LowerTierChoice, ProtectRefusal};
use crate::secret::PasswordVerdict;

/// The protect step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protect {
    /// The person types the password.
    Editing(ProtectForm),
    /// The backend checks that a profile can be made under the password.
    Checking,
}

impl Protect {
    /// The step as the person first sees it.
    pub(super) const fn editing() -> Self {
        Self::Editing(ProtectForm::clean())
    }
}

/// What the protect screen shows while the person types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectForm {
    /// What the last submit gave, when it did not go on.
    pub notice: Option<ProtectNotice>,
    /// Which of the two fields show their text.
    pub reveal: Reveal,
    /// The question "Use password only?" is open over the screen.
    pub dialog: bool,
}

impl ProtectForm {
    /// The form with no notice, both fields masked and no dialog.
    const fn clean() -> Self {
        Self {
            notice: None,
            reveal: Reveal::masked(),
            dialog: false,
        }
    }

    /// The form that shows `notice`: new fields, so both are masked.
    const fn with_notice(notice: ProtectNotice) -> Self {
        Self {
            notice: Some(notice),
            reveal: Reveal::masked(),
            dialog: false,
        }
    }

    /// `true` when the screen offers the lower level of protection: the key
    /// store could not answer.
    #[must_use]
    pub const fn offers_lower_tier(self) -> bool {
        match self.notice {
            Some(ProtectNotice::Refused(refusal)) => offers_lower_tier(refusal),
            Some(ProtectNotice::Mismatch | ProtectNotice::EdgeSpace) | None => false,
        }
    }
}

/// `true` for the refusal that offers the lower level of protection: a key
/// store that cannot answer now. No other refusal lowers anything.
const fn offers_lower_tier(refusal: ProtectRefusal) -> bool {
    match refusal {
        ProtectRefusal::KeyStoreTemporary => true,
        ProtectRefusal::ProfileExists
        | ProtectRefusal::ProfileOpenElsewhere
        | ProtectRefusal::TargetRefused
        | ProtectRefusal::KeyStoreLost
        | ProtectRefusal::PasswordRefused
        | ProtectRefusal::Unclassified => false,
    }
}

/// Which of the two password fields show their text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reveal {
    /// The password field shows its text.
    pub password: bool,
    /// The repeat field shows its text.
    pub repeat: bool,
}

impl Reveal {
    /// Both fields masked: the state of every new form.
    const fn masked() -> Self {
        Self {
            password: false,
            repeat: false,
        }
    }

    /// This state with `field` switched.
    const fn toggled(self, field: RevealField) -> Self {
        match field {
            RevealField::Password => Self {
                password: !self.password,
                repeat: self.repeat,
            },
            RevealField::Repeat => Self {
                password: self.password,
                repeat: !self.repeat,
            },
        }
    }
}

/// One of the two password fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevealField {
    /// The password.
    Password,
    /// The password typed again.
    Repeat,
}

/// What the protect screen tells the person after a submit that did not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectNotice {
    /// The two fields were different.
    Mismatch,
    /// The password starts or ends with a space. Shown once; the next
    /// password with such a space is taken as typed.
    EdgeSpace,
    /// The backend refused.
    Refused(ProtectRefusal),
}

/// What can happen on the protect step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectEvent {
    /// "Back".
    BackPressed,
    /// "Show" or "Hide" of one field.
    RevealToggled(RevealField),
    /// "Continue": the two fields were read and judged.
    Submitted(PasswordVerdict),
    /// The backend checked the password.
    PasswordSet(Result<(), ProtectRefusal>),
    /// "Use password only instead".
    LowerTierAsked,
    /// "Use password only", in the question.
    LowerTierConfirmed,
    /// "Cancel", the close button or the backdrop of the question.
    LowerTierCancelled,
}

impl ProtectEvent {
    /// `true` for the submit of the password form.
    pub(super) const fn submits_the_form(self) -> bool {
        match self {
            Self::Submitted(_) => true,
            Self::BackPressed
            | Self::RevealToggled(_)
            | Self::PasswordSet(_)
            | Self::LowerTierAsked
            | Self::LowerTierConfirmed
            | Self::LowerTierCancelled => false,
        }
    }
}

/// The protect events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: ProtectEvent) -> Step {
    match stage {
        Stage::Protect(Protect::Editing(form)) => on_editing(*form, session, event),
        Stage::Protect(Protect::Checking) => on_checking(session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount
        | Stage::Node(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

/// To the form `form`, with the session as it is.
fn editing(form: ProtectForm, session: &Session) -> Next {
    Next::to(Stage::Protect(Protect::Editing(form)), session)
}

fn on_editing(form: ProtectForm, session: &Session, event: ProtectEvent) -> Step {
    match event {
        ProtectEvent::BackPressed => Ok(Next::to(
            Stage::Node(NodeStep::for_session(session)),
            session,
        )),
        ProtectEvent::RevealToggled(field) => Ok(editing(
            ProtectForm {
                reveal: form.reveal.toggled(field),
                ..form
            },
            session,
        )),
        ProtectEvent::Submitted(verdict) => Ok(on_submitted(verdict, session)),
        ProtectEvent::PasswordSet(_) => Err(Refusal::Unexpected),
        ProtectEvent::LowerTierAsked => on_lower_tier(form, session, true),
        ProtectEvent::LowerTierCancelled => on_lower_tier(form, session, false),
        ProtectEvent::LowerTierConfirmed => on_lower_tier_confirmed(form, session),
    }
}

/// The submit of the two fields. The form is new afterwards in every case.
fn on_submitted(verdict: PasswordVerdict, session: &Session) -> Next {
    let send = Effect::SetPassword(session.lower_tier());
    let checking = Next::to(Stage::Protect(Protect::Checking), session).then(send);
    match verdict {
        PasswordVerdict::Ready => checking,
        PasswordVerdict::Mismatch => {
            editing(ProtectForm::with_notice(ProtectNotice::Mismatch), session)
        }
        PasswordVerdict::EdgeSpace if session.edge_space_warned() => checking,
        PasswordVerdict::EdgeSpace => {
            let mut warned = session.clone();
            warned.edge_space_warned = true;
            editing(ProtectForm::with_notice(ProtectNotice::EdgeSpace), &warned)
        }
    }
}

/// Opens or closes the question "Use password only?". It exists only while
/// the screen says that the key store cannot answer.
fn on_lower_tier(form: ProtectForm, session: &Session, open: bool) -> Step {
    if !form.offers_lower_tier() || form.dialog == open {
        return Err(Refusal::Unexpected);
    }
    Ok(editing(
        ProtectForm {
            dialog: open,
            ..form
        },
        session,
    ))
}

/// The person confirmed the lower level. Only this sets it.
fn on_lower_tier_confirmed(form: ProtectForm, session: &Session) -> Step {
    if !form.offers_lower_tier() || !form.dialog {
        return Err(Refusal::Unexpected);
    }
    let mut chosen = session.clone();
    chosen.lower_tier = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    Ok(editing(
        ProtectForm {
            dialog: false,
            ..form
        },
        &chosen,
    ))
}

fn on_checking(session: &Session, event: ProtectEvent) -> Step {
    match event {
        ProtectEvent::PasswordSet(Ok(())) => {
            Ok(Next::to(Stage::SeedGate(SeedGate::idle()), session))
        }
        ProtectEvent::PasswordSet(Err(refusal)) => Ok(editing(
            ProtectForm::with_notice(ProtectNotice::Refused(refusal)),
            session,
        )),
        ProtectEvent::BackPressed
        | ProtectEvent::RevealToggled(_)
        | ProtectEvent::Submitted(_)
        | ProtectEvent::LowerTierAsked
        | ProtectEvent::LowerTierConfirmed
        | ProtectEvent::LowerTierCancelled => Err(Refusal::Busy),
    }
}
