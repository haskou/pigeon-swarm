// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the own devices, from the unlock until a lock.
//!
//! A change that waits for an answer is the first thing the person sees after
//! the password, over whatever stage the flow is at. A change that comes later
//! moves only the bar at the top of the window, and is read aloud there once.
//!
//! - A change goes away by a stored answer, or by a lock, whatever led to it:
//!   the next unlock shows what waits.
//! - One change is shown at a time: first one that removed this device, then
//!   one that may displace it, then the oldest.
//! - An answer is taken only [`ANSWER_WAIT`] after its buttons were drawn, and
//!   only with the number of that drawing ([`Notices::round`]).
//! - The guide opens after "not me" only once the answer is stored.
//! - A list that cannot be read is never an empty list, and it hides nothing.
//! - What is read aloud ([`Notices::says_change`], [`Notices::says_unread`]) comes
//!   back only after a press of the person: lists that come without one cannot
//!   make the window speak again and again.

use std::time::Duration;

use super::{Effect, Next, Refusal, Session, Stage, Step};
use crate::port::notices::{
    AnswerFault, NotRead, OwnAnswer, OwnChange, OwnChangeId, OwnChangeKind, OwnChanges, ThisDevice,
    Unread,
};

/// How long the answers of a change do nothing after they were drawn. The next
/// change takes the place of the one that was answered, and both answers are
/// final: without a wait the second press of a double click would answer a
/// change nobody read. It is longer than the usual double click of 500 ms. A
/// computer set to a slower double click can still pass it.
pub const ANSWER_WAIT: Duration = Duration::from_millis(700);

/// What the notices draw over the page and above it: whether, how many and which,
/// and nothing of a change. Two equal ones leave the page at one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverPage {
    /// Something covers the page.
    pub covered: bool,
    /// How many changes wait, as the bar says it.
    pub waiting: usize,
    /// What the bar says that could not be read.
    pub unread: Option<Unread>,
    /// The person asked for a new read, and it runs.
    pub reading: bool,
}

impl OverPage {
    /// Nothing is drawn there.
    pub const NOTHING: Self = Self {
        covered: false,
        waiting: 0,
        unread: None,
        reading: false,
    };
}

/// The notices of the open account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notices {
    /// The changes that wait for an answer, in the order they are shown.
    changes: Vec<OwnChange>,
    /// This device was removed from the account.
    removed: bool,
    /// The account is being locked, by the person or by a removal of this
    /// device: nothing here is shown or answered any more.
    ended: bool,
    /// What the last read could not read.
    unread: Option<Unread>,
    /// The person asked for a new read, and it runs.
    reading: bool,
    /// What covers the window.
    view: View,
    /// The number of the drawing of the answers.
    round: u64,
    /// Whether the window has a change to read aloud.
    news: News,
    /// What the window reads aloud of a read that failed.
    fault: Fault,
}

/// Whether a change came that the person has seen no notice after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum News {
    /// None came since a notice was drawn.
    Quiet,
    /// One came that no list held before.
    Came,
}

/// What the window reads aloud of a list, or of a state of this device, that
/// cannot be read: once for each press of the person that asks for the notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Nothing yet: the next read that fails is said.
    Free,
    /// This could not be read. It is said, unless a notice covers the window.
    Standing(Unread),
    /// It was said, and a later read worked: no other is said before a press.
    Used,
}

impl Fault {
    /// The fault after a read that left `unread`. While a notice covers the
    /// window nothing was said, so what stands there follows the last read.
    const fn after_a_read(self, unread: Option<Unread>, covered: bool) -> Self {
        match (self, unread) {
            (Self::Free, Some(unread)) => Self::Standing(unread),
            (Self::Standing(_), Some(unread)) if covered => Self::Standing(unread),
            (Self::Standing(_), None) if covered => Self::Free,
            (Self::Standing(_), None) => Self::Used,
            (Self::Used, _) | (Self::Free, None) | (Self::Standing(_), Some(_)) => self,
        }
    }
}

/// What covers the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// Nothing: the person left the notices, or there are none.
    Away,
    /// A change, with its answers.
    Change(Drawn),
    /// What to do when the recovery seed may be exposed.
    Guide(GuideFrom),
}

/// A change on screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    /// The change: an answer is for this one.
    pub change: OwnChange,
    /// What the notice says over the change.
    pub note: Option<ChangeNote>,
    /// Where its answers stand.
    pub phase: Phase,
}

/// What a notice says over its change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeNote {
    /// The answer was not stored.
    NotSaved,
    /// The list is not the one the person was reading.
    ListChanged,
}

/// Where the answers of a change stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// They were just drawn and do nothing yet.
    Waiting,
    /// They can be pressed.
    Ready,
    /// This answer is being stored.
    Saving(OwnAnswer),
    /// The change did not wait any more: the list is read again.
    Rereading,
}

/// What led to the guide, which says where it goes back to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuideFrom {
    /// The stored answer "not me".
    Answer,
    /// The link of the notice over this change.
    Change(OwnChange),
    /// The link of a screen with no notice over it.
    Screen,
}

/// What can happen to the notices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticesEvent {
    /// "View now" in the bar.
    ViewPressed,
    /// "Decide later" of the drawing `round`.
    LaterPressed {
        /// The number of the drawing that was pressed.
        round: u64,
    },
    /// An answer of the drawing `round`.
    AnswerPressed {
        /// The number of the drawing that was pressed.
        round: u64,
        /// The answer.
        answer: OwnAnswer,
    },
    /// The link to the guide about an exposed seed.
    GuidePressed,
    /// "Continue" or "Back" of the guide.
    GuideLeft,
    /// The wait of the drawing `round` is over.
    WaitOver {
        /// The number of the drawing.
        round: u64,
    },
    /// "Try again" after a list that could not be read.
    RetryPressed,
    /// The state of this device and the list were read.
    Listed(OwnChanges),
    /// The answer for a change was stored, or was not.
    Answered {
        /// The change.
        change: OwnChangeId,
        /// What came of it.
        result: Result<(), AnswerFault>,
    },
    /// The app began to lock: the account is being closed.
    LockStarted,
}

/// The place of a change among the ones that wait: one that hits this device
/// first, the worst of them before the other, then every other in the order of
/// the store.
fn rank(change: &OwnChange) -> (bool, Option<OwnChangeKind>) {
    let hit = change.worst().filter(|kind| kind.hits_this_device());
    (hit.is_none(), hit)
}

/// Whether `change` has the removal of this device as a part.
fn removes_this_device(change: &OwnChange) -> bool {
    change.worst() == Some(OwnChangeKind::ThisDeviceRemoved)
}

/// Whether `read` says that this device was removed: by its state, or, when
/// that cannot be read, by a change that waits.
fn says_removed(read: &OwnChanges) -> bool {
    match read.this_device {
        Ok(ThisDevice::Removed) => true,
        Ok(ThisDevice::InAccount) => false,
        Err(NotRead) => read
            .changes
            .as_ref()
            .is_ok_and(|changes| changes.iter().any(removes_this_device)),
    }
}

/// What of `read` the notices say as not read. The changes go first. The state
/// of a device that is known as `removed` cannot change any more, so a fault
/// there says nothing.
const fn unread_of(read: &OwnChanges, removed: bool) -> Option<Unread> {
    match (&read.this_device, &read.changes) {
        (_, Err(NotRead)) => Some(Unread::Notices),
        (Err(NotRead), Ok(_)) if !removed => Some(Unread::State),
        (Ok(_) | Err(NotRead), Ok(_)) => None,
    }
}

impl Notices {
    /// No notice: no account is open.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            changes: Vec::new(),
            removed: false,
            ended: false,
            unread: None,
            reading: false,
            view: View::Away,
            round: 0,
            news: News::Quiet,
            fault: Fault::Free,
        }
    }

    /// The notices while the account is being locked: none, and what is known of
    /// a removal of this device.
    fn at_a_lock(removed: bool) -> Self {
        Self {
            removed,
            ended: true,
            ..Self::none()
        }
    }

    /// The notices right after an unlock: the first change that waits is on
    /// screen. `removed` says that this device was removed from the account.
    pub(super) fn at_unlock(removed: bool, changes: Result<Vec<OwnChange>, NotRead>) -> Self {
        let mut opened = Self {
            removed,
            unread: changes.is_err().then_some(Unread::Notices),
            ..Self::none()
        };
        opened.hold(changes.unwrap_or_default());
        opened.show_next(None);
        opened
    }

    /// Whether this device was removed from the account.
    #[must_use]
    pub const fn removed(&self) -> bool {
        self.removed
    }

    /// Whether the account is being locked: nothing here is shown any more.
    #[must_use]
    pub const fn ended(&self) -> bool {
        self.ended
    }

    /// What covers the window.
    #[must_use]
    pub const fn view(&self) -> &View {
        &self.view
    }

    /// Whether something covers the window.
    #[must_use]
    pub const fn covers(&self) -> bool {
        match self.view {
            View::Away => false,
            View::Change(_) | View::Guide(_) => true,
        }
    }

    /// What is drawn over the page and above it.
    #[must_use]
    pub const fn over_page(&self) -> OverPage {
        OverPage {
            covered: self.covers(),
            waiting: self.waiting(),
            unread: self.unread,
            reading: self.reading,
        }
    }

    /// The number of the drawing of the answers. A press carries it.
    #[must_use]
    pub const fn round(&self) -> u64 {
        self.round
    }

    /// How many changes wait for an answer.
    #[must_use]
    pub const fn waiting(&self) -> usize {
        self.changes.len()
    }

    /// How many changes wait after `change`.
    #[must_use]
    pub fn after(&self, change: &OwnChange) -> usize {
        self.changes
            .iter()
            .filter(|other| other.id() != change.id())
            .count()
    }

    /// What the last read could not read.
    #[must_use]
    pub const fn unread(&self) -> Option<Unread> {
        self.unread
    }

    /// Whether the window says that a change waits. However many come, it says
    /// so once, until a notice is drawn: that one says how many wait after it.
    #[must_use]
    pub const fn says_change(&self) -> bool {
        matches!(self.news, News::Came) && self.waiting() > 0 && !self.covers() && !self.ended
    }

    /// What the window says that it cannot read. The screens of a removed device
    /// say it themselves.
    #[must_use]
    pub const fn says_unread(&self) -> Option<Unread> {
        match self.fault {
            Fault::Standing(unread) if !self.removed && !self.covers() && !self.ended => {
                Some(unread)
            }
            Fault::Free | Fault::Standing(_) | Fault::Used => None,
        }
    }

    /// Whether a new read the person asked for runs.
    #[must_use]
    pub const fn reading(&self) -> bool {
        self.reading
    }

    /// Keeps `changes`, in the order they are shown.
    fn hold(&mut self, mut changes: Vec<OwnChange>) {
        changes.sort_by_key(rank);
        self.changes = changes;
    }

    /// Draws `change` with `note`, and with answers that wait.
    fn show(&mut self, change: OwnChange, note: Option<ChangeNote>) {
        self.round = self.round.saturating_add(1);
        self.news = News::Quiet;
        self.view = View::Change(Drawn {
            change,
            note,
            phase: Phase::Waiting,
        });
    }

    /// Draws the first change that waits, or leaves the notices when none does.
    fn show_next(&mut self, note: Option<ChangeNote>) {
        match self.changes.first().cloned() {
            Some(change) => self.show(change, note),
            None => self.view = View::Away,
        }
    }

    /// Draws `change` again when it still waits as it was, and otherwise the
    /// first one that does, with the note that the list changed.
    fn show_again(&mut self, change: OwnChange) {
        if self.changes.contains(&change) {
            self.show(change, None);
        } else {
            self.show_next(Some(ChangeNote::ListChanged));
        }
    }

    /// The change on screen, when its answers are ready and were drawn as
    /// `round`.
    fn pressed(&self, round: u64) -> Result<&Drawn, Refusal> {
        let View::Change(drawn) = &self.view else {
            return Err(Refusal::Unexpected);
        };
        match drawn.phase {
            Phase::Ready if round == self.round => Ok(drawn),
            Phase::Ready | Phase::Waiting => Err(Refusal::Unexpected),
            Phase::Saving(_) | Phase::Rereading => Err(Refusal::Busy),
        }
    }

    /// The notices with the change on screen in `phase`.
    fn in_phase(&self, drawn: &Drawn, phase: Phase) -> Self {
        Self {
            view: View::Change(Drawn {
                phase,
                ..drawn.clone()
            }),
            ..self.clone()
        }
    }

    /// The notices after `event`, and what the driver must do.
    fn after_event(&self, event: NoticesEvent) -> Result<(Self, Effect), Refusal> {
        if self.ended {
            return self.after_the_end(&event);
        }
        let mut next = self.clone();
        let mut effect = Effect::None;
        match event {
            NoticesEvent::ViewPressed => {
                if self.covers() || self.changes.is_empty() {
                    return Err(Refusal::Unexpected);
                }
                next.fault = Fault::Free;
                next.show_next(None);
            }
            NoticesEvent::LaterPressed { round } => {
                self.pressed(round)?;
                next.view = View::Away;
            }
            NoticesEvent::AnswerPressed { round, answer } => {
                let drawn = self.pressed(round)?;
                next = self.in_phase(drawn, Phase::Saving(answer));
                effect = Effect::AnswerChange(drawn.change.id(), answer);
            }
            NoticesEvent::GuidePressed => next.view = View::Guide(self.guide_from()?),
            NoticesEvent::GuideLeft => match &self.view {
                View::Guide(GuideFrom::Answer) => next.show_next(None),
                View::Guide(GuideFrom::Change(change)) => next.show_again(change.clone()),
                View::Guide(GuideFrom::Screen) => next.view = View::Away,
                View::Away | View::Change(_) => return Err(Refusal::Unexpected),
            },
            NoticesEvent::WaitOver { round } => match &self.view {
                View::Change(drawn) if drawn.phase == Phase::Waiting && round == self.round => {
                    next = self.in_phase(drawn, Phase::Ready);
                }
                View::Away | View::Change(_) | View::Guide(_) => return Err(Refusal::Unexpected),
            },
            NoticesEvent::RetryPressed => {
                if self.reading {
                    return Err(Refusal::Busy);
                }
                if self.unread.is_none() {
                    return Err(Refusal::Unexpected);
                }
                next.reading = true;
                next.fault = Fault::Free;
                effect = Effect::ReadChanges;
            }
            NoticesEvent::Listed(read) => next.listed(read),
            NoticesEvent::Answered { change, result } => {
                effect = next.answered(change, result)?;
            }
            NoticesEvent::LockStarted => next = Self::at_a_lock(self.removed),
        }
        Ok((next, effect))
    }

    /// The notices after `event` while the account is being locked. Only that
    /// this device was removed is taken: the unlock screen says it.
    fn after_the_end(&self, event: &NoticesEvent) -> Result<(Self, Effect), Refusal> {
        match event {
            NoticesEvent::Listed(read) if !self.removed && says_removed(read) => {
                Ok((Self::at_a_lock(true), Effect::None))
            }
            NoticesEvent::Listed(_)
            | NoticesEvent::ViewPressed
            | NoticesEvent::LaterPressed { .. }
            | NoticesEvent::AnswerPressed { .. }
            | NoticesEvent::GuidePressed
            | NoticesEvent::GuideLeft
            | NoticesEvent::WaitOver { .. }
            | NoticesEvent::RetryPressed
            | NoticesEvent::Answered { .. }
            | NoticesEvent::LockStarted => Err(Refusal::Unexpected),
        }
    }

    /// Where the guide goes back to when its link is pressed now.
    fn guide_from(&self) -> Result<GuideFrom, Refusal> {
        match &self.view {
            View::Away => Ok(GuideFrom::Screen),
            View::Change(drawn) => match drawn.phase {
                Phase::Waiting | Phase::Ready => Ok(GuideFrom::Change(drawn.change.clone())),
                Phase::Saving(_) | Phase::Rereading => Err(Refusal::Busy),
            },
            View::Guide(_) => Err(Refusal::Unexpected),
        }
    }

    /// Takes a new read. The change on screen stays while it still waits with
    /// the same parts, and no change opens by itself: the bar says that it
    /// waits. The one exception is the person's own new read on a removed
    /// device, whose notices they have not seen yet.
    ///
    /// A read that finds the removal of this device leaves nothing on screen:
    /// the next unlock shows what waits.
    fn listed(&mut self, read: OwnChanges) {
        if !self.removed && says_removed(&read) {
            *self = Self::at_a_lock(true);
            return;
        }
        let asked = std::mem::take(&mut self.reading);
        self.unread = unread_of(&read, self.removed);
        self.fault = self.fault.after_a_read(self.unread, self.covers());
        let readable = match read.changes {
            Ok(changes) => {
                // The whole change is compared: one with other parts is new.
                if changes.iter().any(|one| !self.changes.contains(one)) {
                    self.news = News::Came;
                }
                self.hold(changes);
                true
            }
            Err(NotRead) => false,
        };
        match self.view.clone() {
            View::Away if asked && self.removed && readable => self.show_next(None),
            View::Change(drawn) => match drawn.phase {
                Phase::Waiting | Phase::Ready if !readable => {}
                Phase::Waiting | Phase::Ready if self.changes.contains(&drawn.change) => {}
                Phase::Waiting | Phase::Ready => self.show_next(Some(ChangeNote::ListChanged)),
                // The answer under way says what comes next.
                Phase::Saving(_) => {}
                Phase::Rereading if readable => self.show_next(Some(ChangeNote::ListChanged)),
                Phase::Rereading => self.view = View::Away,
            },
            View::Away | View::Guide(_) => {}
        }
    }

    /// Takes what came of the answer for `change`.
    fn answered(
        &mut self,
        change: OwnChangeId,
        result: Result<(), AnswerFault>,
    ) -> Result<Effect, Refusal> {
        let View::Change(drawn) = self.view.clone() else {
            return Err(Refusal::Unexpected);
        };
        let Phase::Saving(answer) = drawn.phase else {
            return Err(Refusal::Unexpected);
        };
        if drawn.change.id() != change {
            return Err(Refusal::Unexpected);
        }
        match (result, answer) {
            (Ok(()), OwnAnswer::NotMine) => {
                self.changes.retain(|other| other.id() != change);
                self.view = View::Guide(GuideFrom::Answer);
            }
            (Ok(()), OwnAnswer::Mine) => {
                self.changes.retain(|other| other.id() != change);
                self.show_next(None);
            }
            (Err(AnswerFault::NotSaved), OwnAnswer::Mine | OwnAnswer::NotMine) => {
                self.show(drawn.change, Some(ChangeNote::NotSaved));
            }
            (Err(AnswerFault::Gone), OwnAnswer::Mine | OwnAnswer::NotMine) => {
                *self = self.in_phase(&drawn, Phase::Rereading);
                return Ok(Effect::ReadChanges);
            }
        }
        Ok(Effect::None)
    }
}

/// The notice events. The stage stays as it is: the notices lie over it. A read
/// is taken only while an account is open, so one that ends after a lock or a
/// cancel leaves nothing behind.
pub(super) fn route(stage: &Stage, session: &Session, event: NoticesEvent) -> Step {
    if matches!(event, NoticesEvent::Listed(_)) && session.account_number.is_none() {
        return Err(Refusal::Unexpected);
    }
    let (notices, effect) = session.notices.after_event(event)?;
    let next = Session {
        notices,
        ..session.clone()
    };
    Ok(Next::to(stage.clone(), &next).then(effect))
}
