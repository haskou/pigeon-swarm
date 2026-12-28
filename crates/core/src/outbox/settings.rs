// SPDX-License-Identifier: AGPL-3.0-only
//! The validated settings of the outbox: every value, its default and its
//! allowed range in one place. [`OutboxSettings::new`] checks every range and
//! every relation between values, so no caller holds a setting that was not
//! checked; [`OutboxSettings::default`] gives the defaults. No other constant
//! of the outbox exists in the code.

use std::time::Duration;

use pigeon_crypto::prekeys::RETIRED_STATIC_PREKEY_GRACE;

use super::{MAX_QUEUED_VALUE_BYTES, timing::MIN_ATTEMPT_DELAY};

const MIB: u64 = 1024 * 1024;

/// The longest age limit and terminal retention a setting may have. A text is sealed again only
/// while it is younger than its age limit, and the receiving device keeps the private prekeys of
/// a bundle for [`RETIRED_STATIC_PREKEY_GRACE`] after they left the pool, so a new seal of the
/// first message still opens through any custodian only while this bound stays inside the grace.
pub const LONGEST_AGE: Duration = Duration::from_hours(30 * 24);

const _: () = assert!(LONGEST_AGE.as_secs() <= RETIRED_STATIC_PREKEY_GRACE.as_secs());

/// The longest wait before an unacknowledged text is sealed again (ADR 0021 section 2.6.2): the
/// upper bound of the re-seal wait setting, and so of the time a re-sealed copy of a text can
/// trail the first one.
pub const LONGEST_RESEAL_WAIT: Duration = Duration::from_hours(7 * 24);

/// One value that [`OutboxSettings::new`] checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxValue {
    /// The wait before the second attempt.
    FirstDelay,
    /// The integer by which the wait grows.
    Factor,
    /// The longest wait between two attempts.
    MaxDelay,
    /// The share of a wait that jitter may take away, in percent.
    JitterPercent,
    /// Queued copies per peer device address.
    PerDevice,
    /// Queued copies per account.
    PerAccount,
    /// Queued copies in total.
    Total,
    /// Queued bytes in total.
    Bytes,
    /// Terminal records in total.
    TerminalTotal,
    /// How long a terminal record is kept.
    TerminalRetention,
    /// The longest age of a queued copy.
    MaxAge,
    /// Message copies awaiting their acknowledgement per account.
    AwaitingPerAccount,
    /// Message copies awaiting their acknowledgement in total.
    AwaitingTotal,
    /// How long a copy a node took waits for its acknowledgement before it is
    /// sealed again.
    ResealWait,
    /// How long a received message waits at the node for the list of its sender.
    ListHold,
}

/// Which cap refuses a new queued copy or a new unsent text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    /// Copies queued for one peer device address.
    Device,
    /// Queued copies, pending texts and unsent texts of one account.
    Account,
    /// Queued copies, pending texts and unsent texts in total.
    Total,
    /// Stored bytes of the queued copies, pending texts and unsent texts in total.
    Bytes,
    /// Message copies awaiting their acknowledgement for one account.
    AwaitingAccount,
    /// Message copies awaiting their acknowledgement in total.
    AwaitingTotal,
    /// Copies queued in total, at or above the share an acknowledgement copy
    /// may take ([`OutboxSettings::acknowledgement_share`]).
    AcknowledgementShare,
}

/// A relation between two values that a set of settings breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxRelation {
    /// The per-device cap is above the per-account cap.
    PerDeviceAbovePerAccount,
    /// Twice the per-account cap is above the total cap: one account could
    /// hold more than half of the outbox.
    PerAccountAboveHalfTotal,
    /// The first delay is above the longest delay.
    FirstDelayAboveMaxDelay,
    /// The awaiting cap per account is below the queued cap per account: an
    /// account could queue copies its awaiting room cannot take.
    AwaitingPerAccountBelowPerAccount,
    /// Twice the awaiting cap per account is above the awaiting total: one
    /// account could hold more than half of the awaiting room.
    AwaitingPerAccountAboveHalfTotal,
}

/// Why a set of settings is refused. No variant carries a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OutboxSettingsError {
    /// A value is outside its allowed range.
    #[error("an outbox setting is outside its allowed range")]
    OutOfRange(OutboxValue),
    /// Two values break the relation the outbox needs between them.
    #[error("two outbox settings break the relation between them")]
    Relation(OutboxRelation),
}

/// The raw values of the outbox, before [`OutboxSettings::new`] checks them.
/// `Default` holds the defaults of the product.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxValues {
    /// The wait before the second attempt on one address. Default 30 s,
    /// allowed 5 s to 10 min.
    pub first_delay: Duration,
    /// The integer factor of the wait. Default 2, allowed 2 to 4.
    pub factor: u32,
    /// The longest wait between two attempts. Default 16 min, allowed the first
    /// delay to 1 h.
    pub max_delay: Duration,
    /// The share of a wait that jitter may take away, in percent. Default 50,
    /// allowed 10 to 50.
    pub jitter_percent: u8,
    /// Queued copies per peer device address. Default 256, allowed 16 to 1024.
    pub per_device: u32,
    /// Queued copies, pending texts and unsent texts per account. Default 512, allowed the
    /// per-device cap to half the total, at most 4096, so that the open of a full profile stays
    /// within the whole-open threshold (ADR 0028 section 2.10).
    pub per_account: u32,
    /// Queued copies, pending texts and unsent texts in total. Default 4096, allowed twice the
    /// per-account cap to 8192 (the same reason).
    pub total: u32,
    /// Queued bytes in total, counted as stored value lengths of the queued copies, the pending
    /// texts and the unsent texts. Default 32 MiB, allowed sixteen of the largest stored copies
    /// (`16 x MAX_QUEUED_VALUE_BYTES`) to 32 MiB, so the open of a full profile
    /// stays within the whole-open threshold (ADR 0028 section 2.10).
    pub bytes: u64,
    /// Terminal records in total. Default 4096, allowed 256 to 4096 (the same reason).
    pub terminal_total: u32,
    /// How long a terminal record is kept. Default 7 days, allowed 1 h to 30
    /// days.
    pub terminal_retention: Duration,
    /// The longest age of a queued copy. Default 7 days, allowed 1 h to 30
    /// days.
    pub max_age: Duration,
    /// Message copies awaiting their acknowledgement per account. Default
    /// 4096, allowed the queued cap per account to half the awaiting total.
    pub awaiting_per_account: u32,
    /// Message copies awaiting their acknowledgement in total. Default 16384,
    /// allowed twice the awaiting cap per account to 16384 (the default), so that the open of a
    /// full profile stays within the whole-open threshold (ADR 0028 section 2.10).
    pub awaiting_total: u32,
    /// How long a copy a node took waits for its acknowledgement before it is
    /// sealed again (and, after that, before it fails). Default 72 hours,
    /// allowed 1 hour to 7 days.
    pub reseal_wait: Duration,
    /// How long a received message of a contact waits at the node while no node answers the fetch of
    /// the list of its sender. Default 10 min, allowed 2 to 30 min: a try takes up to 30 s and the
    /// next one starts up to 30 s after it failed, so less may allow no second try, and more keeps
    /// the mail behind a full page of held messages back too long (ADR 0002 section 2.10, R7).
    pub list_hold: Duration,
}

impl Default for OutboxValues {
    fn default() -> Self {
        Self {
            first_delay: Duration::from_secs(30),
            factor: 2,
            max_delay: Duration::from_mins(16),
            jitter_percent: 50,
            per_device: 256,
            per_account: 512,
            total: 4096,
            bytes: 32 * MIB,
            terminal_total: 4096,
            terminal_retention: Duration::from_hours(7 * 24),
            max_age: Duration::from_hours(7 * 24),
            awaiting_per_account: 4096,
            awaiting_total: 16_384,
            reseal_wait: Duration::from_hours(72),
            list_hold: Duration::from_mins(10),
        }
    }
}

/// The outbox settings, each value inside its range and every relation held.
/// Built only by [`OutboxSettings::new`] or [`OutboxSettings::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutboxSettings {
    values: OutboxValues,
}

impl OutboxSettings {
    /// The settings of `values`.
    ///
    /// The ranges are checked first, in the order of the fields, then the
    /// relations.
    ///
    /// # Errors
    /// [`OutboxSettingsError::OutOfRange`] for the first value outside its
    /// range; [`OutboxSettingsError::Relation`] for two values that break a
    /// relation.
    pub fn new(values: OutboxValues) -> Result<Self, OutboxSettingsError> {
        check_ranges(&values)?;
        check_relations(&values)?;
        Ok(Self { values })
    }

    /// The wait before the second attempt.
    #[must_use]
    pub const fn first_delay(&self) -> Duration {
        self.values.first_delay
    }

    /// The integer factor of the wait.
    #[must_use]
    pub const fn factor(&self) -> u32 {
        self.values.factor
    }

    /// The longest wait between two attempts.
    #[must_use]
    pub const fn max_delay(&self) -> Duration {
        self.values.max_delay
    }

    /// The share of a wait that jitter may take away, in percent.
    #[must_use]
    pub const fn jitter_percent(&self) -> u8 {
        self.values.jitter_percent
    }

    /// The most queued copies of one peer device address.
    #[must_use]
    pub const fn per_device(&self) -> u32 {
        self.values.per_device
    }

    /// The most queued copies, pending texts and unsent texts of one account.
    #[must_use]
    pub const fn per_account(&self) -> u32 {
        self.values.per_account
    }

    /// The most queued copies, pending texts and unsent texts in total.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.values.total
    }

    /// The queued total below which an acknowledgement copy may still be
    /// queued: half the total cap, rounded down. A remote party decides when
    /// acknowledgements are due, so they never take the other half, which
    /// stays for the user's own sends (ADR 0021 section 2.6.2).
    #[must_use]
    pub const fn acknowledgement_share(&self) -> u32 {
        self.values.total / 2
    }

    /// The most bytes of queued copies, pending texts and unsent texts in total, as stored value
    /// lengths.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.values.bytes
    }

    /// The most unsent texts of one account: half the per-account cap, rounded down. An unsent
    /// text has no age limit, so unsent texts never take the half that the copies on their way
    /// need, which end within the age limit (ADR 0021 section 2.6.2, "Unsent").
    #[must_use]
    pub const fn unsent_per_account(&self) -> u32 {
        self.values.per_account / 2
    }

    /// The most unsent texts in total: half the total cap, rounded down, for the reason of
    /// [`OutboxSettings::unsent_per_account`].
    #[must_use]
    pub const fn unsent_total(&self) -> u32 {
        self.values.total / 2
    }

    /// The most stored bytes of all unsent texts: half the byte cap, rounded down, for the reason
    /// of [`OutboxSettings::unsent_per_account`].
    #[must_use]
    pub const fn unsent_bytes(&self) -> u64 {
        self.values.bytes / 2
    }

    /// The most terminal records in total.
    #[must_use]
    pub const fn terminal_total(&self) -> u32 {
        self.values.terminal_total
    }

    /// How long a terminal record is kept.
    #[must_use]
    pub const fn terminal_retention(&self) -> Duration {
        self.values.terminal_retention
    }

    /// The longest age of a queued copy.
    #[must_use]
    pub const fn max_age(&self) -> Duration {
        self.values.max_age
    }

    /// The most message copies of one account awaiting their acknowledgement.
    #[must_use]
    pub const fn awaiting_per_account(&self) -> u32 {
        self.values.awaiting_per_account
    }

    /// The most message copies awaiting their acknowledgement in total.
    #[must_use]
    pub const fn awaiting_total(&self) -> u32 {
        self.values.awaiting_total
    }

    /// How long a copy a node took waits for its acknowledgement before it is
    /// sealed again, and then before it fails.
    #[must_use]
    pub const fn reseal_wait(&self) -> Duration {
        self.values.reseal_wait
    }

    /// How long a received message of a contact waits at the node for the list
    /// of its sender, from the first fetch that no node answered.
    #[must_use]
    pub const fn list_hold(&self) -> Duration {
        self.values.list_hold
    }
}

/// An inclusive range of one value, with the reason it is that range in the
/// docs of [`OutboxValues`].
struct Bounds<T> {
    min: T,
    max: T,
}

impl<T: PartialOrd> Bounds<T> {
    fn check(&self, value: &T, which: OutboxValue) -> Result<(), OutboxSettingsError> {
        if self.min <= *value && *value <= self.max {
            Ok(())
        } else {
            Err(OutboxSettingsError::OutOfRange(which))
        }
    }
}

fn check_ranges(values: &OutboxValues) -> Result<(), OutboxSettingsError> {
    Bounds {
        min: MIN_ATTEMPT_DELAY,
        max: Duration::from_mins(10),
    }
    .check(&values.first_delay, OutboxValue::FirstDelay)?;
    Bounds { min: 2, max: 4 }.check(&values.factor, OutboxValue::Factor)?;
    Bounds {
        min: MIN_ATTEMPT_DELAY,
        max: Duration::from_hours(1),
    }
    .check(&values.max_delay, OutboxValue::MaxDelay)?;
    Bounds { min: 10, max: 50 }.check(&values.jitter_percent, OutboxValue::JitterPercent)?;
    Bounds { min: 16, max: 1024 }.check(&values.per_device, OutboxValue::PerDevice)?;
    Bounds { min: 16, max: 4096 }.check(&values.per_account, OutboxValue::PerAccount)?;
    Bounds { min: 32, max: 8192 }.check(&values.total, OutboxValue::Total)?;
    Bounds {
        min: 16 * MAX_QUEUED_VALUE_BYTES as u64,
        max: 32 * MIB,
    }
    .check(&values.bytes, OutboxValue::Bytes)?;
    Bounds {
        min: 256,
        max: 4096,
    }
    .check(&values.terminal_total, OutboxValue::TerminalTotal)?;
    let day_range = Bounds {
        min: Duration::from_hours(1),
        max: LONGEST_AGE,
    };
    day_range.check(&values.terminal_retention, OutboxValue::TerminalRetention)?;
    day_range.check(&values.max_age, OutboxValue::MaxAge)?;
    // The relations below bound the awaiting cap per account from both sides;
    // the range here is the widest those relations allow.
    Bounds { min: 16, max: 8192 }.check(
        &values.awaiting_per_account,
        OutboxValue::AwaitingPerAccount,
    )?;
    Bounds {
        min: 32,
        max: 16_384,
    }
    .check(&values.awaiting_total, OutboxValue::AwaitingTotal)?;
    Bounds {
        min: Duration::from_hours(1),
        max: LONGEST_RESEAL_WAIT,
    }
    .check(&values.reseal_wait, OutboxValue::ResealWait)?;
    Bounds {
        min: Duration::from_mins(2),
        max: Duration::from_mins(30),
    }
    .check(&values.list_hold, OutboxValue::ListHold)
}

fn check_relations(values: &OutboxValues) -> Result<(), OutboxSettingsError> {
    let broken = if values.per_device > values.per_account {
        Some(OutboxRelation::PerDeviceAbovePerAccount)
    } else if u64::from(values.per_account) * 2 > u64::from(values.total) {
        Some(OutboxRelation::PerAccountAboveHalfTotal)
    } else if values.first_delay > values.max_delay {
        Some(OutboxRelation::FirstDelayAboveMaxDelay)
    } else if values.awaiting_per_account < values.per_account {
        Some(OutboxRelation::AwaitingPerAccountBelowPerAccount)
    } else if u64::from(values.awaiting_per_account) * 2 > u64::from(values.awaiting_total) {
        Some(OutboxRelation::AwaitingPerAccountAboveHalfTotal)
    } else {
        None
    };
    broken.map_or(Ok(()), |relation| {
        Err(OutboxSettingsError::Relation(relation))
    })
}

#[cfg(test)]
mod tests;
