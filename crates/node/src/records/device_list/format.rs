// SPDX-License-Identifier: AGPL-3.0-only
//! The signing-domain version of a stored record and the ratchet over it
//! (ADR 0012 AG6, ADR 0014 section 2.9).

/// The version of a record's signing domain (`pigeon.device-list.v1` is
/// format 1). Stored with each floor; only goes up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordFormat(u8);

impl RecordFormat {
    /// The only format that exists today: the `.v1` signing domains.
    pub const V1: Self = Self(1);

    /// A format from its stored number; `None` for 0, which is no format.
    #[must_use]
    pub const fn new(number: u8) -> Option<Self> {
        if number == 0 {
            None
        } else {
            Some(Self(number))
        }
    }

    /// The stored number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The format of a received `DeviceList`.
    ///
    /// Always [`RecordFormat::V1`]: the record carries no format field, its
    /// format is the signing domain it verifies under, and `pigeon-proto`
    /// has the one domain `pigeon.device-list.v1`. The format ratchet (ADR 0012 PQ-3)
    /// replaces this with the decoder that tells a `.v2` list apart; the
    /// ratchet below is already the rule it needs.
    #[must_use]
    pub const fn of_received_device_list() -> Self {
        Self::V1
    }

    /// The ratchet: the format the row holds after a record of `received`
    /// format was taken, or `None` if that format is refused because the row
    /// already holds a higher one (a `.v1` list after a valid `.v2`).
    #[must_use]
    pub fn ratchet(self, received: Self) -> Option<Self> {
        (received >= self).then_some(received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_is_not_a_format() {
        assert_eq!(RecordFormat::new(0), None);
        assert_eq!(RecordFormat::new(1), Some(RecordFormat::V1));
    }

    #[test]
    fn a_lower_format_than_the_stored_one_is_refused() {
        let v2 = RecordFormat::new(2).unwrap();
        assert_eq!(v2.ratchet(RecordFormat::V1), None);
    }

    #[test]
    fn an_equal_or_higher_format_is_taken_and_the_row_never_goes_down() {
        let v2 = RecordFormat::new(2).unwrap();
        assert_eq!(
            RecordFormat::V1.ratchet(RecordFormat::V1),
            Some(RecordFormat::V1)
        );
        assert_eq!(RecordFormat::V1.ratchet(v2), Some(v2));
        assert_eq!(v2.ratchet(v2), Some(v2));
    }
}
