// SPDX-License-Identifier: AGPL-3.0-only
//! The signing-domain version of a stored record and the ratchet over it
//! (ADR 0012 AG6, ADR 0014 section 2.9).

/// The version of a record's signing domain (`pigeon.device-list.v2` is
/// format 2, the `format` field of the record). Stored with each floor; only
/// goes up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordFormat(u8);

impl RecordFormat {
    /// The only format that exists today: the `.v2` signing domains
    /// (`pigeon_proto::identity_records::RECORD_FORMAT`).
    pub const V2: Self = Self(2);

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

    /// The format of a received `DeviceList`, `IdentityDoc` or `Profile`.
    ///
    /// Always [`RecordFormat::V2`]: `pigeon-proto` decodes the one format
    /// `RECORD_FORMAT` and refuses a record of any other before its
    /// signatures (spec §3.10.1), so a record that reaches the store is of
    /// that format. A later format is a new domain version with its own
    /// decoder (ADR 0012 PQ-3); the ratchet below is already the rule it needs.
    #[must_use]
    pub const fn of_received_record() -> Self {
        Self::V2
    }

    /// The ratchet: the format the row holds after a record of `received`
    /// format was taken, or `None` if that format is refused because the row
    /// already holds a higher one (a `.v2` list after a valid `.v3`).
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
        assert_eq!(RecordFormat::new(2), Some(RecordFormat::V2));
    }

    /// Spec §3.10.3: only format 2 decodes, so a received list is format 2.
    #[test]
    fn a_received_list_has_the_one_format_the_decoder_reads() {
        let format = RecordFormat::of_received_record();
        assert_eq!(format, RecordFormat::V2);
        assert_eq!(
            u32::from(format.get()),
            pigeon_proto::identity_records::RECORD_FORMAT
        );
    }

    #[test]
    fn a_lower_format_than_the_stored_one_is_refused() {
        let v3 = RecordFormat::new(3).unwrap();
        assert_eq!(v3.ratchet(RecordFormat::V2), None);
    }

    #[test]
    fn an_equal_or_higher_format_is_taken_and_the_row_never_goes_down() {
        let v3 = RecordFormat::new(3).unwrap();
        assert_eq!(
            RecordFormat::V2.ratchet(RecordFormat::V2),
            Some(RecordFormat::V2)
        );
        assert_eq!(RecordFormat::V2.ratchet(v3), Some(v3));
        assert_eq!(v3.ratchet(v3), Some(v3));
    }
}
