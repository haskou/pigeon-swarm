// SPDX-License-Identifier: AGPL-3.0-only
//! The facts that make the node store refuse a database as corrupt: a stored
//! row that is not what the store wrote. A corrupt row is never read as zero or
//! as "no record", which would reset the quota or let a record in; the open or
//! the call stops with the fact, as [`StoreError::Corrupt`](super::StoreError).
//!
//! A fact names the kind of row and never its bytes.

/// One fact about a corrupt mailbox database. Public data only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Corruption {
    /// A blob row whose mailbox id is not 32 bytes.
    #[error("a blob with a mailbox id that is not 32 bytes")]
    BlobMailboxIdLength,
    /// The size of one blob row is negative.
    #[error("a negative blob size")]
    NegativeBlobSize,
    /// The blob sizes of one mailbox sum to a negative number.
    #[error("a negative blob size sum in one mailbox")]
    NegativeMailboxBlobSize,
    /// A count of the blobs of a mailbox that is negative.
    #[error("a negative blob count")]
    NegativeBlobCount,
    /// The blob sizes of all mailboxes sum past `u64::MAX`.
    #[error("a total blob size that overflows")]
    TotalBlobSizeOverflow,
    /// A confirm time (floor or eviction watermark, or an entry's time) that is
    /// not 8 bytes.
    #[error("a confirm time that is not 8 bytes")]
    ConfirmTimeLength,
    /// A confirmed-set entry whose mailbox id is not 32 bytes.
    #[error("a confirmed entry with a mailbox id that is not 32 bytes")]
    ConfirmedEntryMailboxIdLength,
    /// The entries of a confirmed set weigh more than `u64::MAX` bytes.
    #[error("a confirmed set size that overflows")]
    ConfirmedSetSizeOverflow,
    /// The blobs and the confirmed set of one mailbox weigh more than `u64::MAX`
    /// bytes together.
    #[error("a mailbox size that overflows")]
    MailboxSizeOverflow,
    /// Every mailbox together weighs more than `u64::MAX` bytes.
    #[error("a total size that overflows")]
    TotalSizeOverflow,
    /// A count of confirmed entries that is negative.
    #[error("a negative entry count")]
    NegativeEntryCount,
    /// A count of registered mailboxes that is negative.
    #[error("a negative mailbox count")]
    NegativeMailboxCount,
    /// A stored registration version that is not 8 bytes.
    #[error("a stored version is not 8 bytes")]
    VersionLength,
    /// A stored registration that does not parse in canonical form.
    #[error("a stored registration is not in canonical form")]
    RegistrationNotCanonical,
    /// A stored registration filed under a mailbox id that is not its own.
    #[error("a stored registration is filed under another mailbox id")]
    RegistrationMisfiled,
    /// A stored admission token hash that is not 32 bytes.
    #[error("a stored admission token hash is not 32 bytes")]
    TokenHashLength,
    /// A count of admission tokens that is negative.
    #[error("a negative admission token count")]
    NegativeTokenCount,
    /// A stored admission token expiry that is negative.
    #[error("a stored admission token expiry is negative")]
    NegativeTokenExpiry,
}

impl Corruption {
    /// A stored `SQLite` count or sum as unsigned, or `self` when it is negative:
    /// the one place where a negative number from the file is refused.
    pub(super) fn unsigned(self, stored: i64) -> Result<u64, Self> {
        u64::try_from(stored).map_err(|_| self)
    }

    /// A stored 8-byte big-endian number, or `self` when `bytes` are not exactly
    /// 8: the one decoder of the stored times and versions.
    pub(super) fn big_endian_u64(self, bytes: &[u8]) -> Result<u64, Self> {
        <[u8; 8]>::try_from(bytes)
            .map(u64::from_be_bytes)
            .map_err(|_| self)
    }
}

#[cfg(test)]
mod tests {
    use super::Corruption;

    #[test]
    fn a_negative_number_is_the_fact_and_zero_and_the_largest_pass() {
        for fact in [
            Corruption::NegativeMailboxCount,
            Corruption::NegativeBlobCount,
            Corruption::NegativeEntryCount,
        ] {
            assert_eq!(fact.unsigned(-1), Err(fact));
            assert_eq!(fact.unsigned(i64::MIN), Err(fact));
            assert_eq!(fact.unsigned(0), Ok(0));
            assert_eq!(fact.unsigned(i64::MAX), Ok(i64::MAX.unsigned_abs()));
        }
    }

    #[test]
    fn a_stored_number_is_decoded_big_endian_from_exactly_eight_bytes() {
        let fact = Corruption::VersionLength;
        assert_eq!(fact.big_endian_u64(&[0, 0, 0, 0, 0, 0, 1, 2]), Ok(258));
        assert_eq!(fact.big_endian_u64(&[0xff; 8]), Ok(u64::MAX));
        assert_eq!(fact.big_endian_u64(&[0; 7]), Err(fact));
        assert_eq!(fact.big_endian_u64(&[0; 9]), Err(fact));
        assert_eq!(fact.big_endian_u64(&[]), Err(fact));
    }
}
