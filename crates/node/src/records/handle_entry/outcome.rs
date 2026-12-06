// SPDX-License-Identifier: AGPL-3.0-only
//! How a refusal of the store or of the verifier reads on the wire: the one place
//! that turns a [`HandleEntryError`] or an [`AdmissionRefusal`] into the typed
//! outcome a publisher gets (spec 3.6.4, "Typed outcomes").

use pigeon_crypto::identity_records::handle_entry::HandleEntryError;

use super::{HandlePublishOutcome, HandleRefusedStep};
use crate::records::identity_doc::AdmissionRefusal;

/// The outcome of a record that failed a check of the refusal order.
pub(super) const fn refused(error: HandleEntryError) -> HandlePublishOutcome {
    HandlePublishOutcome::Refused(match error {
        HandleEntryError::Encoding(_) => HandleRefusedStep::Encoding,
        HandleEntryError::Name(_) => HandleRefusedStep::Name,
        HandleEntryError::WrongNetwork => HandleRefusedStep::Network,
        HandleEntryError::PublishedInFuture | HandleEntryError::Expired => HandleRefusedStep::Time,
        HandleEntryError::InvalidKey => HandleRefusedStep::Keys,
        HandleEntryError::WrongAccount => HandleRefusedStep::Account,
        HandleEntryError::WrongIndexKey => HandleRefusedStep::IndexKey,
        // `NotNewer`, `SupersedesOtherKey` and `Internal` come only from a signer, never
        // from a verifier; they read as the signature step.
        HandleEntryError::InvalidSignature
        | HandleEntryError::NotNewer { .. }
        | HandleEntryError::SupersedesOtherKey
        | HandleEntryError::Internal => HandleRefusedStep::Signature,
    })
}

/// The outcome of an account the node does not admit.
pub(super) const fn not_admitted(refusal: AdmissionRefusal) -> HandlePublishOutcome {
    match refusal {
        AdmissionRefusal::QuotaExceeded => HandlePublishOutcome::IdentityLimitReached,
        AdmissionRefusal::RegistrationClosed | AdmissionRefusal::NetworkNotListed => {
            HandlePublishOutcome::Refused(HandleRefusedStep::NotAdmitted)
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::handle::name::HandleNameError;
    use pigeon_proto::handle_entry::HandleEntryEncodingError;

    use super::*;

    #[test]
    fn every_check_of_the_refusal_order_reads_as_its_step() {
        let step = |error| refused(error);
        let refused_at = |step| HandlePublishOutcome::Refused(step);
        for (error, expected) in [
            (
                HandleEntryError::Encoding(HandleEntryEncodingError::Truncated),
                HandleRefusedStep::Encoding,
            ),
            (
                HandleEntryError::Name(HandleNameError::Reserved),
                HandleRefusedStep::Name,
            ),
            (HandleEntryError::WrongNetwork, HandleRefusedStep::Network),
            (HandleEntryError::PublishedInFuture, HandleRefusedStep::Time),
            (HandleEntryError::Expired, HandleRefusedStep::Time),
            (HandleEntryError::InvalidKey, HandleRefusedStep::Keys),
            (HandleEntryError::WrongAccount, HandleRefusedStep::Account),
            (HandleEntryError::WrongIndexKey, HandleRefusedStep::IndexKey),
            (
                HandleEntryError::InvalidSignature,
                HandleRefusedStep::Signature,
            ),
        ] {
            assert_eq!(step(error), refused_at(expected), "{error:?}");
        }
    }

    #[test]
    fn an_account_the_node_does_not_admit_reads_by_the_reason() {
        assert_eq!(
            not_admitted(AdmissionRefusal::QuotaExceeded),
            HandlePublishOutcome::IdentityLimitReached
        );
        for refusal in [
            AdmissionRefusal::RegistrationClosed,
            AdmissionRefusal::NetworkNotListed,
        ] {
            assert_eq!(
                not_admitted(refusal),
                HandlePublishOutcome::Refused(HandleRefusedStep::NotAdmitted)
            );
        }
    }
}
