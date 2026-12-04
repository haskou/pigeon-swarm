// SPDX-License-Identifier: AGPL-3.0-only
//! The checks E1 to E7 of the existing device (ADR 0025 section 2.7) and the step E8 that ends
//! them: from the text of a code to a [`LinkingOffer`], the verified target the device may send its
//! account to after the user compared the check code.
//!
//! In this order, before anything is shown as ready to send: E1 parse the code; E2 dial its node
//! and check the peer id ([`connect_to_node`]); E3 fetch the bundle by the temporary id; E4 the
//! fingerprint of the 1 881 bytes equals the code's; E5 the key forms and the three signatures, and
//! the derived temporary id equals the code's; E6 the bundle is dated within `W` of this clock; E7
//! this device did not provision that temporary id lately.
//!
//! The check code comes from the bundle verified in E4 and E5, never from the code text (ADR 0025
//! section 9.3). The user says it equals the one the new device shows
//! ([`LinkingOffer::confirm_displayed_match`]) or types it ([`LinkingOffer::confirm_typed`]); only
//! a [`ConfirmedOffer`] can be sent, whichever way the text reached the device (spec section 3.2,
//! step 2; section 3.8.6, E8).

use pigeon_crypto::{
    clock::Clock,
    identity_records::linking_bundle::{
        bundle::LinkingBundle, target::VerifiedLinkingTarget, temporary::LINKING_NONCE_BYTES,
        temporary_id::LinkingTemporaryId, verified::VerifiedLinkingBundle,
    },
};
use pigeon_proto::mailbox_v1::ErrorCode;
use zeroize::Zeroizing;

use super::sent_accounts::SentAccounts;
use crate::identifiers::LinkingTemporaryId as SdkLinkingTemporaryId;
use crate::{
    error::TransportError,
    linking::{
        BUNDLE_CLOCK_WINDOW, DELIVERY_GRACE, INVITATION_LIFETIME, LinkingError, connect_to_node,
        wire::now_ms,
    },
    linking_code::{CheckCode, LinkingCode},
    port::{LinkingConnector, LinkingNode},
};

/// Checks E6 on the bundle's `created_at_ms` against this device's clock.
///
/// # Errors
///
/// [`LinkingError::BundleFromTheFuture`] when it is more than
/// [`BUNDLE_CLOCK_WINDOW`] ahead of `now_ms`; [`LinkingError::BundleTooOld`]
/// when it is older than the invitation, the grace and the window.
pub fn check_bundle_age(created_at_ms: u64, now_ms: u64) -> Result<(), LinkingError> {
    let window = millis(BUNDLE_CLOCK_WINDOW);
    if created_at_ms > now_ms.saturating_add(window) {
        return Err(LinkingError::BundleFromTheFuture);
    }
    let oldest = millis(INVITATION_LIFETIME) + millis(DELIVERY_GRACE) + window;
    if now_ms.saturating_sub(created_at_ms) > oldest {
        return Err(LinkingError::BundleTooOld);
    }
    Ok(())
}

/// A duration in whole milliseconds, saturating.
fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// A code that passed E1 to E7, waiting for the user's comparison of the check
/// code (E8). It holds the connection of E2, on which the provisioning will go.
pub struct LinkingOffer<N> {
    node: N,
    bundle: VerifiedLinkingBundle,
    target: VerifiedLinkingTarget,
    nonce: Zeroizing<[u8; LINKING_NONCE_BYTES]>,
    check_code: CheckCode,
}

/// A [`LinkingOffer`] whose check code the user confirmed. This is the only
/// input of the send step.
pub struct ConfirmedOffer<N> {
    pub(super) node: N,
    pub(super) bundle: VerifiedLinkingBundle,
    pub(super) target: VerifiedLinkingTarget,
    pub(super) nonce: Zeroizing<[u8; LINKING_NONCE_BYTES]>,
}

impl<N> LinkingOffer<N> {
    /// The check code, from the verified bundle. The device shows it and asks
    /// whether the new device shows the same.
    #[must_use]
    pub const fn check_code(&self) -> &CheckCode {
        &self.check_code
    }

    /// The temporary id the verified bundle names.
    #[must_use]
    pub(crate) const fn temporary_id_crypto(&self) -> &LinkingTemporaryId {
        self.bundle.temporary_id()
    }

    /// The temporary id the verified bundle names.
    #[must_use]
    pub fn temporary_id(&self) -> SdkLinkingTemporaryId {
        SdkLinkingTemporaryId::from_crypto(*self.temporary_id_crypto())
    }

    /// The user typed the check code the new device shows, on either path (spec
    /// section 3.2 does not make the user type it, and does not forbid it). A
    /// code that is not this offer's ends the offer: the connection is dropped
    /// and the code must be scanned or pasted again, because a mismatch is how
    /// a substituted code shows itself (ADR 0025 section 2.7, E8).
    ///
    /// # Errors
    ///
    /// [`LinkingError::CheckCodeMismatch`].
    pub fn confirm_typed(self, typed: &str) -> Result<ConfirmedOffer<N>, LinkingError> {
        if !self.check_code.matches(typed) {
            return Err(LinkingError::CheckCodeMismatch);
        }
        Ok(self.into_confirmed())
    }

    /// The user looked at both screens and answered that the new device shows
    /// this check code (spec section 3.2, step 2; ADR 0025 section 2.7, E8).
    /// The front end asks the question with the code of [`Self::check_code`],
    /// which comes from the fetched bundle and never from the pasted text; the
    /// question is required on the paste path and the user is not made to type
    /// the code (spec section 3.2, "After a link").
    #[must_use]
    pub fn confirm_displayed_match(self) -> ConfirmedOffer<N> {
        self.into_confirmed()
    }

    fn into_confirmed(self) -> ConfirmedOffer<N> {
        ConfirmedOffer {
            node: self.node,
            bundle: self.bundle,
            target: self.target,
            nonce: self.nonce,
        }
    }
}

/// E1 to E7 for the text of a code.
///
/// # Errors
///
/// [`LinkingError::Code`] (E1), [`LinkingError::Transport`] or
/// [`LinkingError::PeerIdMismatch`] (E2), [`LinkingError::CodeUnknownOrExpired`]
/// (E3), [`LinkingError::Bundle`] (E4 and E5), [`LinkingError::BundleFromTheFuture`]
/// or [`LinkingError::BundleTooOld`] (E6), [`LinkingError::AlreadyProvisioned`]
/// (E7), [`LinkingError::ClockUnusable`].
pub(super) async fn fetch_offer<C: LinkingConnector>(
    connector: &C,
    code_text: &str,
    clock: &dyn Clock,
    sent: &mut SentAccounts,
) -> Result<LinkingOffer<C::Node>, LinkingError> {
    let code = LinkingCode::parse(code_text)?;
    let mut node = connect_to_node(connector, code.node_address()).await?;
    let bytes = match node.fetch_linking_bundle(code.temporary_id()).await {
        Err(TransportError::Rejected(ErrorCode::Denied)) => {
            return Err(LinkingError::CodeUnknownOrExpired);
        }
        other => other?,
    };
    let bundle = LinkingBundle::parse(bytes.as_bytes())?;
    let verified = VerifiedLinkingBundle::verify_for_code(
        bundle,
        code.temporary_id(),
        code.fingerprint_crypto(),
    )?;
    check_bundle_age(verified.created_at_ms(), now_ms(clock)?)?;
    if sent.contains(verified.temporary_id(), clock.now()) {
        return Err(LinkingError::AlreadyProvisioned);
    }
    Ok(LinkingOffer {
        node,
        target: VerifiedLinkingTarget::from_verified_bundle(&verified)?,
        check_code: CheckCode::of_bundle(&verified),
        nonce: Zeroizing::new(*code.nonce()),
        bundle: verified,
    })
}

#[cfg(test)]
mod tests;
