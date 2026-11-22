// SPDX-License-Identifier: AGPL-3.0-only
//! The retry of the provisioning's `PutIntro` after `QUOTA_EXCEEDED` (ADR 0025
//! R2, "Queue-full residual"; section 2.8.3, "The confirm"; card PS-828).
//!
//! A code observer can fill the temporary queue before the provisioning is
//! stored; the new device frees the bytes by confirming what it judged, one
//! read after another. So a put refused as full is repeated with the same
//! sealed bytes and a new ticket, after [`PUT_RETRY_INTERVAL`], until it is
//! stored or the delivery grace of the invitation is over. The retry raises the
//! observer's cost from filling the queue once to refilling it after every
//! confirm; it does not close the residual, because a finite queue can always
//! be filled (R2).
//!
//! The bytes never change: the blob was sealed once, before the first ticket
//! (a session seals once), and every attempt sends a copy of it. A ticket is
//! spent by a refused put, so each attempt reserves a new one; a refused
//! reserve (the limiter, a closed invitation) ends the retry with that
//! refusal.

use std::time::Duration;

use pigeon_crypto::{
    clock::Clock, identity_records::linking_bundle::verified::VerifiedLinkingBundle,
};
use pigeon_proto::mailbox_v1::{ErrorCode, IntroTicket};

use crate::{
    error::TransportError,
    linking::{
        DELIVERY_GRACE, INVITATION_LIFETIME, LISTING_FETCH_INTERVAL, SendError, wire::now_ms,
    },
    port::LinkingNode,
    profile::Profile,
};

/// How long the existing device waits before it retries a put refused as full:
/// two fetch intervals, 20 seconds (ADR 0025 section 2.8.6, D6: "the new device,
/// which reads every fetch interval, has read and confirmed it"). The same
/// pacing as the overflow batches, for the same queue and the same reason.
pub(in crate::linking) const PUT_RETRY_INTERVAL: Duration =
    LISTING_FETCH_INTERVAL.saturating_mul(2);

/// The most puts one provisioning makes: the delivery grace of the invitation
/// divided by [`PUT_RETRY_INTERVAL`], 180 s / 20 s = 9 (ADR 0025 section 2.8.3,
/// "The existing device retries a put refused as full"). It is enforced next to
/// the deadline of the grace: that deadline counts from the bundle's own
/// `created_at`, which E6 lets lie up to `BUNDLE_CLOCK_WINDOW` ahead of this
/// clock, and a clock stepped back moves it too, so the deadline alone does not
/// bound the attempts. It is an upper bound: the limiter of the node (burst 5
/// tickets per prefix and queue) usually ends the retry sooner, with a refused
/// `ReserveIntro`.
pub(in crate::linking) const MAX_PUT_ATTEMPTS: u64 =
    (INVITATION_LIFETIME.as_secs() + DELIVERY_GRACE.as_secs()) / PUT_RETRY_INTERVAL.as_secs();

/// Puts `blob` into the temporary queue of `bundle`, with `first_ticket`, and
/// again with a new ticket after each `QUOTA_EXCEEDED`, `interval` apart, while
/// the next attempt still falls inside the invitation's delivery grace and the
/// attempts are fewer than [`MAX_PUT_ATTEMPTS`].
///
/// A device its account removed during the wait sends no more (ADR 0027
/// section 2.4): `profile` is asked before the first attempt and again after
/// every wait, before the new ticket is reserved.
///
/// # Errors
///
/// The refusal of the last attempt when the grace or the count ran out, any
/// other error of the put at once, the error of a reserve,
/// [`SendError::OwnDeviceRemoved`] and the other refusals of the profile,
/// [`LinkingError::ClockUnusable`](crate::linking::LinkingError::ClockUnusable).
pub(super) async fn put_until_stored<N: LinkingNode>(
    node: &mut N,
    bundle: &VerifiedLinkingBundle,
    first_ticket: IntroTicket,
    blob: &[u8],
    profile: &Profile,
    clock: &dyn Clock,
    interval: Duration,
) -> Result<(), SendError> {
    let grace_ends_ms = grace_end_ms(bundle.created_at_ms());
    let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
    let mut ticket = first_ticket;
    let mut attempts: u64 = 0;
    loop {
        attempts += 1;
        // One refusal per send (ADR 0027 section 2.4): each put and each
        // reservation of a retry takes its own permit.
        let permit = profile
            .refuse_sending_when_removed()
            .map_err(SendError::of_standing_refusal)?;
        let refusal = match node
            .put_linking_intro(bundle, ticket, blob.to_vec(), permit)
            .await
        {
            Err(TransportError::Rejected(ErrorCode::QuotaExceeded)) => {
                TransportError::Rejected(ErrorCode::QuotaExceeded)
            }
            other => return other.map_err(SendError::from),
        };
        if attempts >= MAX_PUT_ATTEMPTS
            || now_ms(clock)?.saturating_add(interval_ms) >= grace_ends_ms
        {
            return Err(refusal.into());
        }
        tokio::time::sleep(interval).await;
        let permit = profile
            .refuse_sending_when_removed()
            .map_err(SendError::of_standing_refusal)?;
        ticket = node.reserve_linking_intro(bundle, permit).await?;
    }
}

/// The end of the node's delivery grace for a bundle made at `created_at_ms`,
/// in milliseconds since the epoch: the invitation and the grace after it (ADR
/// 0025 section 2.6.5). The node counts from the moment it took the bundle,
/// which is not before the bundle was made, so no put after this time can
/// land.
fn grace_end_ms(created_at_ms: u64) -> u64 {
    let window = INVITATION_LIFETIME + DELIVERY_GRACE;
    created_at_ms.saturating_add(u64::try_from(window.as_millis()).unwrap_or(u64::MAX))
}
