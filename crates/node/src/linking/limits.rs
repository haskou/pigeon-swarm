// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed values of the node side of device linking (ADR 0025 §2.6.3 and
//! §2.6.6). They are not node settings: only the `created_at_ms` window (`W`,
//! `--put-replay-window-secs`) and the publish rate (`--linking-publish-per-hour`
//! and `--linking-publish-burst`) are configurable.

use super::rate::PublishRate;

/// The invitation window of ADR 0025 §2.6.3: `FetchLinkingBundle` works in
/// `[received_at, received_at + 120 s)`. The spec says the code expires after
/// two minutes; the window is half-open, so the bundle is gone at exactly
/// 120 s.
pub(super) const INVITATION_WINDOW_MS: u64 = 120_000;

/// The delivery grace (ADR 0025 §2.6.3, value LV1): after the invitation
/// window the queue stays readable and closable for 60 s, so a provisioning
/// confirmed late can still land.
pub(super) const DELIVERY_GRACE_MS: u64 = 60_000;

/// How long one invitation lives at this node: the invitation window plus the
/// grace. At `received_at + 180 s` the bundle, its prefix slot, the binding and
/// the blobs go (ADR 0025 §2.6.3, half-open like the windows above).
pub(super) const LIVE_LIFETIME_MS: u64 = INVITATION_WINDOW_MS + DELIVERY_GRACE_MS;

/// Live temporary bundles per source prefix per node (ADR 0025 §2.6.6):
/// `QUOTA_EXCEEDED` from the third (ADR 0021 §2.7). The same count holds at the
/// `/48` of a native IPv6 source; its `/32` holds four times it, at most half of
/// the node's global cap.
pub(super) const LIVE_BUNDLES_PER_PREFIX: u64 = 2;

/// What one provisioning may take of the linking reserve, in bytes: the
/// largest blob of a temporary queue, 256 KiB (ADR 0025 §2.6.6, ADR 0021
/// §2.7). The global cap is the reserve divided by it, rounded down.
const PROVISIONING_BYTES: u64 = 256 * 1024;

const _: () = assert!(LIVE_LIFETIME_MS == 180_000);

/// What the node hands the linking service to size its memory (ADR 0025
/// §2.6.6): the publish rate, the reserve that sets the global cap and the room
/// for the rate buckets.
#[derive(Clone, Copy, Debug)]
pub struct LinkingLimits {
    /// The publish rate of one source prefix (step 6).
    pub publish_rate: PublishRate,
    /// Bytes of the intro budget reserved for temporary linking queues
    /// (`--intro-linking-reserve-bytes`).
    pub linking_reserve_bytes: u64,
    /// Most publish buckets tracked: `--max-incoming-connections`, so no new
    /// setting (ND5). Not the total of parked request buckets, which has its
    /// own setting.
    pub max_tracked_prefixes: usize,
}

impl LinkingLimits {
    /// The most live bundles this node holds over all prefixes (step 11):
    /// `floor(linking_reserve_bytes / 256 KiB)`, 16 at the default 4 MiB and 4 at
    /// the 1 MiB floor. A reserve below one provisioning gives `0`: nothing is
    /// admitted.
    /// The count alone does not protect the reserve: every live invitation also
    /// earmarks 256 KiB of it at publish, and a publish the reserve cannot hold
    /// is refused whatever this count says (ADR 0025 R8).
    #[must_use]
    pub fn live_cap(&self) -> usize {
        usize::try_from(self.linking_reserve_bytes / PROVISIONING_BYTES).unwrap_or(usize::MAX)
    }
}
