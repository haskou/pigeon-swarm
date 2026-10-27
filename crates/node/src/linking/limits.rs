// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed values of the node side of device linking (ADR 0025 §2.6.3 and
//! §2.6.6). They are not node settings: only the `created_at_ms` window (`W`,
//! `--put-replay-window-secs`) and the publish rate (PS-616) are configurable.

/// The invitation window of ADR 0025 §2.6.3: `FetchLinkingBundle` works in
/// `[received_at, received_at + 120 s)`. The spec says the code expires after
/// two minutes; the window is half-open, so the bundle is gone at exactly
/// 120 s.
pub(super) const INVITATION_WINDOW_MS: u64 = 120_000;

/// The delivery grace (ADR 0025 §2.6.3, value LV1, user decision 2026-10-25):
/// after the invitation window the queue stays readable and closable for 60 s,
/// so a provisioning confirmed late can still land.
pub(super) const DELIVERY_GRACE_MS: u64 = 60_000;

/// How long one invitation lives at this node: the invitation window plus the
/// grace. At `received_at + 180 s` the bundle, its prefix slot, the binding and
/// the blobs go (ADR 0025 §2.6.3, half-open like the windows above).
pub(super) const LIVE_LIFETIME_MS: u64 = INVITATION_WINDOW_MS + DELIVERY_GRACE_MS;

/// Live temporary bundles per source prefix per node (ADR 0025 §2.6.6):
/// `QUOTA_EXCEEDED` from the third (ADR 0021 §2.7, user decision 2026-10-24
/// Q10). The global cap of the same table is PS-616.
pub(super) const LIVE_BUNDLES_PER_PREFIX: usize = 2;

const _: () = assert!(LIVE_LIFETIME_MS == 180_000);
