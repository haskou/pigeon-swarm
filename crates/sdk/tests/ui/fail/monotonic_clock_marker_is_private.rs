// SPDX-License-Identifier: AGPL-3.0-only
//! The marker of the seal cannot be named outside `pigeon-platform` (PS-765, holder
//! SL-HOLD-PS765 case 2), so an impl of it cannot be written to satisfy the supertrait of
//! `MonotonicClock`. E0603.
struct StopsWhileSuspended;

impl pigeon_platform::monotonic::sealed::Sealed for StopsWhileSuspended {}

fn main() {}
