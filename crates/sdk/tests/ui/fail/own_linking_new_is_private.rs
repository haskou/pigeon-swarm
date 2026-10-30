// SPDX-License-Identifier: AGPL-3.0-only
//! A caller cannot make an `OwnLinking`: only a profile, or a messenger over a
//! vault that is no profile, makes one (card PS-730).
use std::sync::Arc;

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_sdk::linking::OwnLinking;

fn probe(clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) {
    let _ = OwnLinking::new(clock, monotonic);
}

fn main() {}
