// SPDX-License-Identifier: AGPL-3.0-only
//! Not a site: every trait is refused here, whichever site lists it.

pub struct Other;

impl RngCore for Other {}
impl TryRng for Other {}
impl TryCryptoRng for Other {}
impl CryptoRng for Other {}
