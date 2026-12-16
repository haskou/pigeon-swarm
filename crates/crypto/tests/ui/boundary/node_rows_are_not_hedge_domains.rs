// SPDX-License-Identifier: AGPL-3.0-only
// Rows 11 and 37 to 40 are not variants of the hedged domain enum of `S = HK`:
// an `HK`-keyed call on a node domain cannot compile (ADR 0031 section 6.2;
// twin: `random_purpose_twins::the_hedge_domain_is_closed`).
use pigeon_crypto_primitives::random::hedge::HedgeDomain;

fn main() {
    let _ = HedgeDomain::OperatorHedgeKey;
    let _ = HedgeDomain::NodeHedgeKey;
    let _ = HedgeDomain::NodeFileNonce;
    let _ = HedgeDomain::NodeSecret;
    let _ = HedgeDomain::NodeIdentityKey;
}
