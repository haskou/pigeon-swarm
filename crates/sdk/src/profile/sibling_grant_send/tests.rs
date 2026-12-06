// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step of the rotation (spec section 4.5.7, "The account's own
//! remaining devices", Q13, and the rows W9 and W10 of section 3.2.1), on real
//! profiles with real keys, real signed lists, real bundles and real libsignal
//! sessions. Only the network is scripted (`mesh`).
//!
//! Every test names one behaviour of the table rows this step implements
//! (W9; the own-account refusal of W10; the sibling checks of D12 and D15 on
//! the list the step reads). What a sibling does with the blob (G5, G6, G10) is
//! the receive side; the ordering of the step inside the run of the rotation
//! (after the registration of version + 1 and the grant-only messages of the
//! correspondents) is the executor's.

mod counterexamples;
mod delivery;
mod exclusions;
mod mesh;
mod own_account;
mod scene;
mod sessions;
mod unsettled;
