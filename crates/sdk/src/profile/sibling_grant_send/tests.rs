// SPDX-License-Identifier: AGPL-3.0-only
//! The step that tells the other devices of the account of a new grant (spec section 4.5.7, "The
//! account's own remaining devices", Q13, and the rows W9 and W10 of section 3.2.1), on real
//! profiles with real keys, real signed lists, real bundles and real libsignal sessions. Only the
//! network is scripted (`mesh`).
//!
//! Every test names one behaviour of the table rows this step implements
//! (W9; the own-account refusal of W10; the sibling checks of D12 and D15 on
//! the list the step reads). What a sibling does with the blob (G5, G6, G10) is
//! the receive side; when the step runs, who was told already and when a refused
//! device is asked for again is the fan-out's.

mod counterexamples;
mod delivery;
mod exclusions;
mod mesh;
mod own_account;
mod scene;
mod sessions;
mod unsettled;
