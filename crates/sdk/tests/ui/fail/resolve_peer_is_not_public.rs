// SPDX-License-Identifier: AGPL-3.0-only
//! No public call resolves a peer without the contact rules (spec section 3.2,
//! "Verification"; review SL-BR-PS1241): a resolution that only verified what
//! one node served would refuse an identity change of a held contact and mark
//! nothing. The resolution of one answer, its pins and its result live in a
//! crate-private module, for the tests of the verifiers only; a front end
//! resolves through `Profile::accept_contact` or the send path of the profile.
use pigeon_sdk::peer::{PeerPins, ResolvedPeer, resolve_peer};

fn main() {}
