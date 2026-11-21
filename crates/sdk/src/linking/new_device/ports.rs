// SPDX-License-Identifier: AGPL-3.0-only
//! The implementations of the ports of `pigeon-new-device` (ADR 0004 section
//! 12): what the new device's linking asks of the invitation, the nodes and the
//! vault of its draft, answered with the types of this crate.
//!
//! Every type here is `pub(crate)` and none is re-exported: the crate that
//! holds the ports cannot reach a store, a libp2p type or a permit, so each
//! implementation maps the store and libp2p errors at its first step and mints
//! the permit a send needs inside itself. The closed mint sets of
//! `SendPermit` and `PreActivationPermit` are the same as before the ports
//! (the one reply put is [`reply`]).

mod error_map;
mod invitation;
mod registrar;
mod reply;

pub(super) use self::{
    error_map::sdk_error,
    invitation::PortInvitation,
    registrar::SdkRegistrar,
    reply::{SdkDirectory, SdkReply},
};
