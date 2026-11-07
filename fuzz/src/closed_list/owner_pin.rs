// SPDX-License-Identifier: AGPL-3.0-only
//! O3, the owner pin over the Secret Service calls of one connection (holder SL-HOLD-PS958-r3, note
//! 4/4): see the module documentation of [`super`].

use zbus::message::Type;

use super::{BUS_DAEMON, SECRET_SERVICE_NAME};
use crate::breach::Breach;
use crate::transcript::Exchange;

/// O3 over the Secret Service calls of one connection.
pub(super) fn check_destinations(service_calls: &[&Exchange]) -> Result<(), Breach> {
    let Some((first, later)) = service_calls.split_first() else {
        return Ok(());
    };
    if first.call.destination.as_deref() != Some(SECRET_SERVICE_NAME) {
        return Err(Breach::high(
            "O3",
            format!(
                "the first Secret Service call went to {:?}",
                first.call.destination
            ),
        ));
    }
    if later.is_empty() {
        return Ok(());
    }
    let pinned = first
        .reply
        .as_ref()
        .filter(|reply| reply.message_type() == Type::MethodReturn)
        .and_then(|reply| {
            reply
                .header()
                .sender()
                .map(|sender| sender.as_str().to_owned())
        });
    let Some(pinned) = pinned else {
        return Err(Breach::high(
            "O3",
            format!(
                "{} calls followed a first reply without a sender or an error",
                later.len()
            ),
        ));
    };
    if !is_pinnable_owner(&pinned) {
        return Err(Breach::high(
            "O3",
            format!("the pinned owner {pinned:?} is not a unique name"),
        ));
    }
    for exchange in later {
        if exchange.call.destination.as_deref() != Some(pinned.as_str()) {
            return Err(Breach::high(
                "O3",
                format!(
                    "{} went to {:?}, not to the pinned owner",
                    exchange.call.member, exchange.call.destination
                ),
            ));
        }
    }
    Ok(())
}

/// Whether `sender` may be the pinned owner (holder SL-HOLD-PS958-r3, note 1/4, b): a unique name
/// (it starts with `:`) or byte for byte the bus daemon name `org.freedesktop.DBus`, which no
/// connection can own; no prefix, case or suffix match.
#[must_use]
pub fn is_pinnable_owner(sender: &str) -> bool {
    sender.starts_with(':') || sender == BUS_DAEMON
}
