// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the first-message fail tests: the types, constructors
//! and the redacting `Debug` they rely on are nameable with the same paths.
use pigeon_crypto::session::binding::{BindingError, PendingBinding, SessionBinding};
use pigeon_crypto::session::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use pigeon_crypto::session::Session;

fn main() {
    let binding = SessionBinding::from_bytes(&[0_u8; 64]);
    let printed = format!("{binding:?}");
    let _: &str = &printed;
    let _: Option<BindingError> = None;
    let _: Option<PendingBinding<'static>> = None;
    let _: Option<BoundFirstMessage> = None;
    let _: Option<UnboundFirstMessage<'static>> = None;
    let _: Option<ProvisionalSender> = None;
    let _: Option<ReceiverDevice<'static>> = None;
    fn held(sessions: &Vec<Session>) -> &dyn HeldSessions {
        sessions
    }
    let _ = held;
}
