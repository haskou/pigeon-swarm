// SPDX-License-Identifier: AGPL-3.0-only
//! Where a stored chat of a removed device names the sender.

use std::rc::Rc;

use super::{Run, stored};
use crate::port::chat::Direction;
use crate::port::choice::{ChoiceStore, RunOnlyChoice};
use crate::port::doubles::chat::{contact, line, slice};
use crate::port::senders::SenderPlace;
use crate::screens::shell::SendersHandle;

#[test]
fn a_removed_device_names_the_sender_where_the_open_app_does() {
    for (place, drawn) in [
        (SenderPlace::Each, [2, 0, 0]),
        (SenderPlace::First, [1, 0, 1]),
        (SenderPlace::Last, [0, 1, 1]),
    ] {
        let senders = RunOnlyChoice::new(SenderPlace::DEFAULT);
        assert_eq!(senders.keep(place), Ok(()));
        let senders: Rc<dyn ChoiceStore<SenderPlace>> = Rc::new(senders);
        let lines = (0..2)
            .map(|at| line(at, Direction::Received, "hola", 1_000))
            .collect();
        let script = stored(vec![contact(1, "Ada")], slice(lines));
        let html = Run::in_chat_over(script, SendersHandle(senders)).html();
        let found = [
            html.matches("class=\"message-main\"").count(),
            html.matches("class=\"message-main tail\"").count(),
            html.matches("class=\"message-main bare\"").count(),
        ];
        assert_eq!(found, drawn, "{place:?}: {html}");
    }
}
