// SPDX-License-Identifier: AGPL-3.0-only
//! What the pasteboard port takes: a node ID, and no text of any kind.

use std::cell::Cell;

use super::{NoPasteboard, NotCopied, PublicCopy, PublicPasteboard, copy_node_id};
use crate::port::doubles::pasteboard::PasteboardDouble;
use crate::port::doubles::{PLANTED_NODE_ID, block_on};
use crate::port::first_run::NodeId;
use crate::secret::SecretText;
use crate::test_probes::implements;
use crate::text::Message;

#[test]
fn the_port_takes_a_node_id_and_no_text() {
    // The control: the probe can answer yes.
    assert!(implements!(String: From<&'static str>));
    assert!(implements!(Box<str>: From<String>));
    // Neither the value of the port nor the ID inside it is made from a text
    // or from a secret by a conversion.
    assert!(!implements!(PublicCopy: From<String>));
    assert!(!implements!(PublicCopy: From<&'static str>));
    assert!(!implements!(PublicCopy: From<SecretText>));
    assert!(!implements!(PublicCopy: From<Message>));
    assert!(!implements!(PublicCopy: std::str::FromStr));
    assert!(!implements!(NodeId: From<String>));
    assert!(!implements!(NodeId: From<&'static str>));
    assert!(!implements!(NodeId: From<SecretText>));
    assert!(!implements!(NodeId: std::str::FromStr));
    // The method takes that type and gives no text back.
    let _: fn(
        &NoPasteboard,
        PublicCopy,
    ) -> crate::port::first_run::PortFuture<Result<(), NotCopied>> = NoPasteboard::copy;
}

#[test]
fn a_node_id_is_handed_over_before_its_answer_is_waited_for() {
    let pasteboard = PasteboardDouble::default();
    let told = Cell::new(None);
    let id = |text: &str| NodeId::new(text.to_owned());
    let first = copy_node_id(&pasteboard, id("12D3KooWOne"), async |answer| {
        told.set(Some(answer));
    });
    let second = copy_node_id(&pasteboard, id("12D3KooWTwo"), async |_| {});
    // Neither future was waited for, and both IDs are there, in the order of
    // the presses.
    assert_eq!(
        pasteboard.copied(),
        [
            PublicCopy::NodeId(id("12D3KooWOne")),
            PublicCopy::NodeId(id("12D3KooWTwo")),
        ]
    );
    drop(second);
    assert_eq!(told.get(), None);
    pasteboard.answer(Err(NotCopied));
    block_on(first);
    assert_eq!(told.get(), Some(Err(NotCopied)));
}

#[test]
fn a_window_without_a_pasteboard_says_that_nothing_was_copied() {
    let id = NodeId::new(PLANTED_NODE_ID.to_owned());
    let answer = block_on(NoPasteboard.copy(PublicCopy::NodeId(id)));
    assert_eq!(answer, Err(NotCopied));
}
