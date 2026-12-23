// SPDX-License-Identifier: AGPL-3.0-only
//! The one write of the client to the system pasteboard, said in types of the
//! client: a public value, handed over by the press of a Copy button.
//!
//! [`PublicCopy`] is a closed list and holds a node ID and nothing else. There
//! is no conversion into it from a text or from a secret, so a caller names
//! the public value it copies (security rules of the client, rule 28).

use super::first_run::{NodeId, PortFuture};

/// A public value that may go to the pasteboard. A new kind of value is a new
/// variant, and the adapter that writes it does not compile until it names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicCopy {
    /// The whole ID of a node.
    NodeId(NodeId),
}

/// The value was not copied, or nobody can say that it was. It holds no text
/// and no reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotCopied;

/// The system pasteboard, as the place a public value is copied to.
pub trait PublicPasteboard {
    /// Copies `value`. The call returns at once and the answer comes when the
    /// write has ended. The value of the last call is the last one written: a
    /// call that waited for its turn when a newer one came answers
    /// [`NotCopied`].
    ///
    /// # Errors
    /// [`NotCopied`] when the pasteboard did not take the value.
    fn copy(&self, value: PublicCopy) -> PortFuture<Result<(), NotCopied>>;
}

/// Copies the node ID `id`: hands it to `pasteboard` before this returns, so
/// the order of the presses is the order of the calls. The future waits for the
/// answer and gives it to `then`. The drivers of the first run and of the shell
/// both copy through here, each with the event of its own model.
pub fn copy_node_id<Then>(
    pasteboard: &dyn PublicPasteboard,
    id: NodeId,
    then: Then,
) -> impl Future<Output = ()> + use<Then>
where
    Then: AsyncFnOnce(Result<(), NotCopied>),
{
    let copied = pasteboard.copy(PublicCopy::NodeId(id));
    async move { then(copied.await).await }
}

/// The pasteboard of a window that has none, such as a screen drawn on its
/// own: nothing is copied, and every answer says so.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPasteboard;

impl PublicPasteboard for NoPasteboard {
    fn copy(&self, _value: PublicCopy) -> PortFuture<Result<(), NotCopied>> {
        Box::pin(std::future::ready(Err(NotCopied)))
    }
}

#[cfg(test)]
mod tests;
