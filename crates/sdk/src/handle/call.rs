// SPDX-License-Identifier: AGPL-3.0-only
//! The future of one call on the handle: the answer of a queued command, or the refusal at the
//! call. A call that carries a value that must not be lost ([`Back`]) returns it to the owner
//! thread when the future is dropped before it read the answer.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::sync::mpsc;

use super::{
    HandleError,
    command::Answer,
    delivery::{Handed, Returned},
    wire::Wire,
};
use crate::InboxOutcome;

/// The way back of a value that the caller may not read: the channel to the owner thread and what
/// an unread value says on it.
pub(super) struct Back<T> {
    pub(super) returns: mpsc::UnboundedSender<Returned>,
    pub(super) undo: fn(T) -> Option<Returned>,
}

/// The answer of one call: queued already, or refused at the call.
pub(super) enum Call<T: Wire> {
    Queued(Answer<T>, Option<Back<T>>),
    Refused(Option<HandleError>),
}

impl<T: Wire> Call<T> {
    /// Puts `request` in `requests` now and gives the call that waits for `answer`: the one place
    /// that says what a queue that takes nothing more answers. Nothing is queued then.
    pub(super) fn queue<R>(
        requests: &mpsc::Sender<R>,
        request: R,
        answer: Answer<T>,
        back: Option<Back<T>>,
    ) -> Self {
        match requests.try_send(request) {
            Ok(()) => Self::Queued(answer, back),
            Err(mpsc::error::TrySendError::Full(_dropped)) => {
                Self::Refused(Some(HandleError::Busy))
            }
            Err(mpsc::error::TrySendError::Closed(_dropped)) => {
                Self::Refused(Some(HandleError::Closed))
            }
        }
    }

    /// The answer that was sent but not read, taking the way to the caller's end shut. `None` when
    /// the answer was read, or never sent.
    fn take_unread(&mut self) -> Option<T> {
        let Self::Queued(answer, _) = self else {
            return None;
        };
        answer.close();
        answer.try_recv().ok()?.into_inner().ok()
    }
}

impl<T: Wire> Future for Call<T> {
    type Output = Result<T, HandleError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Self::Queued(answer, _) => {
                Pin::new(answer)
                    .poll(context)
                    .map(|answered| match answered {
                        Ok(slot) => slot.into_inner(),
                        Err(_) => Err(HandleError::Closed),
                    })
            }
            Self::Refused(error) => Poll::Ready(Err(error.take().unwrap_or(HandleError::Closed))),
        }
    }
}

impl<T: Wire> Drop for Call<T> {
    fn drop(&mut self) {
        let Some(unread) = self.take_unread() else {
            return;
        };
        if let Self::Queued(_, Some(back)) = self
            && let Some(returned) = (back.undo)(unread)
        {
            let _ = back.returns.send(returned);
        }
    }
}

/// A call whose answer is a message outcome: reading it tells the owner so, and dropping it unread
/// gives the outcome back (through the [`Back`] of its call).
pub(super) struct Taking {
    pub(super) call: Call<Handed>,
    pub(super) returns: mpsc::UnboundedSender<Returned>,
}

impl Future for Taking {
    type Output = Result<Option<InboxOutcome>, HandleError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        match Pin::new(&mut this.call).poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(handed)) => {
                let (outcome, ticket) = handed.into_parts();
                if let Some(ticket) = ticket {
                    let _ = this
                        .returns
                        .send(Returned::Read(super::wire::Slot::new(ticket)));
                }
                Poll::Ready(Ok(outcome))
            }
        }
    }
}
