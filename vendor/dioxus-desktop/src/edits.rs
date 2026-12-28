//! The edit queue between a `VirtualDom` and its webview.
//!
//! Pigeon Swarm patch: upstream sent edits over a WebSocket on a loopback TCP listener. This file
//! replaces that with long-polling on the custom protocol the page itself is served from. Nothing
//! here opens a socket of any kind.
//!
//! - The page asks `GET <base>__edits` with the header `dioxus-edits-applied: <n>`, where `n`
//!   counts the batches it has run. The request stays open until a batch is ready; the answer is
//!   the bytes of that batch (`MutationState::export_memory`).
//! - The next request carries `n + 1`. That is the acknowledgement: until it arrives
//!   `poll_edits_flushed` is pending, so the `VirtualDom` does not run over an unapplied batch.
//! - A request that repeats `n` while a batch is unacknowledged means the page lost the answer;
//!   it gets the same batch again.
//! - Each webview has its own protocol handler and its own queue, so no id travels in the URL.
//! - Only a request the page of this webview made is answered: see `poll_of_own_page`.

use crate::own_page::marked_request;
use dioxus_interpreter_js::MutationState;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use wry::http::{header, Method, Request, Response, StatusCode};
use wry::RequestAsyncResponder;

/// The reserved path of the custom protocol that the page long-polls for edits.
pub(crate) const EDITS_PATH: &str = "__edits";

/// The request header that carries the count of batches the page has run.
pub(crate) const APPLIED_HEADER: &str = "dioxus-edits-applied";

/// One batch of edits: everything the window shows passes through it, so its buffer is wiped
/// when the queue lets it go.
type Batch = zeroize::Zeroizing<Vec<u8>>;

/// This handles communication between the requests that the webview makes and the interpreter.
#[derive(Clone, Default)]
pub(crate) struct WryQueue {
    inner: Rc<RefCell<WryQueueInner>>,
}

#[derive(Default)]
struct WryQueueInner {
    mutation_state: MutationState,
    /// Batches that were rendered and not yet handed to the webview, oldest first.
    queued: VecDeque<Batch>,
    /// The batch that was handed to the webview and is not acknowledged. We don't run the virtual
    /// dom while there is one, to avoid running effects before the dom has been updated.
    unapplied: Option<Batch>,
    /// The count of batches the webview has acknowledged.
    applied: u64,
    /// The request the webview holds open. While there is one, nothing is queued or unapplied.
    waiting: Option<RequestAsyncResponder>,
    /// The task to wake when the webview has acknowledged every batch.
    flushed: Option<Waker>,
}

impl WryQueue {
    pub(crate) fn with_mutation_state_mut<O: 'static>(
        &self,
        callback: impl FnOnce(&mut MutationState) -> O,
    ) -> O {
        let mut inner = self.inner.borrow_mut();
        callback(&mut inner.mutation_state)
    }

    /// Send a list of mutations to the webview
    pub(crate) fn send_edits(&self) {
        let mut inner = self.inner.borrow_mut();
        let edits = inner.mutation_state.export_memory();
        inner.queued.push_back(zeroize::Zeroizing::new(edits));
        let answer = inner.next_answer();
        drop(inner);
        answer_with_edits(answer);
    }

    /// Wait until all pending edits have been rendered in the webview
    pub(crate) fn poll_edits_flushed(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.is_flushed() {
            return Poll::Ready(());
        }
        inner.flushed = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Handle a request for [`EDITS_PATH`]: take its acknowledgement, then answer it with the next
    /// batch or keep it open until there is one. `base_uri` is the URL the page is served from.
    pub(crate) fn handle_poll(
        &self,
        request: &Request<Vec<u8>>,
        base_uri: &str,
        responder: RequestAsyncResponder,
    ) {
        let Some(applied) = poll_of_own_page(request, base_uri) else {
            return responder.respond(refusal(StatusCode::FORBIDDEN));
        };

        let mut inner = self.inner.borrow_mut();
        let acknowledges = inner.unapplied.is_some() && applied == inner.applied + 1;
        if !acknowledges && applied != inner.applied {
            tracing::error!(
                "Webview has applied {applied} edit batches, expected {}",
                inner.applied
            );
            drop(inner);
            return responder.respond(refusal(StatusCode::CONFLICT));
        }
        if acknowledges {
            // Dropping the batch wipes it.
            inner.unapplied = None;
            inner.applied = applied;
        }
        // The page makes one request at a time: an older one was given up by the webview.
        let abandoned = inner.waiting.replace(responder);
        let answer = inner.next_answer();
        let flushed = inner.is_flushed().then(|| inner.flushed.take()).flatten();
        drop(inner);

        // The webview is called only after the borrow has ended.
        if let Some(abandoned) = abandoned {
            abandoned.respond(refusal(StatusCode::CONFLICT));
        }
        answer_with_edits(answer);
        if let Some(flushed) = flushed {
            flushed.wake();
        }
    }
}

impl WryQueueInner {
    fn is_flushed(&self) -> bool {
        self.unapplied.is_none() && self.queued.is_empty()
    }

    /// If the webview holds a request open and a batch is due, take both. The batch stays in
    /// `unapplied` until the webview acknowledges it.
    fn next_answer(&mut self) -> Option<(RequestAsyncResponder, Vec<u8>)> {
        self.waiting.as_ref()?;
        if self.unapplied.is_none() {
            self.unapplied = self.queued.pop_front();
        }
        // The copy goes to `wry`, which copies it into the response and frees it without a
        // wipe; the global allocator of the client (`WipeOnFree`) zeroes the block when it is
        // freed.
        let edits = self.unapplied.as_ref()?.to_vec();
        Some((self.waiting.take()?, edits))
    }
}

fn answer_with_edits(answer: Option<(RequestAsyncResponder, Vec<u8>)>) {
    if let Some((responder, edits)) = answer {
        let mut response = Response::new(edits);
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        responder.respond(response);
    }
}

pub(crate) fn refusal(status: StatusCode) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response
}

/// Returns the count that a poll of the page of this webview carries, and `None` for any other
/// request. A refused request does not touch the queue.
///
/// The request is a `GET` for [`EDITS_PATH`] that carries [`APPLIED_HEADER`] with a count: see
/// [`marked_request`] for why no frame of another origin can make one.
fn poll_of_own_page(request: &Request<Vec<u8>>, base_uri: &str) -> Option<u64> {
    let applied = marked_request(request, base_uri, &Method::GET, EDITS_PATH, APPLIED_HEADER)?;
    applied.to_str().ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "dioxus://index.html/";

    fn poll(method: &str, uri: &str, headers: &[(&str, &str)]) -> Option<u64> {
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        poll_of_own_page(&request.body(Vec::new()).unwrap(), BASE)
    }

    #[test]
    fn only_the_poll_of_the_own_page_is_answered() {
        let uri = "dioxus://index.html/__edits";
        let applied = (APPLIED_HEADER, "7");
        assert_eq!(poll("GET", uri, &[applied]), Some(7));
        assert_eq!(
            poll("GET", uri, &[applied, ("origin", "dioxus://index.html")]),
            Some(7)
        );
        // No count: an element or a `no-cors` request of any frame.
        assert_eq!(poll("GET", uri, &[]), None);
        // Another origin that sets the count, and a preflight.
        assert_eq!(poll("GET", uri, &[applied, ("origin", "null")]), None);
        assert_eq!(
            poll(
                "GET",
                uri,
                &[applied, ("origin", "https://example.invalid")]
            ),
            None
        );
        assert_eq!(poll("OPTIONS", uri, &[("origin", "null")]), None);
        assert_eq!(poll("POST", uri, &[applied]), None);
        // Another host or path of the same scheme, and a count that is not a number.
        assert_eq!(poll("GET", "dioxus://other/__edits", &[applied]), None);
        assert_eq!(
            poll("GET", "dioxus://index.html/__edits/", &[applied]),
            None
        );
        assert_eq!(
            poll("GET", "dioxus://index.html/__edits?x", &[applied]),
            None
        );
        assert_eq!(poll("GET", uri, &[(APPLIED_HEADER, "-1")]), None);
    }
}

#[cfg(test)]
mod wipe_tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn every_batch_the_queue_keeps_is_a_wiping_buffer() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/edits.rs"),
        )
        .unwrap();
        assert!(text.contains("    queued: VecDeque<Batch>,\n"));
        assert!(text.contains("    unapplied: Option<Batch>,\n"));
        assert!(text.contains("type Batch = zeroize::Zeroizing<Vec<u8>>;"));
    }

    #[test]
    fn the_wipe_of_a_batch_zeroes_its_live_buffer() {
        let mut batch: Batch = zeroize::Zeroizing::new(b"PLANTED SEED WORDS".to_vec());
        let (pointer, len) = (batch.as_ptr(), batch.len());
        batch.zeroize();
        let bytes = unsafe { std::slice::from_raw_parts(pointer, len) };
        assert!(bytes.iter().all(|byte| *byte == 0));
    }
}
