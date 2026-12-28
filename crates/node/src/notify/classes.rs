// SPDX-License-Identifier: AGPL-3.0-only
//! The class of a connection, as far as the node can tell (ADR 0036 rule 1,
//! ADR 0021 section 2.13.1): a connection that carried a request of the own,
//! unnamed class U may hold a mailbox stream, and one that carried a request of
//! the named class N may hold an intro stream. A connection that carried both
//! is neither, and one that carried none is not refused: it has said nothing.
//!
//! The node cannot know the class a client intends, only the requests it has
//! seen, so the mark is the requests of the connection; the client's own rule
//! (never both classes on one connection) is what keeps a connection in one.

use std::collections::HashMap;

use libp2p::swarm::ConnectionId;
use pigeon_proto::mailbox_v1::{ChallengeRequest, Request, notify::NotifyKind};

/// The two classes of requests of ADR 0021 section 2.13.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestClass {
    /// Class U: requests that prove a key this device holds and name no
    /// account.
    Own,
    /// Class N: everything else.
    Named,
}

impl RequestClass {
    /// The class of `request`, by the list of ADR 0021 section 2.13.1. No
    /// catch-all arm: a new kind of request does not compile until it has a
    /// class.
    #[must_use]
    pub const fn of(request: &Request) -> Self {
        match request {
            Request::Register(_)
            | Request::Get(_)
            | Request::ConfirmMailbox(_)
            | Request::Challenge(ChallengeRequest::MailboxRead(_)) => Self::Own,
            Request::Put(_)
            | Request::Challenge(
                ChallengeRequest::IntroRead(_)
                | ChallengeRequest::LinkingClose(_)
                | ChallengeRequest::NetworkAccess(_),
            )
            | Request::ReserveIntro(_)
            | Request::PutIntro(_)
            | Request::ReadIntro(_)
            | Request::PublishLinkingBundle(_)
            | Request::FetchLinkingBundle(_)
            | Request::CloseLinking(_)
            | Request::ConfirmLinkingIntro(_)
            | Request::ConfirmIntro(_) => Self::Named,
        }
    }

    /// The class that may hold a stream of `kind`.
    const fn of_stream(kind: NotifyKind) -> Self {
        match kind {
            NotifyKind::Mailbox => Self::Own,
            NotifyKind::Intro => Self::Named,
        }
    }
}

/// What the requests of one connection have shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Only(RequestClass),
    Both,
}

/// The classes the open connections have shown. An entry exists from a
/// connection's first request to its close.
#[derive(Debug, Default)]
pub struct ConnectionClasses {
    seen: HashMap<ConnectionId, Seen>,
}

impl ConnectionClasses {
    /// Notes a request of `class` on `connection`.
    pub fn note(&mut self, connection: ConnectionId, class: RequestClass) {
        self.seen
            .entry(connection)
            .and_modify(|seen| {
                if *seen != Seen::Only(class) {
                    *seen = Seen::Both;
                }
            })
            .or_insert(Seen::Only(class));
    }

    /// Whether a stream of `kind` may be held on `connection`.
    #[must_use]
    pub fn allows(&self, connection: ConnectionId, kind: NotifyKind) -> bool {
        match self.seen.get(&connection) {
            None => true,
            Some(Seen::Only(class)) => *class == RequestClass::of_stream(kind),
            Some(Seen::Both) => false,
        }
    }

    /// Forgets `connection`, which closed.
    pub fn forget(&mut self, connection: ConnectionId) {
        self.seen.remove(&connection);
    }
}
