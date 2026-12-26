// SPDX-License-Identifier: AGPL-3.0-only
//! What a request needs of its connection (ADR 0038 section 2.2). The matches
//! have no catch-all arm: a new request does not compile until it has a kind.

use pigeon_proto::{
    directory::DirectoryRequest,
    mailbox_v1::{ChallengeRequest, Request, notify::NotifyKind},
};

/// The kinds of request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// The key of a mailbox, which the request itself proves. It names no account.
    MailboxKey,
    /// Membership of the network, which the connection has to prove. A publish is
    /// one too: anybody can fetch the public records of an account and send them,
    /// and the answer would tell that the network is there.
    Membership,
    /// Linking a device, which only the public network serves.
    Linking,
    /// Nothing: the challenge of an account proof, which anybody gets for any account.
    Challenge,
}

impl Need {
    /// The kind of a directory request.
    pub(super) const fn of_directory(request: &DirectoryRequest) -> Self {
        match request {
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::PublishBundle(_)
            | DirectoryRequest::PublishPrekeys(_)
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => Self::Membership,
        }
    }

    /// The kind of a mailbox request.
    pub(super) const fn of_mailbox(request: &Request) -> Self {
        match request {
            Request::Register(_)
            | Request::Challenge(ChallengeRequest::MailboxRead(_))
            | Request::Get(_)
            | Request::Put(_)
            | Request::ConfirmMailbox(_) => Self::MailboxKey,
            Request::ReserveIntro(_)
            | Request::PutIntro(_)
            | Request::Challenge(ChallengeRequest::IntroRead(_))
            | Request::ReadIntro(_)
            | Request::ConfirmIntro(_) => Self::Membership,
            Request::PublishLinkingBundle(_)
            | Request::FetchLinkingBundle(_)
            | Request::CloseLinking(_)
            | Request::ConfirmLinkingIntro(_)
            | Request::Challenge(ChallengeRequest::LinkingClose(_)) => Self::Linking,
            Request::Challenge(ChallengeRequest::NetworkAccess(_)) => Self::Challenge,
        }
    }

    /// The kind of a notify stream.
    pub(super) const fn of_notify(kind: NotifyKind) -> Self {
        match kind {
            NotifyKind::Mailbox => Self::MailboxKey,
            NotifyKind::Intro => Self::Membership,
        }
    }
}
