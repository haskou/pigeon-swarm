// SPDX-License-Identifier: AGPL-3.0-only
//! The class of one connection of the public instance (ADR 0034 section 2.4),
//! as a pure state that the connection handler drives: which inbound protocols
//! it offers, what becomes of a stream whose negotiation finished, whether a
//! stream another behaviour wants to open may open, and what the deadline does.
//! The class is decided here, per connection, from the direction of the
//! connection and the first stream, never from a field the peer sends. This
//! node has the node and the client class; the DHT-only class comes with the
//! first Kademlia client dial of the public instance. Every function that
//! matches a state enum denies `clippy::wildcard_enum_match_arm`, so a new
//! state is a compile error at every use.

use libp2p::{core::Endpoint, dcutr, identify};
use pigeon_net::{
    directory::codec::protocol as directory_protocol, mailbox_v1::protocol as mailbox_v1_protocol,
};
use pigeon_proto::mailbox_v1::notify::NotifyKind;

use super::codec::PROTOCOL_ID;
use crate::connection_gate::ConnectionPath;

/// The class of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionClass {
    /// No proof and no client stream yet.
    Undecided,
    /// The proof exchange is running and has not verified yet.
    NodePending,
    /// A proof verified on this connection: every protocol.
    Node,
    /// An inbound connection whose first stream is a client protocol: only
    /// client protocols.
    Client,
    /// Refused or past its deadline; the connection is being closed.
    Closed,
}

impl ConnectionClass {
    /// Whether a connection of this class, `None` for a connection the gate does
    /// not hold, carries the privileges of a node: the replica treatment and the
    /// request-rate exemption of a configured peer. Only a proof that verified on
    /// the connection gives them (ADR 0034 section 2.5).
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn holds_node_privileges(class: Option<Self>) -> bool {
        match class {
            Some(Self::Node) => true,
            Some(Self::Undecided | Self::NodePending | Self::Client | Self::Closed) | None => false,
        }
    }
}

/// Which end of the proof exchange this node is on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofRole {
    /// The initiator of the security handshake: opens the proof stream.
    Opens,
    /// The responder: reads the dialer's proof and answers with its own.
    Answers,
}

/// The proof role of this node from its security role on the connection. The
/// security role is the endpoint after any `role_override`: a hole-punch dial
/// arrives with `Listener` (ADR 0034 section 2.4).
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub const fn proof_role(security_role: Endpoint) -> ProofRole {
    match security_role {
        Endpoint::Dialer => ProofRole::Opens,
        Endpoint::Listener => ProofRole::Answers,
    }
}

/// What a protocol id is, for the class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// `/pigeon/node-proof/1`.
    Proof,
    /// A protocol a client opens on its connection to a node (ADR 0018 section
    /// 3.3; ADR 0036 section 2.2).
    Client,
    /// Identify and Identify push, which a relayed connection carries beside the proof.
    Identify,
    /// The exchange in which two nodes agree on a direct connection.
    HolePunch,
    /// Everything else: Kademlia, the relay, an unknown id.
    Other,
}

/// The kind of the protocol `id`.
#[must_use]
pub fn stream_kind(id: &str) -> StreamKind {
    if id == PROTOCOL_ID {
        StreamKind::Proof
    } else if is_client_protocol(id) {
        StreamKind::Client
    } else if id == identify::PROTOCOL_NAME.as_ref() || id == identify::PUSH_PROTOCOL_NAME.as_ref()
    {
        StreamKind::Identify
    } else if id == dcutr::PROTOCOL_NAME.as_ref() {
        StreamKind::HolePunch
    } else {
        StreamKind::Other
    }
}

/// Whether `id` is a request-response or notify protocol of a client: the ids
/// of the codecs of `pigeon-net` and of ADR 0036, so the list has one source.
fn is_client_protocol(id: &str) -> bool {
    id == mailbox_v1_protocol().as_ref()
        || id == directory_protocol().as_ref()
        || NotifyKind::ALL
            .iter()
            .any(|kind| kind.protocol_name() == id)
}

/// What becomes of an inbound stream whose negotiation finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound {
    /// Handed to its behaviour (or to the proof exchange).
    Forward,
    /// Kept, unread, until the proof exchange of this node has verified: the
    /// stream of a peer that this node dialed and that verified this node
    /// first. Dropped if the exchange fails.
    Hold,
    /// Dropped; the connection stays.
    Refuse,
    /// Dropped, and the connection is closed.
    Close,
}

/// What becomes of an outbound stream that another behaviour asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outbound {
    /// Opened now.
    Open,
    /// Kept until the class is decided.
    Hold,
    /// Never opened.
    Drop,
}

/// The class state of one connection. What each class does:
///
/// | class | offers inbound | proof stream | client stream | other stream | outbound | deadline |
/// |---|---|---|---|---|---|---|
/// | undecided, inbound | proof, client | pending | client class | close | hold | close |
/// | undecided, dialer role | nothing | close | close | close | hold | close |
/// | undecided, listener role of an outbound connection | proof | pending | close | close | hold | close |
/// | pending, proof role opens | client, other | refuse | hold | hold | hold | close |
/// | pending, proof role answers | nothing | refuse | refuse | refuse | hold | close |
/// | node | client, other | refuse | forward | forward | open | none |
/// | client | client | refuse | forward | refuse | drop | none |
/// | closed | nothing | refuse | refuse | refuse | drop | none |
///
/// A connection through a relay carries the proof, Identify and the hole punch and nothing
/// else: what the table offers, holds, forwards or opens of another kind is refused or dropped
/// there. The hole punch runs on no direct connection, and only the end that answers the proof
/// opens it, which is the node that was asked. A client stream or any other first stream closes
/// a relayed connection, and it never gets the client class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassState {
    inbound_connection: bool,
    role: ProofRole,
    path: ConnectionPath,
    class: ConnectionClass,
}

impl ClassState {
    /// A connection that was just established: `inbound_connection` is whether
    /// the remote end dialed this node, `role` the proof role of this end, `path` whether
    /// the connection runs through a relay.
    #[must_use]
    pub const fn new(inbound_connection: bool, role: ProofRole, path: ConnectionPath) -> Self {
        Self {
            inbound_connection,
            role,
            path,
            class: ConnectionClass::Undecided,
        }
    }

    /// The class now.
    #[must_use]
    pub const fn class(&self) -> ConnectionClass {
        self.class
    }

    /// The proof role of this end.
    #[must_use]
    pub const fn role(&self) -> ProofRole {
        self.role
    }

    /// Whether the connection runs through a relay.
    #[must_use]
    pub const fn path(&self) -> ConnectionPath {
        self.path
    }

    /// Whether a connection with this path carries streams of `kind` at all that the end with
    /// the proof role `opener` opens: the closed list of a relayed connection, and where the
    /// hole punch runs.
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn path_carries(self, kind: StreamKind, opener: ProofRole) -> bool {
        match (self.path, kind) {
            (
                ConnectionPath::Direct,
                StreamKind::Proof | StreamKind::Client | StreamKind::Identify | StreamKind::Other,
            )
            | (ConnectionPath::Relayed, StreamKind::Proof | StreamKind::Identify) => true,
            (ConnectionPath::Relayed, StreamKind::HolePunch) => match opener {
                ProofRole::Answers => true,
                ProofRole::Opens => false,
            },
            (ConnectionPath::Direct, StreamKind::HolePunch)
            | (ConnectionPath::Relayed, StreamKind::Client | StreamKind::Other) => false,
        }
    }

    /// Whether the peer may open streams of `kind` on a connection with this path.
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn path_takes(self, kind: StreamKind) -> bool {
        let peer = match self.role {
            ProofRole::Opens => ProofRole::Answers,
            ProofRole::Answers => ProofRole::Opens,
        };
        self.path_carries(kind, peer)
    }

    /// Whether the handler offers protocols of `kind` to a new inbound stream.
    #[must_use]
    pub const fn listens_for(&self, kind: StreamKind) -> bool {
        self.path_takes(kind) && self.class_listens_for(kind)
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    const fn class_listens_for(self, kind: StreamKind) -> bool {
        match self.class {
            ConnectionClass::Undecided => match (self.role, kind) {
                (ProofRole::Answers, StreamKind::Proof) => true,
                (ProofRole::Answers, StreamKind::Client) => self.inbound_connection,
                (
                    ProofRole::Answers,
                    StreamKind::Identify | StreamKind::HolePunch | StreamKind::Other,
                )
                | (
                    ProofRole::Opens,
                    StreamKind::Proof
                    | StreamKind::Client
                    | StreamKind::Identify
                    | StreamKind::HolePunch
                    | StreamKind::Other,
                ) => false,
            },
            // The peer verified this node's proof, or will: its streams are
            // taken and held until this node's own exchange ends.
            ConnectionClass::NodePending => match (self.role, kind) {
                (
                    ProofRole::Opens,
                    StreamKind::Client
                    | StreamKind::Identify
                    | StreamKind::HolePunch
                    | StreamKind::Other,
                ) => true,
                (ProofRole::Opens, StreamKind::Proof)
                | (
                    ProofRole::Answers,
                    StreamKind::Proof
                    | StreamKind::Client
                    | StreamKind::Identify
                    | StreamKind::HolePunch
                    | StreamKind::Other,
                ) => false,
            },
            ConnectionClass::Node => match kind {
                StreamKind::Client
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other => true,
                StreamKind::Proof => false,
            },
            ConnectionClass::Client => match kind {
                StreamKind::Client => true,
                StreamKind::Proof
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other => false,
            },
            ConnectionClass::Closed => false,
        }
    }

    /// An inbound stream of `kind` finished its negotiation: its fate, and the
    /// class change it makes. The stream may have been negotiated under an
    /// earlier class, so every stream is judged again here.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn on_inbound(&mut self, kind: StreamKind) -> Inbound {
        let fate = self.class_on_inbound(kind);
        match fate {
            Inbound::Forward | Inbound::Hold if !self.path_takes(kind) => Inbound::Refuse,
            Inbound::Forward | Inbound::Hold | Inbound::Refuse | Inbound::Close => fate,
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    const fn class_on_inbound(&mut self, kind: StreamKind) -> Inbound {
        match self.class {
            ConnectionClass::Undecided => self.first_stream(kind),
            ConnectionClass::NodePending => match (self.role, kind) {
                (
                    ProofRole::Opens,
                    StreamKind::Client
                    | StreamKind::Identify
                    | StreamKind::HolePunch
                    | StreamKind::Other,
                ) => Inbound::Hold,
                (ProofRole::Opens, StreamKind::Proof)
                | (
                    ProofRole::Answers,
                    StreamKind::Proof
                    | StreamKind::Client
                    | StreamKind::Identify
                    | StreamKind::HolePunch
                    | StreamKind::Other,
                ) => Inbound::Refuse,
            },
            ConnectionClass::Node => match kind {
                StreamKind::Client
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other => Inbound::Forward,
                StreamKind::Proof => Inbound::Refuse,
            },
            ConnectionClass::Client => match kind {
                StreamKind::Client => Inbound::Forward,
                StreamKind::Proof
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other => Inbound::Refuse,
            },
            ConnectionClass::Closed => Inbound::Refuse,
        }
    }

    /// The first stream of an undecided connection decides its class.
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn first_stream(&mut self, kind: StreamKind) -> Inbound {
        match (self.role, kind) {
            (ProofRole::Answers, StreamKind::Proof) => {
                self.class = ConnectionClass::NodePending;
                Inbound::Forward
            }
            (ProofRole::Answers, StreamKind::Client)
                if self.inbound_connection && self.path_takes(kind) =>
            {
                self.class = ConnectionClass::Client;
                Inbound::Forward
            }
            (
                ProofRole::Answers,
                StreamKind::Client
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other,
            )
            | (
                ProofRole::Opens,
                StreamKind::Proof
                | StreamKind::Client
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other,
            ) => {
                self.class = ConnectionClass::Closed;
                Inbound::Close
            }
        }
    }

    /// Another behaviour asks for an outbound stream of `kind`. A relayed connection opens
    /// none but those of Identify and, at the node that was asked, of the hole punch. The
    /// proof stream is not asked for here: the handler opens the one there is.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn on_outbound(&self, kind: StreamKind) -> Outbound {
        match self.class {
            ConnectionClass::Undecided | ConnectionClass::NodePending => Outbound::Hold,
            ConnectionClass::Node => match kind {
                StreamKind::Client
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other
                    if self.path_carries(kind, self.role) =>
                {
                    Outbound::Open
                }
                StreamKind::Proof
                | StreamKind::Client
                | StreamKind::Identify
                | StreamKind::HolePunch
                | StreamKind::Other => Outbound::Drop,
            },
            ConnectionClass::Client | ConnectionClass::Closed => Outbound::Drop,
        }
    }

    /// This node opened the proof stream (proof role `Opens`).
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn on_proof_opened(&mut self) {
        match (self.class, self.role) {
            (ConnectionClass::Undecided, ProofRole::Opens) => {
                self.class = ConnectionClass::NodePending;
            }
            (ConnectionClass::Undecided, ProofRole::Answers)
            | (
                ConnectionClass::NodePending
                | ConnectionClass::Node
                | ConnectionClass::Client
                | ConnectionClass::Closed,
                ProofRole::Opens | ProofRole::Answers,
            ) => {}
        }
    }

    /// The proof exchange ended: `verified`, or refused.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn on_proof(&mut self, verified: bool) {
        match self.class {
            ConnectionClass::NodePending => {
                self.class = if verified {
                    ConnectionClass::Node
                } else {
                    ConnectionClass::Closed
                };
            }
            ConnectionClass::Undecided
            | ConnectionClass::Node
            | ConnectionClass::Client
            | ConnectionClass::Closed => {}
        }
    }

    /// The deadline passed; `true` means close the connection now.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn on_deadline(&mut self) -> bool {
        match self.class {
            ConnectionClass::Undecided | ConnectionClass::NodePending => {
                self.class = ConnectionClass::Closed;
                true
            }
            ConnectionClass::Node | ConnectionClass::Client | ConnectionClass::Closed => false,
        }
    }
}

#[cfg(test)]
mod tests;
