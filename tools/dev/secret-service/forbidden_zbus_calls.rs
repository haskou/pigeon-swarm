// SPDX-License-Identifier: AGPL-3.0-only
//! The negative control of the `zbus`, `rustix` and `nix` bans of
//! `crates/platform/clippy.toml`: every entry is named here, and nine entries a
//! second time in another shape (a `use` rename, a type alias, a `<T>::` path, a function
//! value, a full path).
//! `ban-control.sh` copies this file into a crate of its own, outside the workspace,
//! runs the lint on it and compares what fires with its table. No member builds it.

mod forbidden {
    use std::io::IoSliceMut;
    use std::mem::MaybeUninit;
    use std::net::TcpStream;
    use std::os::unix::net::UnixStream;

    use nix::sys::socket::setsockopt;
    use nix::sys::socket::setsockopt as renamed_setsockopt;
    use nix::sys::socket::sockopt::PassCred;
    use rustix::net::sockopt::set_socket_passcred;
    use rustix::net::sockopt::set_socket_passcred as renamed_passcred;
    use rustix::net::sockopt::socket_peercred;
    use rustix::net::sockopt::socket_peercred as renamed_peercred;
    use rustix::net::{RecvAncillaryBuffer, RecvFlags, recvmsg};
    use zbus::address::Address;
    use zbus::connection::Builder;
    use zbus::connection::Builder as RenamedBuilder;
    use zbus::connection::socket::BoxedSplit;
    use zbus::fdo::ConnectionCredentials;
    use zbus::{Connection, Message};

    type AliasedBuilder<'a> = Builder<'a>;

    /// One plain call per entry.
    pub fn every_entry(
        stream: UnixStream,
        sockets: [BoxedSplit; 2],
        (tcp, tcp_peer): (TcpStream, &TcpStream),
        connection: &Connection,
        message: &Message,
    ) {
        let [first, second] = sockets;
        drop(Builder::session());
        drop(Builder::system());
        drop(Builder::address("unix:path=/x"));
        drop(Builder::tcp_stream(tcp));
        drop(Builder::socket(first));
        drop(Builder::authenticated_socket(second, "a guid"));
        drop(socket_peercred(&stream));
        drop(Builder::unix_stream(stream));
        drop(Connection::session());
        drop(Connection::system());
        drop(connection.call_method(Some("a.b"), "/", Some("a.b"), "Method", &()));
        drop(connection.send(message));
        drop(connection.send_all(std::slice::from_ref(message)));
        drop(Address::session());
        drop(Address::system());
        drop(connection.peer_creds());
        drop(ConnectionCredentials::from_socket(tcp_peer));
        drop(ConnectionCredentials::of_peer(tcp_peer));
    }

    /// One plain call per entry that turns `SCM_CREDENTIALS` on or reads it.
    pub fn credential_messages(stream: &UnixStream) {
        drop(set_socket_passcred(stream, true));
        drop(setsockopt(stream, PassCred, &true));
        let mut bytes = [0_u8; 8];
        let mut space = [MaybeUninit::<u8>::uninit(); 64];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        drop(recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            RecvFlags::empty(),
        ));
    }

    /// The other ways to name a credential entry.
    pub fn other_credential_shapes(stream: &UnixStream) {
        drop(renamed_passcred(stream, true));
        drop(renamed_setsockopt(stream, PassCred, &true));
        let mut bytes = [0_u8; 8];
        let mut space = [MaybeUninit::<u8>::uninit(); 64];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        drop(rustix::net::recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            RecvFlags::empty(),
        ));
    }

    /// The other ways to name an entry.
    pub fn other_shapes(stream: UnixStream) {
        drop(RenamedBuilder::session());
        drop(AliasedBuilder::system());
        drop(<Builder<'_>>::address("unix:path=/x"));
        drop(renamed_peercred(&stream));
        drop(<Connection>::peer_creds);
        let as_a_value: fn(UnixStream) -> Builder<'static> = Builder::unix_stream;
        drop(as_a_value(stream));
    }
}

fn main() {
    drop(forbidden::every_entry);
    drop(forbidden::other_shapes);
    drop(forbidden::credential_messages);
    drop(forbidden::other_credential_shapes);
}
