// SPDX-License-Identifier: AGPL-3.0-only
//! The session bus address (ADR 0008 section 2.3 rule 7): which local
//! sockets the adapter may open, decided before any socket exists.
//!
//! The T1 value crosses the bus in clear (plain session, the residual of ADR 0008
//! section 2.3 rule 7 (b)), so a transport that leaves the machine must be
//! unreachable. This parser is the adapter's own: `zbus::Address` takes one entry
//! only and misreads a mixed address. Every `;` entry must be `unix:` with exactly
//! one `path=` or `abstract=` and at most one `guid=`, percent-decoded per the
//! D-Bus specification; anything else refuses the whole address.
//!
//! An unset address means the user bus socket, by this module's own resolution
//! (`$XDG_RUNTIME_DIR/bus`, else `/run/user/<euid>/bus`), never autolaunch. The
//! peer uid is checked on every socket by [`crate::open_checked_stream`].

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;

/// The variable the bus address comes from (D-Bus specification, "Well-known
/// message bus instances").
const SESSION_BUS_VARIABLE: &str = "DBUS_SESSION_BUS_ADDRESS";

/// The variable of the per-user runtime directory (XDG Base Directory).
const RUNTIME_DIRECTORY_VARIABLE: &str = "XDG_RUNTIME_DIR";

/// What the adapter reads from the process environment. Read at every port call
/// and never cached, so a session that starts later is found. Every socket it
/// names still passes the peer check of [`crate::open_checked_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusEnvironment {
    /// `DBUS_SESSION_BUS_ADDRESS`, when set; an empty value is a refused address.
    address: Option<OsString>,
    /// `XDG_RUNTIME_DIR`, when set and not empty.
    runtime_directory: Option<OsString>,
}

impl BusEnvironment {
    /// The environment of this process.
    #[must_use]
    pub fn of_process() -> Self {
        Self::at(
            std::env::var_os(SESSION_BUS_VARIABLE),
            std::env::var_os(RUNTIME_DIRECTORY_VARIABLE),
        )
    }

    /// The environment of a process whose `DBUS_SESSION_BUS_ADDRESS` is `address`
    /// and whose `XDG_RUNTIME_DIR` is `runtime_directory`; an empty runtime
    /// directory counts as unset, as in [`Self::of_process`].
    #[must_use]
    pub fn at(address: Option<OsString>, runtime_directory: Option<OsString>) -> Self {
        Self {
            address,
            runtime_directory: runtime_directory.filter(|directory| !directory.is_empty()),
        }
    }

    /// The sockets to try, in order, for the user `effective_uid`.
    pub(crate) fn targets(&self, effective_uid: u32) -> Result<Vec<SocketTarget>, AddressRefused> {
        match &self.address {
            Some(address) => parse_session_address(address),
            None => Ok(vec![self.user_bus_socket(effective_uid)]),
        }
    }

    fn user_bus_socket(&self, effective_uid: u32) -> SocketTarget {
        let directory = self.runtime_directory.as_ref().map_or_else(
            || PathBuf::from(format!("/run/user/{effective_uid}")),
            PathBuf::from,
        );
        SocketTarget::Path(directory.join("bus").into_os_string().into_vec())
    }
}

/// A local socket the adapter may connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SocketTarget {
    /// A socket file.
    Path(Vec<u8>),
    /// A name in the abstract namespace of the network namespace.
    Abstract(Vec<u8>),
}

/// The address names something other than local unix sockets. Carries nothing:
/// a bus address can hold a host name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddressRefused;

/// The sockets of `address`, in order, or a refusal of the whole address.
fn parse_session_address(address: &OsStr) -> Result<Vec<SocketTarget>, AddressRefused> {
    address
        .as_bytes()
        .split(|byte| *byte == b';')
        .map(parse_entry)
        .collect()
}

fn parse_entry(entry: &[u8]) -> Result<SocketTarget, AddressRefused> {
    let keys = entry.strip_prefix(b"unix:").ok_or(AddressRefused)?;
    let mut socket = None;
    let mut guid_seen = false;
    for pair in keys.split(|byte| *byte == b',') {
        let (key, value) = split_pair(pair)?;
        let decoded = decode_value(value)?;
        let target = match key {
            b"path" => SocketTarget::Path(decoded),
            b"abstract" => SocketTarget::Abstract(decoded),
            b"guid" if !guid_seen => {
                guid_seen = true;
                continue;
            }
            _ => return Err(AddressRefused),
        };
        if socket.replace(target).is_some() {
            return Err(AddressRefused);
        }
    }
    socket.ok_or(AddressRefused)
}

/// `key=value`, with a value that is not empty.
fn split_pair(pair: &[u8]) -> Result<(&[u8], &[u8]), AddressRefused> {
    let separator = pair
        .iter()
        .position(|byte| *byte == b'=')
        .ok_or(AddressRefused)?;
    let (key, value) = (&pair[..separator], &pair[separator + 1..]);
    if value.is_empty() {
        return Err(AddressRefused);
    }
    Ok((key, value))
}

/// The value with its `%xx` escapes decoded. Any other byte must be one that the
/// D-Bus specification lets stand unescaped.
fn decode_value(value: &[u8]) -> Result<Vec<u8>, AddressRefused> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let high = bytes.next().and_then(hex_value).ok_or(AddressRefused)?;
                let low = bytes.next().and_then(hex_value).ok_or(AddressRefused)?;
                decoded.push(high * 16 + low);
            }
            b'-' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_' | b'/' | b'\\' | b'.' | b'*' => {
                decoded.push(byte);
            }
            _ => return Err(AddressRefused),
        }
    }
    Ok(decoded)
}

/// The value of one hexadecimal digit, in either case.
fn hex_value(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(address: &str) -> Result<Vec<SocketTarget>, AddressRefused> {
        parse_session_address(OsStr::new(address))
    }

    fn path(text: &str) -> SocketTarget {
        SocketTarget::Path(text.as_bytes().to_vec())
    }

    #[test]
    fn session_bus_address_must_be_unix_in_every_entry() {
        for refused in [
            "",
            "tcp:host=h,port=1",
            "nonce-tcp:host=h,port=1,noncefile=/f",
            "unixexec:path=/bin/sh",
            "autolaunch:",
            "launchd:env=X",
            "unix:path=/x;tcp:host=h,port=1",
            "tcp:host=h,port=1;unix:path=/x",
            "UNIX:path=/x",
            " unix:path=/x",
            "unix:path=",
            "unix:abstract=",
            "unix:",
            "unix:path=/x;",
            "unix:dir=/tmp",
            "unix:tmpdir=/tmp",
            "unix:runtime=yes",
            "unix:path=/x,abstract=/y",
            "unix:path=/x,path=/y",
            "unix:path=/x,guid=a,guid=b",
            "unix:path=/x,other=y",
            "unix:path=/x%2",
            "unix:path=/x%zz",
            "unix:path=/a b",
        ] {
            assert_eq!(parse(refused), Err(AddressRefused), "{refused:?}");
        }

        assert_eq!(parse("unix:path=/x"), Ok(vec![path("/x")]));
        assert_eq!(
            parse("unix:abstract=/tmp/dbus-1"),
            Ok(vec![SocketTarget::Abstract(b"/tmp/dbus-1".to_vec())])
        );
        assert_eq!(parse("unix:path=/x,guid=00ff"), Ok(vec![path("/x")]));
        assert_eq!(parse("unix:guid=00ff,path=/x"), Ok(vec![path("/x")]));
        assert_eq!(
            parse("unix:path=/x;unix:path=/y"),
            Ok(vec![path("/x"), path("/y")])
        );
        assert_eq!(parse("unix:path=/a%20b"), Ok(vec![path("/a b")]));
        assert_eq!(parse("unix:path=/a%2fb"), Ok(vec![path("/a/b")]));
        assert_eq!(parse("unix:path=/a%2Fb%41"), Ok(vec![path("/a/bA")]));
    }

    #[test]
    fn an_unset_address_means_the_user_bus_socket_of_this_uid() {
        let unset = BusEnvironment::at(None, None);
        assert_eq!(unset.targets(1234), Ok(vec![path("/run/user/1234/bus")]));

        let with_directory = BusEnvironment::at(None, Some(OsString::from("/custom")));
        assert_eq!(with_directory.targets(1234), Ok(vec![path("/custom/bus")]));
    }

    #[test]
    fn an_empty_runtime_directory_counts_as_unset() {
        let empty = BusEnvironment::at(None, Some(OsString::new()));
        assert_eq!(empty.targets(1234), Ok(vec![path("/run/user/1234/bus")]));
    }

    #[test]
    fn an_empty_address_is_refused_not_unset() {
        let empty = BusEnvironment::at(Some(OsString::new()), None);
        assert_eq!(empty.targets(1234), Err(AddressRefused));
    }

    #[test]
    fn a_non_utf8_address_is_refused() {
        let raw = OsString::from_vec(b"unix:path=/\xff".to_vec());
        assert_eq!(parse_session_address(&raw), Err(AddressRefused));
    }
}
