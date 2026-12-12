// SPDX-License-Identifier: AGPL-3.0-only
//! Why a bus operation stopped, as the bus sees it (ADR 0008 section 2.7; names
//! measured on `gnome-keyring` 42.1 and `dbus-daemon` 1.14.10). An error of
//! `zbus` keeps its D-Bus error name only, never its description, message or
//! body. What a failure means for the port is the error table of
//! `pigeon-platform`.

use std::io;

/// The bus has no such service (activation found nothing).
pub(crate) const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
/// The name has no owner.
pub(crate) const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";
/// The object is gone: `gnome-keyring` answers this for a deleted item, and for
/// a first `SearchItems` that races the record of its caller ([`crate::FirstCall`]).
pub const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// Why a bus operation stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusError {
    /// No usable bus here: a refused address, no socket, a refused connection, or
    /// a socket of another uid.
    NoBus,
    /// The peer did not answer in time, or the backlog is full.
    Stalled,
    /// The service answered with this D-Bus error name; nothing else of the reply.
    Named(String),
    /// The owner the operation was pinned to left the bus mid-operation: a call
    /// to its unique name, or a repeat of a first call, answered `ServiceUnknown`
    /// or `NameHasNoOwner`. The Secret Service was there a call ago.
    OwnerLeft,
    /// The peer cannot be told from another user: this client runs as the kernel
    /// overflow uid, or the overflow uid file cannot be read.
    PeerUncheckable,
    /// Anything else: an I/O error, a malformed reply, a new `zbus` error, a
    /// refused worker thread or a panic inside the bus client.
    Unclassified,
    /// A first `SearchItems` still answered the race error after its repeats
    /// ([`crate::FirstCall::ServiceSearch`]); never an absent item.
    SearchRaceExhausted,
}

impl BusError {
    /// What an error of `zbus` means here. Keeps the error name only: never its
    /// description, message or `Debug` form.
    pub(crate) fn of_zbus_error(error: &zbus::Error) -> Self {
        match error {
            zbus::Error::FDO(inner) => {
                Self::Named(zbus::DBusError::name(inner.as_ref()).to_string())
            }
            zbus::Error::MethodError(name, _, _) => Self::Named(name.to_string()),
            zbus::Error::InputOutput(inner) if inner.kind() == io::ErrorKind::TimedOut => {
                Self::Stalled
            }
            _ => Self::Unclassified,
        }
    }
}

/// Whether the D-Bus error `name` says that no one owns the service: the bus
/// has no such service, or the name has no owner.
#[must_use]
pub fn is_a_missing_service(name: &str) -> bool {
    name == SERVICE_UNKNOWN || name == NAME_HAS_NO_OWNER
}

/// The failure of a call sent to the pinned owner: a missing service there means
/// the owner left ([`BusError::OwnerLeft`]), not that there is no service.
/// Any other failure is kept as it is.
pub(crate) fn failure_of_a_pinned_call(failure: BusError) -> BusError {
    match failure {
        BusError::Named(name) if is_a_missing_service(&name) => BusError::OwnerLeft,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use zbus::Message;

    use super::*;

    const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";

    fn named(name: &str) -> BusError {
        BusError::Named(name.to_owned())
    }

    fn method_error(name: &str) -> zbus::Error {
        let call = Message::method_call("/", "Probe")
            .destination(":1.2")
            .build(&())
            .expect("a valid message");
        let reply = Message::error(&call.header(), name)
            .build(&("detail that must not travel",))
            .expect("a valid reply");
        zbus::Error::MethodError(
            name.try_into().expect("a valid name"),
            Some("detail that must not travel".to_owned()),
            reply,
        )
    }

    #[test]
    fn only_the_two_missing_service_names_say_no_one_owns_the_service() {
        assert!(is_a_missing_service(SERVICE_UNKNOWN));
        assert!(is_a_missing_service(NAME_HAS_NO_OWNER));
        for other in [UNKNOWN_METHOD, IS_LOCKED, "", "org.freedesktop.DBus.Error"] {
            assert!(!is_a_missing_service(other), "{other:?}");
        }
    }

    #[test]
    fn a_missing_service_on_a_pinned_call_is_an_owner_that_left() {
        for name in [SERVICE_UNKNOWN, NAME_HAS_NO_OWNER] {
            assert_eq!(failure_of_a_pinned_call(named(name)), BusError::OwnerLeft);
        }
        for kept in [named(IS_LOCKED), named(UNKNOWN_METHOD), BusError::Stalled] {
            assert_eq!(failure_of_a_pinned_call(kept.clone()), kept);
        }
    }

    #[test]
    fn every_other_zbus_error_is_unclassified() {
        for error in [
            zbus::Error::InvalidReply,
            zbus::Error::Handshake("no".to_owned()),
            zbus::Error::InputOutput(Arc::new(io::Error::other("no"))),
        ] {
            assert_eq!(BusError::of_zbus_error(&error), BusError::Unclassified);
        }
    }

    #[test]
    fn a_timed_out_call_is_stalled() {
        let timed_out =
            zbus::Error::InputOutput(Arc::new(io::Error::from(io::ErrorKind::TimedOut)));
        assert_eq!(BusError::of_zbus_error(&timed_out), BusError::Stalled);
    }

    #[test]
    fn an_fdo_error_and_a_method_error_of_one_name_classify_alike() {
        let fdo = zbus::Error::FDO(Box::new(zbus::fdo::Error::ServiceUnknown(
            "detail".to_owned(),
        )));
        let method = method_error(SERVICE_UNKNOWN);
        assert_eq!(BusError::of_zbus_error(&fdo), named(SERVICE_UNKNOWN));
        assert_eq!(BusError::of_zbus_error(&method), named(SERVICE_UNKNOWN));
    }

    #[test]
    fn an_object_gone_error_keeps_its_name() {
        let gone = zbus::Error::FDO(Box::new(zbus::fdo::Error::UnknownMethod("gone".to_owned())));
        assert_eq!(BusError::of_zbus_error(&gone), named(UNKNOWN_METHOD));
    }

    #[test]
    fn a_failure_keeps_the_name_and_drops_the_detail() {
        let failure = BusError::of_zbus_error(&method_error(IS_LOCKED));
        assert_eq!(failure, named(IS_LOCKED));
        assert!(!format!("{failure:?}").contains("detail"));
    }
}
