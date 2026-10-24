// SPDX-License-Identifier: AGPL-3.0-only
//! A trait named by the invocation, not by the macro body: the body is
//! refused, since the guard does not expand the call.

macro_rules! by_path_fragment {
    ($tr:path, $t:ty) => {
        impl $tr for $t {}
    };
}

macro_rules! by_crate_fragment {
    ($tr:ident, $t:ty) => {
        impl $crate::$tr for $t {}
    };
}

macro_rules! by_group {
    ($a:ident, $t:ty) => {
        impl [<$a Core>] for $t {}
    };
}

macro_rules! plain_traits {
    ($t:ty) => {
        impl Clone for $t {}
        impl $crate::Marker for $t {}
        impl From<$t> for Wrapped {}
        impl<$t> Other for $t where $t: Copy {}
    };
}

by_path_fragment!(rand_core::RngCore, Fragmented);
