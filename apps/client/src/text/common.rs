// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the words shared by several screens and by the shared components.

/// Words that several screens use.
pub mod words {
    use crate::text::key::group;

    group! {
        BACK = "common-back";
        CONTINUE = "common-continue";
        CANCEL_SETUP = "common-cancel-setup";
        TRY_AGAIN = "common-try-again";
        SHOW_PASSWORD = "common-show-password";
    }
}

/// The names of the controls of the shared components.
pub mod controls {
    use crate::text::key::group;

    group! {
        SHOW = "common-show";
        HIDE = "common-hide";
        CLOSE = "common-close";
    }
}

/// The marker of a part that is not built, and the notice of a development build.
pub mod marker {
    use crate::text::key::group;

    group! {
        NOT_BUILT = "common-not-built";
        NOT_BUILT_LABEL(Named) = "common-not-built-label";
        DEV_BUILD_NOTICE = "common-dev-build-notice";
    }
}

/// The window of the client.
pub mod window {
    use crate::text::key::group;

    group! {
        TITLE = "common-window-title";
    }
}

/// The menu bar of macOS: the two titles and the items. The words only: which
/// items there are is fixed in the runtime copy.
pub mod menu {
    use crate::text::key::group;

    group! {
        WINDOW = "common-menu-window";
        FULLSCREEN = "common-menu-fullscreen";
        HIDE = "common-menu-hide";
        HIDE_OTHERS = "common-menu-hide-others";
        SHOW_ALL = "common-menu-show-all";
        ZOOM = "common-menu-zoom";
        MINIMIZE = "common-menu-minimize";
        CLOSE_WINDOW = "common-menu-close-window";
        QUIT = "common-menu-quit";
        EDIT = "common-menu-edit";
        UNDO = "common-menu-undo";
        REDO = "common-menu-redo";
        CUT = "common-menu-cut";
        COPY = "common-menu-copy";
        PASTE = "common-menu-paste";
        SELECT_ALL = "common-menu-select-all";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    words::ALL,
    controls::ALL,
    marker::ALL,
    window::ALL,
    menu::ALL,
];
