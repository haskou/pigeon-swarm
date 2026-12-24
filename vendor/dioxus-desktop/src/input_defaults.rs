//! Pigeon Swarm patch: AppKit keeps persistent state of an app between launches, and adds Edit
//! menu items and fill panels that put text into a field from other parts of the system
//! (Dictation, Emoji & Symbols, AutoFill) and may add Writing Tools, which reads a field. A user
//! default switches each addition off. With the default for the state, AppKit reads no stored
//! state, and writes new state to a folder in the temporary directory. The values are set in the
//! volatile argument domain, which wins over every stored default, before AppKit starts.

/// The defaults set before the event loop is built, with the value each one gets.
pub(crate) const PINNED: [(&str, bool); 8] = [
    ("ApplePersistenceIgnoreState", true),
    ("NSDisabledDictationMenuItem", true),
    ("NSDisabledCharacterPaletteMenuItem", true),
    ("NSAutoFillSystemInsertMenuEnabled", false),
    ("NSAutoFillHeuristicsEnabled", false),
    ("NSAutoFillPanelEnabled", false),
    ("NSCreditCardAutoFillEnabled", false),
    ("NSMenuDoesNotAutomaticallyInsertWritingToolsItems", true),
];

/// Sets every default of [`PINNED`] in the argument domain, kept with what the domain already
/// holds. Other platforms have no such defaults.
#[cfg(target_os = "macos")]
#[allow(deprecated)]
pub(crate) fn pin() {
    use cocoa::base::{id, nil};
    use cocoa::foundation::NSString;
    use objc::{class, msg_send, sel, sel_impl};

    unsafe {
        let defaults: id = msg_send![class!(NSUserDefaults), standardUserDefaults];
        let name = NSString::alloc(nil).init_str("NSArgumentDomain");
        let held: id = msg_send![defaults, volatileDomainForName: name];
        let domain: id = if held == nil {
            msg_send![class!(NSMutableDictionary), dictionary]
        } else {
            let copy: id = msg_send![held, mutableCopy];
            msg_send![copy, autorelease]
        };
        for (key, value) in PINNED {
            let number: id = msg_send![class!(NSNumber), numberWithBool: value];
            let key = NSString::alloc(nil).init_str(key);
            let _: () = msg_send![domain, setObject: number forKey: key];
        }
        let _: () = msg_send![defaults, setVolatileDomain: domain forName: name];
    }
}

/// Other platforms have no such defaults.
#[cfg(not(target_os = "macos"))]
pub(crate) fn pin() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    #[allow(deprecated)]
    fn every_pinned_default_reads_back_with_its_value_over_a_registered_one() {
        use cocoa::base::{id, nil, BOOL, NO, YES};
        use cocoa::foundation::NSString;
        use objc::{class, msg_send, sel, sel_impl};

        unsafe {
            let defaults: id = msg_send![class!(NSUserDefaults), standardUserDefaults];
            // A registered value says the opposite of every pin. (Stored values: measured in the
            // bundled harness, the argument domain is searched first.)
            let stored: id = msg_send![class!(NSMutableDictionary), dictionary];
            for (key, value) in PINNED {
                let number: id =
                    msg_send![class!(NSNumber), numberWithBool: if value { NO } else { YES }];
                let _: () =
                    msg_send![stored, setObject: number forKey: NSString::alloc(nil).init_str(key)];
            }
            let _: () = msg_send![defaults, registerDefaults: stored];
            pin();
            for (key, value) in PINNED {
                let read: BOOL =
                    msg_send![defaults, boolForKey: NSString::alloc(nil).init_str(key)];
                assert_eq!(read == YES, value, "{key}");
            }
        }
    }

    #[test]
    fn appkit_reads_no_stored_state_of_the_app() {
        // AppKit reads no stored state, and writes new state to a folder in the temporary
        // directory. (Bundled harness, after a crash: without the pin four launches stopped before
        // the page and one went through; with it they went through.)
        assert!(PINNED.contains(&("ApplePersistenceIgnoreState", true)));
    }

    #[test]
    fn the_launch_pins_the_defaults_before_the_event_loop_is_built() {
        let launch = include_str!("launch.rs");
        let start = launch.find("pub fn launch_virtual_dom_blocking(").unwrap();
        let body = &launch[start..];
        let pin = body.find("    crate::input_defaults::pin();\n").unwrap();
        let build = body.find("App::new(desktop_config, virtual_dom)").unwrap();
        assert!(pin < build);
    }
}
