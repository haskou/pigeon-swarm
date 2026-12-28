//! Pigeon Swarm patch (macOS): WebKit features switched off on the preferences of the webview
//! right after it is built. The policy (CSP) does not govern them: a `link rel=preconnect`
//! opened a TCP connection to a host outside the policy on WKWebView (measured), and WebRTC
//! traffic is outside `connect-src`. The page scripts that could reach them are the two constant
//! scripts of this copy; this is the second line.
//!
//! The switch is WebKit's `_WKFeature` interface of `WKPreferences` (not public API); a feature
//! or selector this macOS does not have is skipped and named in the answer.

// `cocoa` marks its types deprecated in favour of `objc2`; the macOS block of `webview.rs` allows
// the same.
#![allow(deprecated)]

use cocoa::base::id;

/// The features switched off, by their WebKit key.
pub(crate) const OFF: [&str; 7] = [
    "LinkPreconnect",
    "LinkPreconnectEarlyHintsEnabled",
    "LinkPrefetchEnabled",
    "SpeculationRulesPrefetchEnabled",
    "PeerConnectionEnabled",
    "MediaDevicesEnabled",
    "BeaconAPIEnabled",
];

/// The name the answer of [`switch_off`] gives the DNS prefetch switch (`WKPreferences`
/// `_setDNSPrefetchingEnabled:`), which is not in WebKit's feature list. Kept as an extra line:
/// measured, it does not stop a `link rel=dns-prefetch` lookup once the webview exists.
pub(crate) const DNS_PREFETCH_KEY: &str = "DNSPrefetchingEnabled";

/// Switches every feature of [`OFF`], and DNS prefetch, off on `preferences` (a `WKPreferences`), going through
/// `features` (WebKit's list, `+[WKPreferences _features]`), then reads each one back. Answers
/// the keys that are not off afterwards.
///
/// # Safety
/// `preferences` and `features` are live objects of those kinds, on the main thread.
pub(crate) unsafe fn switch_off(preferences: id, features: id) -> Vec<&'static str> {
    use cocoa::base::{nil, BOOL, NO};
    use cocoa::foundation::NSString;
    use objc::{msg_send, sel, sel_impl};

    let can_set: BOOL = msg_send![preferences, respondsToSelector: sel!(_setEnabled:forFeature:)];
    let can_read: BOOL = msg_send![preferences, respondsToSelector: sel!(_isEnabledForFeature:)];
    let count: usize = if features == nil {
        0
    } else {
        msg_send![features, count]
    };
    let field = NSString::alloc(nil).init_str("key");
    let mut missing = Vec::new();
    for wanted in OFF {
        let mut off = false;
        for index in 0..count {
            let feature: id = msg_send![features, objectAtIndex: index];
            let key: id = msg_send![feature, valueForKey: field];
            if key == nil {
                continue;
            }
            let same: BOOL = msg_send![key, isEqualToString: NSString::alloc(nil).init_str(wanted)];
            if same == NO || can_set == NO || can_read == NO {
                continue;
            }
            let _: () = msg_send![preferences, _setEnabled: NO forFeature: feature];
            let on: BOOL = msg_send![preferences, _isEnabledForFeature: feature];
            off = on == NO;
        }
        if !off {
            missing.push(wanted);
        }
    }
    let can_set: BOOL =
        msg_send![preferences, respondsToSelector: sel!(_setDNSPrefetchingEnabled:)];
    let can_read: BOOL = msg_send![preferences, respondsToSelector: sel!(_dnsPrefetchingEnabled)];
    let mut off = false;
    if can_set != NO && can_read != NO {
        let _: () = msg_send![preferences, _setDNSPrefetchingEnabled: NO];
        let on: BOOL = msg_send![preferences, _dnsPrefetchingEnabled];
        off = on == NO;
    }
    if !off {
        missing.push(DNS_PREFETCH_KEY);
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;
    use cocoa::base::{nil, BOOL, NO, YES};
    use cocoa::foundation::NSString;
    use objc::declare::ClassDecl;
    use objc::runtime::{Class, Object, Sel};
    use objc::{class, msg_send, sel, sel_impl};
    use std::sync::Mutex;

    // WebKit objects can be made on the main thread only (a test thread is killed), so the test
    // gives `switch_off` a stand-in: features are dictionaries with a "key", as `valueForKey:`
    // reads both, and the preferences object records what it is told.
    static OFF_NOW: Mutex<Vec<String>> = Mutex::new(Vec::new());
    /// The stand-in's DNS prefetch switch, on as WebKit has it.
    static DNS_PREFETCH: Mutex<bool> = Mutex::new(true);
    /// The two tests share the stand-in's record, so they run one at a time.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    unsafe fn key_of(feature: id) -> String {
        let key: id = msg_send![feature, valueForKey: NSString::alloc(nil).init_str("key")];
        let bytes: *const std::os::raw::c_char = msg_send![key, UTF8String];
        std::ffi::CStr::from_ptr(bytes).to_str().unwrap().to_owned()
    }

    extern "C" fn set_enabled(_: &Object, _: Sel, on: BOOL, feature: id) {
        let key = unsafe { key_of(feature) };
        let mut off = OFF_NOW.lock().unwrap();
        off.retain(|held| *held != key);
        if on == NO {
            off.push(key);
        }
    }

    extern "C" fn is_enabled(_: &Object, _: Sel, feature: id) -> BOOL {
        let key = unsafe { key_of(feature) };
        if OFF_NOW.lock().unwrap().contains(&key) {
            NO
        } else {
            YES
        }
    }

    extern "C" fn set_dns_prefetch(_: &Object, _: Sel, on: BOOL) {
        *DNS_PREFETCH.lock().unwrap() = on != NO;
    }

    extern "C" fn dns_prefetch(_: &Object, _: Sel) -> BOOL {
        if *DNS_PREFETCH.lock().unwrap() {
            YES
        } else {
            NO
        }
    }

    fn stand_in() -> &'static Class {
        if let Some(class) = Class::get("PigeonPreferencesStandIn") {
            return class;
        }
        let mut decl = ClassDecl::new("PigeonPreferencesStandIn", class!(NSObject)).unwrap();
        unsafe {
            decl.add_method(
                sel!(_setEnabled:forFeature:),
                set_enabled as extern "C" fn(&Object, Sel, BOOL, id),
            );
            decl.add_method(
                sel!(_isEnabledForFeature:),
                is_enabled as extern "C" fn(&Object, Sel, id) -> BOOL,
            );
            decl.add_method(
                sel!(_setDNSPrefetchingEnabled:),
                set_dns_prefetch as extern "C" fn(&Object, Sel, BOOL),
            );
            decl.add_method(
                sel!(_dnsPrefetchingEnabled),
                dns_prefetch as extern "C" fn(&Object, Sel) -> BOOL,
            );
        }
        decl.register()
    }

    unsafe fn features(keys: &[&str]) -> id {
        let list: id = msg_send![class!(NSMutableArray), array];
        for key in keys {
            let feature: id = msg_send![class!(NSDictionary),
                dictionaryWithObject: NSString::alloc(nil).init_str(key)
                forKey: NSString::alloc(nil).init_str("key")];
            let _: () = msg_send![list, addObject: feature];
        }
        list
    }

    #[test]
    fn every_listed_feature_is_off_after_the_switch_and_no_other_is_touched() {
        let _one = ONE_AT_A_TIME.lock().unwrap();
        OFF_NOW.lock().unwrap().clear();
        *DNS_PREFETCH.lock().unwrap() = true;
        unsafe {
            let preferences: id = msg_send![stand_in(), new];
            let mut keys = OFF.to_vec();
            keys.push("WebRTCDTMFEnabled");
            assert_eq!(switch_off(preferences, features(&keys)), Vec::<&str>::new());
            let mut off = OFF_NOW.lock().unwrap().clone();
            off.sort();
            let mut wanted: Vec<String> = OFF.iter().map(|key| key.to_string()).collect();
            wanted.sort();
            assert_eq!(off, wanted);
            // This switch is not a `_WKFeature`. Measured: switched on the live preferences it
            // did not stop a `link rel=dns-prefetch` lookup; `NO_CONNECTIONS_SCRIPT` does.
            assert!(!*DNS_PREFETCH.lock().unwrap());
        }
    }

    #[test]
    fn a_feature_this_macos_does_not_have_is_named_in_the_answer() {
        let _one = ONE_AT_A_TIME.lock().unwrap();
        OFF_NOW.lock().unwrap().clear();
        unsafe {
            let preferences: id = msg_send![stand_in(), new];
            let missing = switch_off(preferences, features(&["LinkPreconnect"]));
            assert_eq!(missing, OFF[1..].to_vec());
            // An object without the switches: nothing is switched, every key is named.
            let plain: id = msg_send![class!(NSObject), new];
            let mut every = OFF.to_vec();
            every.push(DNS_PREFETCH_KEY);
            assert_eq!(switch_off(plain, features(&OFF)), every);
        }
    }

    #[test]
    fn the_webview_is_switched_right_after_it_is_built() {
        let text = include_str!("webview.rs");
        let built = text
            .find("        let webview = webview.unwrap();\n")
            .unwrap();
        let switched = text[built..]
            .find("        #[cfg(target_os = \"macos\")]\n        switch_webkit_features(&webview);\n")
            .unwrap();
        let context = text[built..].find("DesktopService::new(").unwrap();
        assert!(switched < context);
    }
}
