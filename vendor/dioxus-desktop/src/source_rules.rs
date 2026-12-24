//! Pigeon Swarm patch: rules over the source of this copy that no unit test can see from the
//! outside. Each test reads the files of `src` as text.

use std::path::{Path, PathBuf};

/// Every Rust file of `src`, but this one, with its text.
fn sources() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect(&src, &mut files);
    files.sort();
    assert!(files.len() > 20, "{files:?}");
    files
        .into_iter()
        .filter(|path| !path.ends_with("source_rules.rs"))
        .map(|path| {
            let name = path.strip_prefix(&src).unwrap().display().to_string();
            let mut text = std::fs::read_to_string(&path).unwrap();
            // The rules are about the code that is built; a test module may name anything.
            if let Some(tests) = text.find("\n#[cfg(test)]\nmod tests {") {
                text.truncate(tests);
            }
            (name, text)
        })
        .collect()
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

/// `mobile.rs` holds one function, compiled for Android only: the entry point the Android
/// activity calls. No target of the client builds it.
fn android_only(name: &str, text: &str) -> bool {
    name == "mobile.rs"
        && text.contains("#[cfg(target_os = \"android\")]\n#[no_mangle]\n#[inline(never)]\npub extern \"C\" fn start_app()")
        && text.matches("\npub ").count() == 1
}

/// The lines of `text` that hold `needle`, as `file:line: text`.
fn hits(needle: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (name, text) in sources() {
        if android_only(&name, &text) {
            continue;
        }
        for (number, line) in text.lines().enumerate() {
            if line.contains(needle) {
                found.push(format!("{name}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    found
}

#[test]
fn the_android_entry_point_is_the_only_item_of_its_file() {
    let (name, text) = sources()
        .into_iter()
        .find(|(name, _)| name == "mobile.rs")
        .unwrap();
    assert!(android_only(&name, &text));
}

#[test]
fn no_file_reads_the_environment_but_the_listed_platform_checks() {
    // Windows: where WebView2 keeps its data. macOS: whether the
    // allocator of the system already wipes freed blocks (`malloc_scribble.rs`; only the exact
    // value lets the start go on, any other starts the process again with it). Linux: whether
    // the sandbox was asked for, and whether the session is Wayland (`webkit_env.rs`).
    let allowed = [
        "malloc_scribble.rs: if needs_restart(std::env::var_os(SWITCH.0).as_deref()) {",
        "webkit_env.rs: let sandbox = std::env::var_os(SANDBOX.0);",
        "webkit_env.rs: let missing = missing(|name| std::env::var_os(name), device);",
        "webview.rs: let local_app_data = std::env::var(\"LOCALAPPDATA\").ok()?;",
    ];
    let mut reads = Vec::new();
    for needle in ["env::var", "option_env!", "env!(", "dioxus_cli_config"] {
        reads.extend(hits(needle));
    }
    let reads: Vec<String> = reads
        .into_iter()
        .map(|hit| {
            let (file, rest) = hit.split_once(':').unwrap();
            let (_, line) = rest.split_once(": ").unwrap();
            format!("{file}: {line}")
        })
        .collect();
    assert_eq!(reads, allowed);
}

#[test]
fn no_file_has_a_path_for_debug_builds_only() {
    assert_eq!(hits("debug_assertions"), Vec::<String>::new());
}

#[test]
fn no_signal_thread_and_no_window_state_file() {
    for needle in [
        "signal_hook",
        "window-state",
        "restore_file",
        "temp_dir",
        "std::fs::write",
    ] {
        assert_eq!(hits(needle), Vec::<String>::new(), "{needle}");
    }
}

#[test]
fn nothing_floats_the_window_on_top() {
    for needle in ["always_on_top", "dioxus-float-top", "float_all"] {
        assert_eq!(hits(needle), Vec::<String>::new(), "{needle}");
    }
}

#[test]
fn the_wry_webview_is_not_reachable_from_outside_the_copy() {
    // A `clippy.toml` ban cannot name a field, so the field is not public at all.
    let (_, text) = sources()
        .into_iter()
        .find(|(name, _)| name == "desktop_context.rs")
        .unwrap();
    assert!(text.contains("    pub(crate) webview: WebView,\n"));
    let public: Vec<String> = sources()
        .into_iter()
        .flat_map(|(name, text)| {
            text.lines()
                .filter(|line| {
                    let line = line.trim_start();
                    line.starts_with("pub ")
                        && (line.contains("WebView,")
                            || line.contains("-> &WebView")
                            || line.contains("-> WebView"))
                })
                .map(|line| format!("{name}: {}", line.trim()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(public, Vec::<String>::new());
}

#[test]
fn the_end_of_the_event_loop_drops_every_page() {
    // On macOS `tao` ends the process right after `LoopDestroyed`, so nothing the loop owns is
    // dropped unless this handler drops it: each page, its root context and its backend.
    let file = |wanted: &str| {
        sources()
            .into_iter()
            .find(|(name, _)| name == wanted)
            .unwrap()
            .1
    };
    assert!(file("launch.rs").contains("Event::LoopDestroyed => app.handle_loop_destroyed(),"));
    assert!(file("app.rs").contains(
        "    pub(crate) fn handle_loop_destroyed(&mut self) {\n        self.webviews.clear();\n    }"
    ));
}

#[test]
fn the_macos_window_is_not_restorable() {
    // AppKit saves the state of a restorable window for the next launch; `tao` never says no.
    // The window is set up once, here, before the page loads.
    let (_, text) = sources()
        .into_iter()
        .find(|(name, _)| name == "webview.rs")
        .unwrap();
    let block = "            unsafe {\n                let window: id = window.ns_window() as id;\n                let _: () = msg_send![window, setCollectionBehavior: NSWindowCollectionBehavior::NSWindowCollectionBehaviorManaged];\n                let _: () = msg_send![window, setRestorable: NO];\n            }\n";
    assert_eq!(text.matches(block).count(), 1);
    assert_eq!(hits("setRestorable").len(), 1);
}
