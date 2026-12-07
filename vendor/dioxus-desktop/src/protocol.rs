use crate::config::EmbeddedAsset;
use crate::document::NATIVE_EVAL_JS;
use crate::edits::{refusal, APPLIED_HEADER, EDITS_PATH};
use crate::webview::{EVENTS_PATH, EVENT_HEADER, EVENT_MARK};
use crate::{assets::*, webview::WebviewEdits};
use dioxus_interpreter_js::unified_bindings::SLEDGEHAMMER_JS;
use dioxus_interpreter_js::NATIVE_JS;
use wry::{
    http::{header::HeaderValue, status::StatusCode, Method, Request, Response},
    RequestAsyncResponder,
};

#[cfg(target_os = "android")]
pub(crate) const BASE_URI: &str = "https://dioxus.index.html/";

#[cfg(target_os = "windows")]
pub(crate) const BASE_URI: &str = "http://dioxus.index.html/";

#[cfg(not(any(target_os = "android", target_os = "windows")))]
pub(crate) const BASE_URI: &str = "dioxus://index.html/";

/// The `Content-Security-Policy` of the page unless `Config::with_content_security_policy` sets
/// another: everything comes from the custom protocol the page is served from. There is no
/// inline script or style, no `eval`, no frame, no form target and no `base`.
pub const DEFAULT_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
    connect-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; \
    form-action 'none'; frame-src 'none'; frame-ancestors 'none'; object-src 'none'";

/// The reserved paths of the two scripts of the page. They are files of the custom protocol, not
/// inline scripts, so the policy needs no `'unsafe-inline'`.
const BOOT_PATH: &str = "__boot.js";
const EVAL_PATH: &str = "__eval.js";

static DEFAULT_INDEX: &str = include_str!("./assets/prod.index.html");

#[allow(clippy::too_many_arguments)] // just for now, should fix this eventually
/// Handle a request from the webview
///
/// - Tries to stream edits if they're requested.
/// - If that doesn't match, tries a user provided asset handler
/// - If that doesn't match, tries to serve a file from the filesystem
pub(super) fn desktop_handler(
    request: Request<Vec<u8>>,
    asset_handlers: AssetHandlerRegistry,
    responder: RequestAsyncResponder,
    edit_state: &WebviewEdits,
    custom_head: Option<String>,
    custom_index: Option<String>,
    content_security_policy: &str,
    embedded_assets: &[EmbeddedAsset],
    root_name: &str,
    headless: bool,
) {
    // Try to serve the index file first
    if let Some(index_bytes) =
        index_request(&request, custom_head, custom_index, content_security_policy)
    {
        return responder.respond(index_bytes);
    }

    // The two scripts of the page
    let trimmed_uri = request.uri().path().trim_matches('/');
    if trimmed_uri == BOOT_PATH {
        return responder.respond(script_response(module_loader(root_name, headless)));
    }
    if trimmed_uri == EVAL_PATH {
        return responder.respond(script_response(NATIVE_EVAL_JS.to_owned()));
    }

    // If the request is asking for edits (ie binary protocol streaming), do that
    if trimmed_uri == EDITS_PATH {
        return edit_state
            .wry_queue
            .handle_poll(&request, BASE_URI, responder);
    }

    // If the request is asking for an event response, do that
    if trimmed_uri == EVENTS_PATH {
        return edit_state.handle_event(request, BASE_URI, responder);
    }

    // todo: we want to move the custom assets onto a different protocol or something
    if let Some(name) = request.uri().path().split('/').nth(1) {
        if asset_handlers.has_handler(name) {
            let _name = name.to_string();
            return asset_handlers.handle_request(&_name, request, responder);
        }
    }

    responder.respond(embedded_asset(&request, embedded_assets))
}

/// The answer to a request for a file of the page: one of `assets`, or 404. The path must be the
/// path of an asset as it is written, with no query; nothing is decoded and no file is opened, so
/// no request reaches a path of the filesystem.
fn embedded_asset(request: &Request<Vec<u8>>, assets: &[EmbeddedAsset]) -> Response<Vec<u8>> {
    let uri = request.uri();
    let found = (request.method() == Method::GET && uri.query().is_none())
        .then(|| assets.iter().find(|asset| asset.path == uri.path()))
        .flatten();
    let Some(asset) = found else {
        return refusal(StatusCode::NOT_FOUND);
    };
    let mut response = Response::new(asset.bytes.to_vec());
    let headers = response.headers_mut();
    if let Ok(content_type) = HeaderValue::from_str(asset.content_type) {
        headers.insert("Content-Type", content_type);
    }
    headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Build the index.html file we use for bootstrapping a new app
///
/// We use wry/webview by building a special index.html that forms a bridge between the webview and your rust code
///
/// This is similar to tauri, except we give more power to your rust code and less power to your frontend code.
/// This lets us skip a build/bundle step - your code just works - but limits how your Rust code can actually
/// mess with UI elements. We make this decision since other renderers like LiveView are very separate and can
/// never properly bridge the gap. Eventually of course, the idea is to build a custom CSS/HTML renderer where you
/// *do* have native control over elements, but that still won't work with liveview.
fn index_request(
    request: &Request<Vec<u8>>,
    custom_head: Option<String>,
    custom_index: Option<String>,
    content_security_policy: &str,
) -> Option<Response<Vec<u8>>> {
    // If the request is for the root, we'll serve the index.html file.
    if request.uri().path() != "/" {
        return None;
    }

    // Load a custom index file if provided
    let mut index = custom_index.unwrap_or_else(|| DEFAULT_INDEX.to_string());

    // Insert a custom head if provided
    // We look just for the closing head tag. If a user provided a custom index with weird syntax, this might fail
    if let Some(head) = custom_head {
        index.insert_str(index.find("</head>").expect("Head element to exist"), &head);
    }

    // Inject our module loader by looking for a body tag
    // A failure mode here, obviously, is if the user provided a custom index without a body tag
    // Might want to document this
    index.insert_str(
        index.find("</body>").expect("Body element to exist"),
        &format!(
            r#"<script type="module" src="/{BOOT_PATH}"></script>
<script type="module" src="/{EVAL_PATH}"></script>
"#
        ),
    );

    Response::builder()
        .header("Content-Type", "text/html")
        .header("Content-Security-Policy", content_security_policy)
        // Pigeon Swarm patch: no name lookup ahead of an anchor. (Measured: no effect on a
        // `link rel=dns-prefetch`; `NO_CONNECTIONS_SCRIPT` keeps the hint off the element.)
        .header("X-DNS-Prefetch-Control", "off")
        .body(index.into())
        .ok()
}

fn script_response(script: String) -> Response<Vec<u8>> {
    let mut response = Response::new(script.into_bytes());
    let headers = response.headers_mut();
    headers.insert("Content-Type", HeaderValue::from_static("text/javascript"));
    headers.insert("Cache-Control", HeaderValue::from_static("no-store"));
    response
}

/// Construct the script that boots up the page and bridges the webview with rust code.
///
/// The arguments here:
/// - root_name: the root element (by Id) that we stream edits into
/// - headless: is this page being loaded but invisible? Important because not all windows are visible and the
///   interpreter can't connect until the window is ready.
///
/// The script replaces the two transport methods of the interpreter (see `edits.rs`): edits come
/// from a long poll of the custom protocol of this page, not from a WebSocket. It also replaces
/// the event sender: an event goes in the body of its request, never in a header, and the texts
/// of a form event go as hex (see `parse_event` in `webview.rs`).
pub(crate) fn module_loader(root_id: &str, headless: bool) -> String {
    format!(
        r#"
    // Bring the sledgehammer code
    {SLEDGEHAMMER_JS}

    // And then extend it with our native bindings
    {NATIVE_JS}

    // The native interpreter extends the sledgehammer interpreter with a few extra methods that we use for IPC
    window.interpreter = new NativeInterpreter("{BASE_URI}", {headless});

    // Ask for the next batch of edits. The count of batches this page has run goes with the
    // request and acknowledges the last one; the request stays open until a batch is ready.
    let appliedEdits = 0;
    window.interpreter.waitForRequest = function () {{
        const request = {{ cache: "no-store", headers: {{ "{APPLIED_HEADER}": appliedEdits }} }};
        fetch("{BASE_URI}{EDITS_PATH}", request)
            .then((response) => (response.ok ? response.arrayBuffer() : response.status))
            .then(
                (edits) => {{
                    if (edits instanceof ArrayBuffer) {{
                        this.rafEdits(edits);
                    }} else {{
                        console.error("The edit request was refused with status", edits);
                    }}
                }},
                // The webview gave the request up: ask again, the queue repeats a lost batch.
                () => setTimeout(() => this.waitForRequest(), 100)
            );
    }};
    window.interpreter.markEditsFinished = function () {{
        appliedEdits += 1;
        this.waitForRequest();
    }};

    // Send an event in the body of the request, never in a header. The texts of a form event
    // (the value of the field, the values of its form) go as hex of their UTF-8 bytes, so they
    // hold no character JSON escapes; any other event carries no text of a field at all.
    const formEvents = ["change", "input", "invalid", "reset", "submit"];
    const hex = (text) => Array.from(
        new TextEncoder().encode(typeof text === "string" ? text : ""),
        (byte) => byte.toString(16).padStart(2, "0")
    ).join("");
    // The answer says whether the default of the event runs. A round trip that fails or is
    // refused keeps it from running (fail closed): a copy or cut of a secret field, a submit.
    window.interpreter.sendSerializedEvent = function (body) {{
        try {{
            const data = Object.assign({{}}, body.data);
            if (formEvents.includes(body.name)) {{
                data.value = hex(data.value);
                data.values = (data.values || []).map((field) => field.file
                    ? {{ key: field.key, file: field.file }}
                    : {{ key: field.key, text: hex(field.text) }});
            }} else {{
                delete data.value;
                delete data.values;
            }}
            const xhr = new XMLHttpRequest();
            xhr.open("POST", this.eventsPath, false);
            xhr.setRequestHeader("Content-Type", "application/json");
            xhr.setRequestHeader("{EVENT_HEADER}", "{EVENT_MARK}");
            xhr.send(JSON.stringify({{ name: body.name, element: body.element, bubbles: body.bubbles, data: data }}));
            if (xhr.status === 200) return JSON.parse(xhr.responseText);
        }} catch (error) {{
            // Kept from running below.
        }}
        return {{ preventDefault: true }};
    }};

    // Wait for the page to load before sending the initialize message
    window.onload = function() {{
        let root_element = window.document.getElementById("{root_id}");
        if (root_element != null) {{
            window.interpreter.initialize(root_element);
            window.interpreter.sendIpcMessage("initialize");
        }}
        window.interpreter.waitForRequest();
    }}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_event_sender_keeps_the_default_from_running_when_the_round_trip_fails() {
        // `preventDefault` of a copy, a cut or a submit comes from the answer of the process. A
        // refused request (403 with an empty body), a body that does not parse or a failed
        // request must not let WebKit run the copy of a revealed secret field.
        let loader = module_loader("main", false);
        let sender = &loader[loader
            .find("window.interpreter.sendSerializedEvent")
            .unwrap()
            ..loader.find("// Wait for the page to load").unwrap()];
        let guarded = "        try {\n";
        let answer = "            if (xhr.status === 200) return JSON.parse(xhr.responseText);\n";
        let refused = "        } catch (error) {\n            // Kept from running below.\n        }\n        return { preventDefault: true };\n    };\n";
        assert!(sender.contains(guarded), "{sender}");
        assert!(sender.contains(answer), "{sender}");
        assert!(sender.ends_with(&format!("{refused}\n    ")), "{sender}");
        assert!(sender.find(guarded).unwrap() < sender.find("new XMLHttpRequest()").unwrap());
        assert_eq!(sender.matches("JSON.parse(").count(), 1);
    }

    fn get(uri: &str) -> Request<Vec<u8>> {
        Request::builder().uri(uri).body(Vec::new()).unwrap()
    }

    #[test]
    fn the_page_carries_the_policy_and_no_inline_script() {
        let request = get("dioxus://index.html/");
        let page = index_request(&request, None, None, DEFAULT_CONTENT_SECURITY_POLICY).unwrap();
        assert_eq!(
            page.headers().get("Content-Security-Policy").unwrap(),
            DEFAULT_CONTENT_SECURITY_POLICY
        );
        assert!(page.headers().get("Access-Control-Allow-Origin").is_none());
        assert_eq!(page.headers().get("X-DNS-Prefetch-Control").unwrap(), "off");
        let html = String::from_utf8(page.into_body()).unwrap();
        assert_eq!(html.matches("<script").count(), 2);
        assert!(html.contains(r#"<script type="module" src="/__boot.js"></script>"#));
        assert!(html.contains(r#"<script type="module" src="/__eval.js"></script>"#));
        assert!(index_request(&get("dioxus://index.html/x"), None, None, "").is_none());
    }

    #[test]
    fn only_a_listed_file_is_answered_and_no_path_of_the_filesystem() {
        const ASSETS: &[EmbeddedAsset] = &[EmbeddedAsset {
            path: "/app.css",
            content_type: "text/css",
            bytes: b"p { color: red }",
        }];
        let answer = |method: &str, uri: &str| {
            let request = Request::builder().method(method).uri(uri);
            embedded_asset(&request.body(Vec::new()).unwrap(), ASSETS)
        };
        let found = answer("GET", "dioxus://index.html/app.css");
        assert_eq!(found.status(), StatusCode::OK);
        assert_eq!(found.headers().get("Content-Type").unwrap(), "text/css");
        assert_eq!(
            found.headers().get("X-Content-Type-Options").unwrap(),
            "nosniff"
        );
        assert!(found.headers().get("Access-Control-Allow-Origin").is_none());
        assert_eq!(found.body(), b"p { color: red }");
        // A file that exists on every machine the tests run on, and other ways to write a path.
        let existing = std::env::current_exe().unwrap();
        let existing = existing.to_str().unwrap();
        assert!(existing.starts_with('/'));
        for uri in [
            format!("dioxus://index.html{existing}"),
            "dioxus://index.html/etc/hosts".to_owned(),
            "dioxus://index.html//app.css".to_owned(),
            "dioxus://index.html/app.css/".to_owned(),
            "dioxus://index.html/app.css?x".to_owned(),
            "dioxus://index.html/APP.CSS".to_owned(),
            "dioxus://index.html/%61pp.css".to_owned(),
            "dioxus://index.html/x/../app.css".to_owned(),
            "dioxus://index.html/app".to_owned(),
        ] {
            let refused = answer("GET", &uri);
            assert_eq!(refused.status(), StatusCode::NOT_FOUND, "{uri}");
            assert!(refused.body().is_empty(), "{uri}");
        }
        let post = answer("POST", "dioxus://index.html/app.css");
        assert_eq!(post.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn no_file_outside_the_list_is_answered_temp_profile_dot_dot_or_symlink() {
        const ASSETS: &[EmbeddedAsset] = &[EmbeddedAsset {
            path: "/assets/app.css",
            content_type: "text/css",
            bytes: b"p {}",
        }];
        let get = |uri: &str| {
            let request = Request::builder().method("GET").uri(uri);
            embedded_asset(&request.body(Vec::new()).unwrap(), ASSETS)
        };
        let root = std::env::temp_dir().join(format!("pigeon-asset-route-{}", std::process::id()));
        let profile = root.join("profile");
        let assets = root.join("assets");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::create_dir_all(&assets).unwrap();
        let temp_file = root.join("planted.js");
        let profile_file = profile.join("account.db");
        std::fs::write(&temp_file, b"window.planted = 1").unwrap();
        std::fs::write(&profile_file, b"PLANTED PROFILE BYTES").unwrap();
        let link = assets.join("hosts.css");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/etc/hosts", &link).unwrap();
        let path = |file: &std::path::Path| file.to_str().unwrap().to_owned();
        let mut uris = vec![
            format!("dioxus://index.html{}", path(&temp_file)),
            format!("dioxus://index.html{}", path(&profile_file)),
            format!("dioxus://index.html{}", path(&link)),
            "dioxus://index.html/assets/hosts.css".to_owned(),
            "dioxus://index.html/assets/../../etc/hosts".to_owned(),
            "dioxus://index.html/assets/%2e%2e/%2e%2e/etc/hosts".to_owned(),
            "dioxus://index.html/assets/%2E%2E/app.css".to_owned(),
            "dioxus://index.html/%2e%2e%2fassets%2fapp.css".to_owned(),
            "dioxus://index.html/assets%2fapp.css".to_owned(),
            "dioxus://index.html/etc/passwd".to_owned(),
        ];
        uris.push(format!(
            "dioxus://index.html/{}",
            path(&temp_file)[1..].replace('/', "%2f")
        ));
        for uri in &uris {
            let refused = get(uri);
            assert_eq!(refused.status(), StatusCode::NOT_FOUND, "{uri}");
            assert!(refused.body().is_empty(), "{uri}");
            assert!(refused
                .headers()
                .get("Access-Control-Allow-Origin")
                .is_none());
        }
        assert_eq!(get("dioxus://index.html/assets/app.css").body(), b"p {}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_default_policy_allows_only_the_own_origin() {
        let policy = DEFAULT_CONTENT_SECURITY_POLICY;
        assert!(policy.starts_with("default-src 'none';"));
        for refused in ["unsafe", "http", "*", "data:", "blob:"] {
            assert!(!policy.contains(refused), "{refused}");
        }
        for directive in policy.split(';').skip(1) {
            let mut words = directive.split_whitespace();
            let (name, source) = (words.next().unwrap(), words.next().unwrap());
            assert!(matches!(source, "'self'" | "'none'"), "{name}");
            assert_eq!(words.next(), None, "{name}");
        }
    }

    #[test]
    fn the_boot_script_is_a_script_and_not_markup() {
        let script = module_loader("main", true);
        assert!(!script.contains("<script"));
        assert!(script.contains(r#"getElementById("main")"#));
        let response = script_response(script);
        assert_eq!(
            response.headers().get("Content-Type").unwrap(),
            "text/javascript"
        );
    }
}
