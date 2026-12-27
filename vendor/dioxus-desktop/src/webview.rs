use crate::config::MenuBuilderState;
use crate::file_upload::{DesktopFileData, DesktopFileDragEvent};
use crate::menubar::DioxusMenu;
use crate::PendingDesktopContext;
use crate::{
    app::SharedContext,
    assets::AssetHandlerRegistry,
    edits::{refusal, WryQueue},
    file_upload::NativeFileHover,
    ipc::UserWindowEvent,
    own_page::{is_own_uri, marked_request},
    protocol,
    waker::tao_waker,
    Config, DesktopContext, DesktopService,
};
use crate::{document::DesktopDocument, WeakDesktopContext};
use crate::{element::DesktopElement, file_upload::DesktopFormData};
use dioxus_core::{consume_context, provide_context, ElementId, Runtime, ScopeId, VirtualDom};
use dioxus_document::Document;
use dioxus_history::{History, MemoryHistory};
use dioxus_hooks::to_owned;
use dioxus_html::{FileData, FormValue, HtmlEvent, PlatformEventData, SerializedFileData};
use futures_util::{pin_mut, FutureExt};
use serde::de::IgnoredAny;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::sync::{atomic::AtomicBool, Arc};
use std::{rc::Rc, task::Waker};
use zeroize::{Zeroize, Zeroizing};

/// The reserved path of the custom protocol that the page sends an event to.
pub(crate) const EVENTS_PATH: &str = "__events";

/// The request header that marks the page's own event request. Its value is the constant
/// [`EVENT_MARK`]: the event itself is the body of the request, never a header (F2). A header
/// value is copied into strings `wry` and `http` keep and never wipe; the body is handed over as
/// one owned buffer, which this crate wipes.
pub(crate) const EVENT_HEADER: &str = "dioxus-event";

/// The value of [`EVENT_HEADER`].
pub(crate) const EVENT_MARK: &str = "body";

/// The events whose data is form data: the value of the field and the values of its form. The
/// page sends each text of these as hex of its UTF-8 bytes; every other event carries no text of
/// a field.
pub(crate) const FORM_EVENTS: [&str; 5] = ["change", "input", "invalid", "reset", "submit"];

/// An event the page sent, read from the body of its request.
pub(crate) enum ParsedEvent {
    /// A form event, parsed by this crate: its texts exist only in wiping buffers.
    Form {
        name: String,
        element: ElementId,
        bubbles: bool,
        form: DesktopFormData,
    },
    /// Any other event, parsed by `dioxus-html`. It carries no text of a field.
    Html(HtmlEvent),
}

/// Why an event request was refused. Neither variant holds anything of the request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EventRefused {
    /// Not the request of the page of this webview (see [`marked_request`]): 403.
    NotOwn,
    /// The page's request, but no event this crate reads: 400.
    Unreadable,
}

/// The answer to a refused event request. A 400 tells the page to prevent the default action of
/// the event, so an event the process could not read never runs it.
pub(crate) fn refused_answer(refused: &EventRefused) -> wry::http::Response<Vec<u8>> {
    use wry::http::StatusCode;
    match refused {
        EventRefused::NotOwn => refusal(StatusCode::FORBIDDEN),
        EventRefused::Unreadable => {
            let mut response = wry::http::Response::new(br#"{"preventDefault":true}"#.to_vec());
            *response.status_mut() = StatusCode::BAD_REQUEST;
            response
        }
    }
}

/// The event of a request for [`EVENTS_PATH`]: the request must be the page's own and carry the
/// constant mark; the event is its body, which is wiped when this returns.
pub(crate) fn event_of_request(
    request: wry::http::Request<Vec<u8>>,
    base_uri: &str,
) -> Result<ParsedEvent, EventRefused> {
    use wry::http::Method;
    let marked = marked_request(&request, base_uri, &Method::POST, EVENTS_PATH, EVENT_HEADER)
        .is_some_and(|mark| mark.as_bytes() == EVENT_MARK.as_bytes());
    if !marked {
        return Err(EventRefused::NotOwn);
    }
    let body = Zeroizing::new(request.into_body());
    parse_event(&body)
}

/// Reads one event from `body`. A refusal is logged with a constant line: the event can hold what
/// the user typed.
pub(crate) fn parse_event(body: &[u8]) -> Result<ParsedEvent, EventRefused> {
    let parsed = read_event(body);
    if parsed.is_err() {
        tracing::error!("Refused an event that does not parse");
    }
    parsed
}

fn read_event(body: &[u8]) -> Result<ParsedEvent, EventRefused> {
    /// The name of the event and the names of its data, nothing else: strings that are not
    /// read are skipped, not copied.
    #[derive(serde::Deserialize)]
    struct Head<'a> {
        #[serde(borrow)]
        name: Cow<'a, str>,
        #[serde(borrow)]
        data: BTreeMap<Cow<'a, str>, IgnoredAny>,
    }

    let unreadable = |_| EventRefused::Unreadable;
    let head: Head = serde_json::from_slice(body).map_err(unreadable)?;
    if FORM_EVENTS.contains(&head.name.as_ref()) {
        let event: FormEvent = serde_json::from_slice(body).map_err(unreadable)?;
        return event.into_parsed();
    }
    // Field text goes only with a form event; on any other event it is refused, not parsed.
    if head.data.contains_key("value") || head.data.contains_key("values") {
        return Err(EventRefused::Unreadable);
    }
    serde_json::from_slice::<HtmlEvent>(body)
        .map(ParsedEvent::Html)
        .map_err(unreadable)
}

/// A form event as the page sends it: every text is hex.
#[derive(serde::Deserialize)]
struct FormEvent<'a> {
    #[serde(borrow)]
    name: Cow<'a, str>,
    element: ElementId,
    bubbles: bool,
    #[serde(borrow)]
    data: FormEventData<'a>,
}

#[derive(serde::Deserialize)]
struct FormEventData<'a> {
    #[serde(borrow, default)]
    value: HexText<'a>,
    #[serde(borrow, default)]
    values: Vec<FormField<'a>>,
    #[serde(default)]
    valid: bool,
}

#[derive(serde::Deserialize)]
struct FormField<'a> {
    #[serde(borrow)]
    key: Cow<'a, str>,
    #[serde(borrow, default)]
    text: Option<HexText<'a>>,
    #[serde(default)]
    file: Option<SerializedFileData>,
}

/// A text of a form event: hex, borrowed from the body. Hex has no character JSON escapes, so
/// `serde_json` copies nothing into its scratch buffer; a text that needs one is refused with a
/// constant error.
#[derive(Default)]
struct HexText<'a>(&'a str);

impl<'de: 'a, 'a> serde::Deserialize<'de> for HexText<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = HexText<'de>;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("hex text")
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                text: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(HexText(text))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Err(E::custom("a form text is not hex"))
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

impl FormEvent<'_> {
    fn into_parsed(self) -> Result<ParsedEvent, EventRefused> {
        let FormEvent {
            name,
            element,
            bubbles,
            data,
        } = self;
        // Built first, so a refusal half-way drops it and its `Drop` wipes what was decoded.
        let mut form = DesktopFormData {
            value: take(decode_hex(data.value.0)?),
            valid: data.valid,
            values: Vec::with_capacity(data.values.len()),
        };
        for field in data.values {
            let value = match (field.text, field.file) {
                (Some(text), _) => FormValue::Text(take(decode_hex(text.0)?)),
                (None, Some(file)) if file.path.as_os_str().is_empty() => FormValue::File(None),
                (None, Some(file)) => {
                    FormValue::File(Some(FileData::new(DesktopFileData(file.path))))
                }
                (None, None) => FormValue::Text(String::new()),
            };
            form.values.push((field.key.into_owned(), value));
        }
        Ok(ParsedEvent::Form {
            name: name.into_owned(),
            element,
            bubbles,
            form,
        })
    }
}

/// Moves the text out of its wiping box without a copy; the box is left empty.
fn take(mut text: Zeroizing<String>) -> String {
    std::mem::take(&mut *text)
}

/// Decodes hex of UTF-8 bytes into a wiping string. Every buffer it fills is wiped, also on a
/// refusal.
pub(crate) fn decode_hex(text: &str) -> Result<Zeroizing<String>, EventRefused> {
    fn digit(byte: u8) -> Result<u8, EventRefused> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(EventRefused::Unreadable),
        }
    }
    let digits = text.as_bytes();
    if digits.len() % 2 != 0 {
        return Err(EventRefused::Unreadable);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for pair in digits.chunks_exact(2) {
        bytes.push(digit(pair[0])? << 4 | digit(pair[1])?);
    }
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            error.into_bytes().zeroize();
            Err(EventRefused::Unreadable)
        }
    }
}
use wry::{
    DragDropEvent, InitializationScript, RequestAsyncResponder, WebContext, WebViewAttributes,
    WebViewBuilder, WebViewId,
};

/// The script that cancels the `contextmenu` event, so the webview shows no context menu.
pub(crate) const CONTEXT_MENU_SCRIPT: &str = r#"
        if (document.addEventListener) {
            document.addEventListener('contextmenu', function(e) {
                e.preventDefault();
            }, false);
        } else {
            document.attachEvent('oncontextmenu', function() {
                window.event.returnValue = false;
            });
        }
        "#;

/// The script that runs first in every page and takes away what a page could use to reach the
/// network or a device outside the policy: WebRTC (its STUN and TURN traffic is not governed by
/// `connect-src`), `navigator.mediaDevices` (camera and microphone; `wry` grants every media
/// request on macOS) and a resource hint on a `link` element (`dns-prefetch` resolved a name and
/// `preconnect` opened a connection on WKWebView under the policy; the interpreter sets
/// attributes with `setAttribute`, which drops a hint `rel` here) and a press on a link (WebKitGTK
/// looked the host up and connected to it before the navigation handler refused the press). The
/// client draws no link, so every press on one is refused.
pub(crate) const NO_CONNECTIONS_SCRIPT: &str = r#"(function () {
    for (const name of [
        "RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel", "RTCSessionDescription",
        "RTCIceCandidate", "RTCRtpSender", "RTCRtpReceiver", "RTCRtpTransceiver",
        "RTCDtlsTransport", "RTCIceTransport", "RTCSctpTransport", "RTCCertificate",
        "RTCDTMFSender", "RTCRtpScriptTransform", "MediaStream", "MediaRecorder",
    ]) {
        delete window[name];
    }
    delete Navigator.prototype.mediaDevices;
    delete Navigator.prototype.getUserMedia;
    delete Navigator.prototype.webkitGetUserMedia;
    const hints = ["dns-prefetch", "preconnect", "prefetch", "prerender", "preload", "modulepreload"];
    const isHint = (element, name, value) =>
        element instanceof HTMLLinkElement &&
        String(name).toLowerCase() === "rel" &&
        String(value).toLowerCase().split(/\s+/).some((token) => hints.includes(token));
    const setAttribute = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
        if (isHint(this, name, value)) return;
        return setAttribute.call(this, name, value);
    };
    const setAttributeNS = Element.prototype.setAttributeNS;
    Element.prototype.setAttributeNS = function (ns, name, value) {
        if (isHint(this, String(name).split(":").pop(), value)) return;
        return setAttributeNS.call(this, ns, name, value);
    };
    const rel = Object.getOwnPropertyDescriptor(HTMLLinkElement.prototype, "rel");
    Object.defineProperty(HTMLLinkElement.prototype, "rel", {
        get: rel.get,
        set(value) {
            this.setAttribute("rel", value);
        },
        configurable: false,
    });
    const refuseLink = (event) => {
        const link = event.target instanceof Element && event.target.closest("a, area");
        if (link) event.preventDefault();
    };
    for (const name of ["click", "auxclick"]) window.addEventListener(name, refuseLink, true);
})();
"#;

/// The script that refuses every drag in the page: a drag of a selection out of a revealed secret
/// field or out of the seed would put its characters in a drop target of another program, and
/// CSS `-webkit-user-drag` governs element drags only. The client uses no drag. A drop inside the
/// page is refused too. It runs in the capture phase on the window, before any listener of the
/// page, and sends nothing to the process (a Dioxus drag listener would serialise the dragged
/// data and cross with it).
pub(crate) const NO_DRAG_SCRIPT: &str = r#"(function () {
    const refuse = (event) => {
        event.preventDefault();
        if (event.dataTransfer && event.type !== "dragstart") event.dataTransfer.dropEffect = "none";
    };
    for (const name of ["dragstart", "dragenter", "dragover", "drop"]) {
        window.addEventListener(name, refuse, true);
    }
})();
"#;

/// The script that drops every repeat of a held Enter key. The page submits a form on Enter by
/// itself, and a press can move the focus into the field of another form: the repeats of that one
/// press would then submit it. A repeat that is stopped here presses no button and submits no
/// form; the first event of a press goes on. A field of several lines takes the repeats, where
/// they are new lines. It runs in the capture phase on the window, before any listener of the
/// page, reads the name of the key only, and sends nothing to the process.
pub(crate) const NO_HELD_ENTER_SCRIPT: &str = r#"(function () {
    const refuseRepeat = (event) => {
        if (event.key !== "Enter" || !event.repeat) return;
        if (event.target instanceof HTMLTextAreaElement) return;
        event.preventDefault();
    };
    window.addEventListener("keydown", refuseRepeat, true);
})();
"#;

/// The callback for every drag-and-drop event on the window: it consumes the event, so `wry`
/// never hands it to WebKit (a dropped text would go into a field, a dropped file would be
/// loaded). The paths of a dropped file are dropped unread.
fn consume_drop(_event: DragDropEvent) -> bool {
    true
}

/// The attributes every webview of this copy starts from, the same in every profile. The
/// builder adds only the per-window parts (bounds, URL, handlers, the custom protocol).
///
/// - No web inspector: `wry` switches it on in a build with debug assertions.
/// - Nothing on disk: no cookie, cache or storage outlives the process.
/// - No download: a file the webview cannot show is dropped, never written.
/// - Every drop on the window is consumed ([`consume_drop`]); [`WebviewInstance::new`] replaces
///   that callback only when the configuration asks for one (banned in the client).
/// - [`NO_CONNECTIONS_SCRIPT`] first, [`NO_DRAG_SCRIPT`] second, [`NO_HELD_ENTER_SCRIPT`] third,
///   then the context-menu script when `disable_context_menu` is true.
///
/// The webview is built with the context of the program. The tests give none: a context needs GTK
/// and a display on Linux, and nothing here depends on it.
pub(crate) fn locked_attributes(
    web_context: Option<&mut WebContext>,
    disable_context_menu: bool,
) -> WebViewAttributes<'_> {
    let mut attributes = WebViewAttributes {
        context: web_context,
        ..Default::default()
    };
    attributes.devtools = false;
    attributes.incognito = true;
    attributes.download_started_handler = Some(Box::new(refuse_download));
    attributes.drag_drop_handler = Some(Box::new(consume_drop));
    attributes.initialization_scripts.clear();
    attributes
        .initialization_scripts
        .push(InitializationScript {
            script: NO_CONNECTIONS_SCRIPT.to_owned(),
            for_main_frame_only: true,
        });
    attributes
        .initialization_scripts
        .push(InitializationScript {
            script: NO_DRAG_SCRIPT.to_owned(),
            for_main_frame_only: true,
        });
    attributes
        .initialization_scripts
        .push(InitializationScript {
            script: NO_HELD_ENTER_SCRIPT.to_owned(),
            for_main_frame_only: true,
        });
    if disable_context_menu {
        attributes
            .initialization_scripts
            .push(InitializationScript {
                script: CONTEXT_MENU_SCRIPT.to_owned(),
                for_main_frame_only: true,
            });
    }
    attributes
}

/// Switches the features of [`crate::webkit_features::OFF`] off on the preferences of the built
/// webview. A feature this macOS does not offer stays as WebKit has it; its key is logged (a
/// constant name, no page data).
#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn switch_webkit_features(webview: &wry::WebView) {
    use cocoa::base::id;
    use objc::{class, msg_send, sel, sel_impl};
    use wry::WebViewExtMacOS;

    let wkwebview = webview.webview();
    unsafe {
        let wkwebview = &*wkwebview as *const _ as id;
        let configuration: id = msg_send![wkwebview, configuration];
        let preferences: id = msg_send![configuration, preferences];
        let has_list: cocoa::base::BOOL =
            msg_send![class!(WKPreferences), respondsToSelector: sel!(_features)];
        let features: id = if has_list == cocoa::base::NO {
            cocoa::base::nil
        } else {
            msg_send![class!(WKPreferences), _features]
        };
        for key in crate::webkit_features::switch_off(preferences, features) {
            tracing::warn!("WebKit feature not switched off: {key}");
        }
    }
}

/// The download handler: every download is refused, whatever its address.
fn refuse_download(_url: String, _path: &mut std::path::PathBuf) -> bool {
    false
}

#[derive(Clone)]
pub(crate) struct WebviewEdits {
    runtime: Rc<Runtime>,
    pub wry_queue: WryQueue,
    desktop_context: Rc<OnceCell<WeakDesktopContext>>,
}

impl WebviewEdits {
    fn new(runtime: Rc<Runtime>, wry_queue: WryQueue) -> Self {
        Self {
            runtime,
            wry_queue,
            desktop_context: Default::default(),
        }
    }

    fn set_desktop_context(&self, context: WeakDesktopContext) {
        _ = self.desktop_context.set(context);
    }

    /// Handle a request for [`EVENTS_PATH`]. Only the request the page of this webview makes is
    /// run (see [`event_of_request`]); a request that is not one, or that carries no event, is
    /// refused and never stops the process.
    pub(crate) fn handle_event(
        &self,
        request: wry::http::Request<Vec<u8>>,
        base_uri: &str,
        responder: wry::RequestAsyncResponder,
    ) {
        let event = match event_of_request(request, base_uri) {
            Ok(event) => event,
            Err(refused) => return responder.respond(refused_answer(&refused)),
        };
        // we need to wait for the mutex lock to let us munge the main thread..
        #[cfg(target_os = "android")]
        let _lock = crate::android_sync_lock::android_runtime_lock();
        let response = match event {
            ParsedEvent::Form {
                name,
                element,
                bubbles,
                form,
            } => self.handle_form_event(&name, element, bubbles, form),
            ParsedEvent::Html(event) => self.handle_html_event(event),
        };
        match serde_json::to_vec(&response) {
            Ok(body) => responder.respond(wry::http::Response::new(body)),
            Err(_) => responder.respond(refused_answer(&EventRefused::Unreadable)),
        }
    }

    /// Runs a form event that this crate parsed. The form data is dropped, and so wiped, with the
    /// event when the last handler lets it go.
    fn handle_form_event(
        &self,
        name: &str,
        element: ElementId,
        bubbles: bool,
        form: DesktopFormData,
    ) -> SynchronousEventResponse {
        let data: Rc<dyn std::any::Any> = Rc::new(PlatformEventData::new(Box::new(form)));
        let event = dioxus_core::Event::new(data, bubbles);
        self.runtime.handle_event(name, event.clone(), element);
        SynchronousEventResponse::new(!event.default_action_enabled())
    }

    pub fn handle_html_event(&self, event: HtmlEvent) -> SynchronousEventResponse {
        let HtmlEvent {
            element,
            name,
            bubbles,
            data,
        } = event;
        let Some(desktop_context) = self.desktop_context.get() else {
            tracing::error!(
                "Tried to handle event before setting the desktop context on the event handler"
            );
            return Default::default();
        };

        let desktop_context = desktop_context.upgrade().unwrap();

        let query = desktop_context.query.clone();
        let hovered_file = desktop_context.file_hover.clone();

        // check for a mounted event placeholder and replace it with a desktop specific element
        let as_any = match data {
            dioxus_html::EventData::Mounted => {
                let element = DesktopElement::new(element, desktop_context.clone(), query.clone());
                Rc::new(PlatformEventData::new(Box::new(element)))
            }
            // A form event never takes this path: `parse_event` reads every form event itself
            // and refuses field text on any other event.
            dioxus_html::EventData::Form(_) => {
                tracing::error!("Refused a form event on the runtime path");
                return SynchronousEventResponse::new(true);
            }
            // Which also includes drops...
            dioxus_html::EventData::Drag(ref drag) => {
                // we want to override this with a native file engine, provided by the most recent drag event
                let full_file_paths = hovered_file.current_paths();

                let xfer_data = drag.data_transfer.clone();
                let new_file_data = xfer_data
                    .files
                    .iter()
                    .map(|f| {
                        let new_path = full_file_paths
                            .iter()
                            .find(|p| p.ends_with(&f.path))
                            .unwrap_or(&f.path);
                        SerializedFileData {
                            path: new_path.clone(),
                            ..f.clone()
                        }
                    })
                    .collect::<Vec<_>>();
                let new_xfer_data = dioxus_html::SerializedDataTransfer {
                    files: new_file_data,
                    ..xfer_data
                };

                Rc::new(PlatformEventData::new(Box::new(DesktopFileDragEvent {
                    mouse: drag.mouse.clone(),
                    data_transfer: new_xfer_data,
                    files: full_file_paths,
                })))
            }
            _ => data.into_any(),
        };

        let event = dioxus_core::Event::new(as_any, bubbles);
        self.runtime.handle_event(&name, event.clone(), element);

        // Get the response from the event
        SynchronousEventResponse::new(!event.default_action_enabled())
    }
}

pub(crate) struct WebviewInstance {
    pub dom: VirtualDom,
    pub edits: WebviewEdits,
    pub desktop_context: DesktopContext,
    pub waker: Waker,

    // Wry assumes the webcontext is alive for the lifetime of the webview.
    // We need to keep the webcontext alive, otherwise the webview will crash
    _web_context: WebContext,

    // Same with the menu.
    // Currently it's a DioxusMenu because 1) we don't touch it and 2) we support a number of platforms
    // like ios where muda does not give us a menu type. It sucks but alas.
    //
    // This would be a good thing for someone looking to contribute to fix.
    _menu: Option<DioxusMenu>,
}

impl WebviewInstance {
    pub(crate) fn new(
        mut cfg: Config,
        mut dom: VirtualDom,
        shared: Rc<SharedContext>,
    ) -> WebviewInstance {
        let mut window = cfg.window.clone();

        // tao makes small windows for some reason, make them bigger on desktop
        //
        // on mobile, we want them to be `None` so tao makes them the size of the screen. Otherwise we
        // get a window that is not the size of the screen and weird black bars.
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            if cfg.window.window.inner_size.is_none() {
                window = window.with_inner_size(tao::dpi::LogicalSize::new(800.0, 600.0));
            }
        }

        let window = Arc::new(window.build(&shared.target).unwrap());
        if let Some(on_build) = cfg.on_window.as_mut() {
            on_build(window.clone(), &mut dom);
        }

        // https://developer.apple.com/documentation/appkit/nswindowcollectionbehavior/nswindowcollectionbehaviormanaged
        // Pigeon Swarm patch: the window is not restorable, so AppKit keeps no state of it for
        // the next launch (`tao` answers YES to secure restorable state and never says no).
        #[cfg(target_os = "macos")]
        #[allow(deprecated)]
        {
            use cocoa::appkit::NSWindowCollectionBehavior;
            use cocoa::base::{id, NO};
            use objc::{msg_send, sel, sel_impl};
            use tao::platform::macos::WindowExtMacOS;

            unsafe {
                let window: id = window.ns_window() as id;
                let _: () = msg_send![window, setCollectionBehavior: NSWindowCollectionBehavior::NSWindowCollectionBehaviorManaged];
                let _: () = msg_send![window, setRestorable: NO];
            }
        }

        let mut web_context = WebContext::new(cfg.data_dir.clone().or_else(|| {
            // On Windows, WebView2 defaults to storing its data next to the executable.
            // This fails on certain drives (e.g. ReFS dev drives, Program Files) where the
            // directory may not be writable. Fall back to %LOCALAPPDATA%/<exe_name> automatically.
            if cfg!(windows) {
                let exe = std::env::current_exe().ok()?;
                let name = exe.file_stem()?.to_str()?;
                let local_app_data = std::env::var("LOCALAPPDATA").ok()?;
                Some(std::path::PathBuf::from(local_app_data).join(name))
            } else {
                None
            }
        }));
        let asset_handlers = AssetHandlerRegistry::new();
        let edits = WebviewEdits::new(dom.runtime(), WryQueue::default());
        let file_hover = NativeFileHover::default();
        let headless = !cfg.window.window.visible;

        let embedded_assets = cfg.embedded_assets;
        let request_handler = {
            to_owned![
                cfg.custom_head,
                cfg.custom_index,
                cfg.content_security_policy,
                cfg.root_name,
                asset_handlers,
                edits
            ];

            #[cfg(feature = "tokio_runtime")]
            let tokio_rt = tokio::runtime::Handle::current();

            move |_id: WebViewId, request, responder: RequestAsyncResponder| {
                #[cfg(feature = "tokio_runtime")]
                let _guard = tokio_rt.enter();

                protocol::desktop_handler(
                    request,
                    asset_handlers.clone(),
                    responder,
                    &edits,
                    custom_head.clone(),
                    custom_index.clone(),
                    &content_security_policy,
                    embedded_assets,
                    &root_name,
                    headless,
                )
            }
        };

        let ipc_handler = {
            let window_id = window.id();
            to_owned![shared.proxy];
            move |payload: wry::http::Request<String>| {
                // A message of anything but the page of this webview is dropped.
                if !is_own_uri(payload.uri(), protocol::BASE_URI) {
                    return;
                }
                // defer the event to the main thread
                let body = payload.into_body();
                if let Ok(msg) = serde_json::from_str(&body) {
                    _ = proxy.send_event(UserWindowEvent::Ipc { id: window_id, msg });
                }
            }
        };

        let file_drop_handler = {
            to_owned![file_hover];
            let (proxy, window_id) = (shared.proxy.to_owned(), window.id());
            move |evt: DragDropEvent| {
                if cfg!(not(windows)) {
                    // Update the most recent file drop event - when the event comes in from the webview we can use the
                    // most recent event to build a new event with the files in it.
                    file_hover.set(evt);
                } else {
                    // Windows webview blocks HTML-native events when the drop handler is provided.
                    // The problem is that the HTML-native events don't provide the file, so we need this.
                    // Solution: this glue code to mimic drag drop events.
                    file_hover.set(evt.clone());
                    match evt {
                        wry::DragDropEvent::Drop {
                            paths: _,
                            position: _,
                        } => {
                            _ = proxy.send_event(UserWindowEvent::WindowsDragDrop(window_id));
                        }
                        wry::DragDropEvent::Over { position } => {
                            _ = proxy.send_event(UserWindowEvent::WindowsDragOver(
                                window_id, position.0, position.1,
                            ));
                        }
                        wry::DragDropEvent::Leave => {
                            _ = proxy.send_event(UserWindowEvent::WindowsDragLeave(window_id));
                        }
                        _ => {}
                    }
                }

                false
            }
        };

        let navigation_handler = cfg.navigation_handler.take();
        let page_loaded = AtomicBool::new(false);

        let attributes = locked_attributes(Some(&mut web_context), cfg.disable_context_menu);
        let mut webview = WebViewBuilder::new_with_attributes(attributes)
            .with_bounds(wry::Rect {
                position: wry::dpi::Position::Logical(wry::dpi::LogicalPosition::new(0.0, 0.0)),
                size: wry::dpi::Size::Physical(wry::dpi::PhysicalSize::new(
                    window.inner_size().width,
                    window.inner_size().height,
                )),
            })
            .with_transparent(cfg.window.window.transparent)
            .with_url("dioxus://index.html/")
            .with_ipc_handler(ipc_handler)
            .with_navigation_handler(move |var| {
                // Serve the index and assets.
                if var.starts_with("dioxus://")
                    || var.starts_with("http://dioxus.")
                    || var.starts_with("https://dioxus.")
                {
                    // After the page has loaded once, don't allow any more navigation
                    let page_loaded = page_loaded.swap(true, std::sync::atomic::Ordering::SeqCst);
                    return !page_loaded;
                }

                // External links are dropped. Prevents the webview from navigating
                if var.starts_with("http://")
                    || var.starts_with("https://")
                    || var.starts_with("mailto:")
                {
                    return false;
                }

                // By default, every other URL is denied.
                // Users can customize this to allow domains/routes/patterns.
                navigation_handler
                    .as_ref()
                    .map(|f| f(&var))
                    .unwrap_or(false)
            })
            .with_asynchronous_custom_protocol(String::from("dioxus"), request_handler);

        // Enable https scheme on android, needed for secure context API, like the geolocation API
        #[cfg(target_os = "android")]
        {
            use wry::WebViewBuilderExtAndroid as _;

            webview = webview.with_https_scheme(true);
        };

        // Disable the webview default shortcuts to disable the reload shortcut
        #[cfg(target_os = "windows")]
        {
            use wry::WebViewBuilderExtWindows;
            webview = webview.with_browser_accelerator_keys(false);
        }

        if !cfg.disable_file_drop_handler {
            webview = webview.with_drag_drop_handler(file_drop_handler);
        }

        if let Some(color) = cfg.background_color {
            webview = webview.with_background_color(color);
        }

        for (name, handler) in cfg.protocols.drain(..) {
            #[cfg(feature = "tokio_runtime")]
            let tokio_rt = tokio::runtime::Handle::current();

            webview = webview.with_custom_protocol(name, move |a, b| {
                #[cfg(feature = "tokio_runtime")]
                let _guard = tokio_rt.enter();
                handler(a, b)
            });
        }

        for (name, handler) in cfg.asynchronous_protocols.drain(..) {
            #[cfg(feature = "tokio_runtime")]
            let tokio_rt = tokio::runtime::Handle::current();

            webview = webview.with_asynchronous_custom_protocol(name, move |a, b, c| {
                #[cfg(feature = "tokio_runtime")]
                let _guard = tokio_rt.enter();
                handler(a, b, c)
            });
        }

        // Only the default menu bar takes other words later: a menu of the caller is the caller's.
        let has_default_menu = matches!(cfg.menu, MenuBuilderState::Unset);
        let menu = if cfg!(not(any(target_os = "android", target_os = "ios"))) {
            let menu_option = cfg.menu.into_menu(&cfg.menu_texts);
            if let Some(menu) = &menu_option {
                crate::menubar::init_menu_bar(menu, &window);
            }
            menu_option
        } else {
            None
        };

        #[cfg(target_os = "windows")]
        {
            use wry::WebViewBuilderExtWindows;
            if let Some(additional_windows_args) = &cfg.additional_windows_args {
                webview = webview.with_additional_browser_args(additional_windows_args);
            }
        }

        #[cfg(target_os = "linux")]
        {
            use tao::platform::unix::WindowExtUnix;
            crate::webkit_sandbox::refuse_gtk_inspector(window.gtk_window());
        }

        #[cfg(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "ios",
            target_os = "android"
        ))]
        let webview = if cfg.as_child_window {
            webview.build_as_child(&window)
        } else {
            webview.build(&window)
        };

        #[cfg(not(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "ios",
            target_os = "android"
        )))]
        let webview = {
            use tao::platform::unix::WindowExtUnix;
            use wry::WebViewBuilderExtUnix;
            let vbox = window.default_vbox().unwrap();
            webview.build_gtk(vbox)
        };
        let webview = webview.unwrap();
        #[cfg(target_os = "macos")]
        switch_webkit_features(&webview);

        let desktop_context = Rc::from(DesktopService::new(
            webview,
            window,
            shared.clone(),
            asset_handlers,
            file_hover,
            cfg.window_close_behavior,
            menu.clone().filter(|_| has_default_menu),
        ));

        // Provide the desktop context to the virtual dom and edit handler
        edits.set_desktop_context(Rc::downgrade(&desktop_context));
        let provider: Rc<dyn Document> = Rc::new(DesktopDocument::new(desktop_context.clone()));
        let history_provider: Rc<dyn History> = Rc::new(MemoryHistory::default());
        dom.in_scope(ScopeId::ROOT, || {
            provide_context(desktop_context.clone());
            provide_context(provider);
            provide_context(history_provider);
        });

        // Request an initial redraw
        desktop_context.window.request_redraw();

        WebviewInstance {
            dom,
            edits,
            waker: tao_waker(shared.proxy.clone(), desktop_context.window.id()),
            desktop_context,
            _menu: menu,
            _web_context: web_context,
        }
    }

    pub fn poll_vdom(&mut self) {
        let mut cx = std::task::Context::from_waker(&self.waker);

        // Continuously poll the virtualdom until it's pending
        // Wait for work will return Ready when it has edits to be sent to the webview
        // It will return Pending when it needs to be polled again - nothing is ready
        loop {
            // If we're waiting for a render, wait for it to finish before we continue
            let edits_flushed_poll = self.edits.wry_queue.poll_edits_flushed(&mut cx);
            if edits_flushed_poll.is_pending() {
                return;
            }

            {
                // lock the hack-ed in lock sync wry has some thread-safety issues with event handlers and async tasks
                #[cfg(target_os = "android")]
                let _lock = crate::android_sync_lock::android_runtime_lock();
                let fut = self.dom.wait_for_work();
                pin_mut!(fut);

                match fut.poll_unpin(&mut cx) {
                    std::task::Poll::Ready(_) => {}
                    std::task::Poll::Pending => return,
                }
            }

            // lock the hack-ed in lock sync wry has some thread-safety issues with event handlers
            #[cfg(target_os = "android")]
            let _lock = crate::android_sync_lock::android_runtime_lock();

            self.edits
                .wry_queue
                .with_mutation_state_mut(|f| self.dom.render_immediate(f));
            self.edits.wry_queue.send_edits();
        }
    }
}

/// A synchronous response to a browser event which may prevent the default browser's action
#[derive(serde::Serialize, Default)]
pub struct SynchronousEventResponse {
    #[serde(rename = "preventDefault")]
    prevent_default: bool,
}

impl SynchronousEventResponse {
    /// Create a new SynchronousEventResponse
    #[allow(unused)]
    pub fn new(prevent_default: bool) -> Self {
        Self { prevent_default }
    }
}

/// A webview that is queued to be created. We can't spawn webviews outside of the main event loop because it may
/// block on windows so we queue them into the shared context and then create them when the main event loop is ready.
pub(crate) struct PendingWebview {
    dom: VirtualDom,
    cfg: Config,
    sender: futures_channel::oneshot::Sender<DesktopContext>,
}

impl PendingWebview {
    pub(crate) fn new(dom: VirtualDom, cfg: Config) -> (Self, PendingDesktopContext) {
        let (sender, receiver) = futures_channel::oneshot::channel();
        let webview = Self { dom, cfg, sender };
        let pending = PendingDesktopContext { receiver };
        (webview, pending)
    }

    pub(crate) fn create_window(self, shared: &Rc<SharedContext>) -> WebviewInstance {
        let window = WebviewInstance::new(self.cfg, self.dom, shared.clone());

        let cx = window
            .dom
            .in_scope(ScopeId::ROOT, consume_context::<Rc<DesktopService>>);
        _ = self.sender.send(cx);

        window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(file: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(file);
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn every_webview_starts_without_inspector_store_download_or_drop_callback() {
        let mut attributes = locked_attributes(None, true);
        assert!(!attributes.devtools, "web inspector");
        assert!(attributes.incognito, "data store on disk");
        // Every drop on the window is consumed and never reaches WebKit: with no callback `wry`
        // hands it to WebKit, which inserts a dropped text into a field or loads a dropped file.
        let drop = attributes
            .drag_drop_handler
            .as_ref()
            .expect("a drag-and-drop callback that consumes every drop");
        for event in [
            DragDropEvent::Enter {
                paths: vec![std::path::PathBuf::from("/tmp/planted.txt")],
                position: (1, 1),
            },
            DragDropEvent::Over { position: (2, 2) },
            DragDropEvent::Drop {
                paths: vec![std::path::PathBuf::from("/tmp/planted.txt")],
                position: (2, 2),
            },
            DragDropEvent::Leave,
        ] {
            assert!(drop(event), "a drag event reached WebKit");
        }
        let download = attributes
            .download_started_handler
            .as_mut()
            .expect("a download handler");
        for url in [
            "dioxus://index.html/",
            "dioxus://index.html/app.css",
            "https://example.invalid/file.zip",
            "blob:dioxus://index.html/0",
        ] {
            let mut path = std::path::PathBuf::from("/tmp/download");
            assert!(!download(url.to_owned(), &mut path), "{url}");
        }
    }

    #[test]
    fn the_connection_script_runs_first_in_every_configuration() {
        for disable_context_menu in [true, false] {
            let scripts = locked_attributes(None, disable_context_menu).initialization_scripts;
            assert_eq!(scripts[0].script, NO_CONNECTIONS_SCRIPT);
            assert!(scripts[0].for_main_frame_only);
        }
        for name in [
            "RTCPeerConnection",
            "webkitRTCPeerConnection",
            "RTCDataChannel",
        ] {
            assert!(
                NO_CONNECTIONS_SCRIPT.contains(&format!("\"{name}\"")),
                "{name}"
            );
        }
        assert!(NO_CONNECTIONS_SCRIPT.contains("        delete window[name];\n"));
        assert!(NO_CONNECTIONS_SCRIPT.contains("    delete Navigator.prototype.mediaDevices;\n"));
        // A `link` with a resource hint resolves a name or opens a connection whatever the
        // policy says (measured: `dns-prefetch` rendered by the interpreter, which sets
        // attributes with `setAttribute`), so the hint never reaches the element.
        for hint in [
            "dns-prefetch",
            "preconnect",
            "prefetch",
            "prerender",
            "preload",
            "modulepreload",
        ] {
            assert!(
                NO_CONNECTIONS_SCRIPT.contains(&format!("\"{hint}\"")),
                "{hint}"
            );
        }
        for guarded in [
            "    Element.prototype.setAttribute = function (name, value) {\n        if (isHint(this, name, value)) return;\n",
            "    Element.prototype.setAttributeNS = function (ns, name, value) {\n        if (isHint(this, String(name).split(\":\").pop(), value)) return;\n",
            "    Object.defineProperty(HTMLLinkElement.prototype, \"rel\", {\n",
        ] {
            assert!(NO_CONNECTIONS_SCRIPT.contains(guarded), "{guarded}");
        }
        // A press on a link looks its host up and connects before the navigation handler is
        // asked (measured on WebKitGTK), so no press on a link goes on.
        assert!(NO_CONNECTIONS_SCRIPT.contains("event.target.closest(\"a, area\")"));
        assert!(NO_CONNECTIONS_SCRIPT.contains(
            "for (const name of [\"click\", \"auxclick\"]) window.addEventListener(name, refuseLink, true);\n"
        ));
    }

    #[test]
    fn the_drag_script_runs_second_in_every_configuration() {
        // A drag of a selection out of a revealed secret field or of the seed would put its
        // characters in a drop target; the client uses no drag, so every drag is refused at its
        // start, and a drop inside the page is refused too.
        for disable_context_menu in [true, false] {
            let scripts = locked_attributes(None, disable_context_menu).initialization_scripts;
            assert_eq!(scripts[1].script, NO_DRAG_SCRIPT);
            assert!(scripts[1].for_main_frame_only);
        }
        for name in ["dragstart", "dragenter", "dragover", "drop"] {
            assert!(NO_DRAG_SCRIPT.contains(&format!("\"{name}\"")), "{name}");
        }
        assert!(NO_DRAG_SCRIPT.contains("        event.preventDefault();\n"));
        // Capture phase on the window: before any listener of the page.
        assert!(NO_DRAG_SCRIPT.contains("        window.addEventListener(name, refuse, true);\n"));
        // Nothing of the drag crosses to the process: the script sends no request.
        for crossing in ["fetch", "XMLHttpRequest", "ipc", "getData"] {
            assert!(!NO_DRAG_SCRIPT.contains(crossing), "{crossing}");
        }
    }

    #[test]
    fn the_script_against_a_held_enter_runs_third_in_every_configuration() {
        for disable_context_menu in [true, false] {
            let scripts = locked_attributes(None, disable_context_menu).initialization_scripts;
            assert_eq!(scripts[2].script, NO_HELD_ENTER_SCRIPT);
            assert!(scripts[2].for_main_frame_only);
        }
    }

    #[test]
    fn the_script_against_a_held_enter_stops_every_repeat_and_sends_nothing() {
        // The first event of a press goes on, and a field of several lines keeps its new lines.
        assert!(NO_HELD_ENTER_SCRIPT.contains(
            "        if (event.key !== \"Enter\" || !event.repeat) return;\n        if (event.target instanceof HTMLTextAreaElement) return;\n        event.preventDefault();\n"
        ));
        // Capture phase on the window: before the page presses a button or submits a form.
        assert!(NO_HELD_ENTER_SCRIPT
            .contains("    window.addEventListener(\"keydown\", refuseRepeat, true);\n"));
        // No key and no text crosses to the process: the script sends no request.
        for crossing in ["fetch", "XMLHttpRequest", "ipc", "value"] {
            assert!(!NO_HELD_ENTER_SCRIPT.contains(crossing), "{crossing}");
        }
    }

    #[test]
    fn the_context_menu_script_is_installed_when_the_configuration_asks() {
        let scripts = locked_attributes(None, true).initialization_scripts;
        assert_eq!(scripts.len(), 4);
        assert_eq!(scripts[3].script, CONTEXT_MENU_SCRIPT);
        assert!(scripts[3].for_main_frame_only);
        assert!(CONTEXT_MENU_SCRIPT.contains("addEventListener('contextmenu'"));
        assert!(CONTEXT_MENU_SCRIPT.contains("e.preventDefault()"));
        let scripts = locked_attributes(None, false).initialization_scripts;
        assert_eq!(scripts.len(), 3);
        assert_eq!(scripts[0].script, NO_CONNECTIONS_SCRIPT);
        assert_eq!(scripts[1].script, NO_DRAG_SCRIPT);
        assert_eq!(scripts[2].script, NO_HELD_ENTER_SCRIPT);
    }

    #[test]
    fn the_builder_starts_from_the_locked_attributes_and_changes_none_of_them() {
        let text = src("webview.rs");
        let code = &text[..text.find("#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(
            code.matches("WebViewBuilder::new").count(),
            1,
            "one builder in this file"
        );
        assert!(code.contains(
            "let attributes = locked_attributes(Some(&mut web_context), cfg.disable_context_menu);\n        let mut webview = WebViewBuilder::new_with_attributes(attributes)"
        ));
        for setter in [
            ".with_devtools(",
            ".with_incognito(",
            ".with_download_started_handler(",
            ".with_download_completed_handler(",
            ".with_initialization_script",
            ".with_new_window_req_handler(",
            ".with_clipboard(",
        ] {
            assert!(!code.contains(setter), "{setter}");
        }
        // The drag-and-drop callback is added only when the configuration asks for it.
        assert!(code.contains(
            "if !cfg.disable_file_drop_handler {\n            webview = webview.with_drag_drop_handler(file_drop_handler);\n        }"
        ));
        assert_eq!(code.matches(".with_drag_drop_handler(").count(), 1);
    }
}

/// F2: a typed secret crosses in the body only, as hex, and every copy this crate makes is wiped.
#[cfg(test)]
mod event_tests {
    use super::*;
    use wry::http::Request;

    const PLANTED: &str = "PLANTED\"q\\uote é ü";
    const NEEDLES: [&str; 3] = ["PLANTED", "504c414e544544", "uote"];

    fn hex(text: &str) -> String {
        text.bytes().map(|byte| format!("{byte:02x}")).collect()
    }

    fn holds_planted(text: &str) -> bool {
        NEEDLES.iter().any(|needle| text.contains(needle))
    }

    fn own(body: &str, mark: Option<&str>) -> Request<Vec<u8>> {
        let mut request = Request::builder()
            .method("POST")
            .uri("dioxus://index.html/__events");
        if let Some(mark) = mark {
            request = request.header(EVENT_HEADER, mark);
        }
        request.body(body.as_bytes().to_vec()).unwrap()
    }

    fn submit(text_field: &str) -> String {
        format!(
            r#"{{"name":"submit","element":3,"bubbles":true,"data":{{"value":"{}","values":[{{"key":"password","text":{text_field}}},{{"key":"empty","text":""}}],"valid":true}}}}"#,
            hex("")
        )
    }

    /// A tracing subscriber that keeps the text of every event, so a test can read what would
    /// have been logged.
    #[derive(Default, Clone)]
    struct Captured(std::sync::Arc<std::sync::Mutex<String>>);

    impl tracing::field::Visit for Captured {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            let mut text = self.0.lock().unwrap();
            text.push_str(&format!("{}={value:?};", field.name()));
        }
    }

    impl tracing::Subscriber for Captured {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = self.clone();
            event.record(&mut visitor);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn a_form_event_crosses_in_the_body_as_hex_and_comes_out_whole() {
        let body = submit(&format!("\"{}\"", hex(PLANTED)));
        let parsed = event_of_request(own(&body, Some(EVENT_MARK)), "dioxus://index.html/");
        let Ok(ParsedEvent::Form {
            name,
            element,
            bubbles,
            form,
        }) = parsed
        else {
            panic!("a form event");
        };
        assert_eq!(
            (name.as_str(), element, bubbles),
            ("submit", ElementId(3), true)
        );
        assert_eq!(form.value, "");
        assert!(form.valid);
        let values: Vec<(String, String)> = form
            .values
            .iter()
            .map(|(key, value)| match value {
                FormValue::Text(text) => (key.clone(), text.clone()),
                FormValue::File(_) => panic!("no file"),
            })
            .collect();
        assert_eq!(
            values,
            [
                ("password".to_owned(), PLANTED.to_owned()),
                ("empty".to_owned(), String::new())
            ]
        );
    }

    #[test]
    fn the_header_route_is_gone() {
        let event = submit(&format!("\"{}\"", hex(PLANTED)));
        let encoded = base64::Engine::encode(&base64::prelude::BASE64_STANDARD, event.as_bytes());
        // What the interpreter of upstream sends: the event in the `dioxus-data` header.
        let upstream = Request::builder()
            .method("POST")
            .uri("dioxus://index.html/__events")
            .header("dioxus-data", encoded.as_str())
            .body(Vec::new())
            .unwrap();
        assert!(matches!(
            event_of_request(upstream, "dioxus://index.html/"),
            Err(EventRefused::NotOwn)
        ));
        // The marker header with anything but its constant value, and a marked request with no body.
        assert!(matches!(
            event_of_request(own(&event, Some(&encoded)), "dioxus://index.html/"),
            Err(EventRefused::NotOwn)
        ));
        assert!(matches!(
            event_of_request(own("", Some(EVENT_MARK)), "dioxus://index.html/"),
            Err(EventRefused::Unreadable)
        ));
    }

    #[test]
    fn an_unreadable_event_is_refused_with_constant_text_and_no_log_holds_the_typed_text() {
        let captured = Captured::default();
        let bodies = [
            // Not hex, an escape inside the text, a wrong type, broken JSON, an odd length.
            submit(&format!("\"{PLANTED}x\"").replace('"', "")),
            submit(&format!("\"{}\"", "PLANTED\\u0041")),
            submit(&format!("\"{}zz\"", hex(PLANTED))),
            submit(&format!("\"{}0\"", hex(PLANTED))),
            submit(&format!("[\"{}\"]", hex(PLANTED))),
            format!("{{\"name\":\"submit\",\"data\":{{\"value\":\"{PLANTED}"),
            // A form value on an event that is not a form event.
            format!(
                r#"{{"name":"click","element":3,"bubbles":true,"data":{{"values":[{{"key":"password","text":"{}"}}]}}}}"#,
                hex(PLANTED)
            ),
        ];
        tracing::subscriber::with_default(captured.clone(), || {
            for body in &bodies {
                let refused = parse_event(body.as_bytes());
                let Err(refused) = refused else {
                    panic!("refused: {body}");
                };
                assert_eq!(refused, EventRefused::Unreadable, "{body}");
                assert!(!holds_planted(&format!("{refused:?}")), "{body}");
            }
        });
        let logged = captured.0.lock().unwrap().clone();
        assert!(
            logged.contains("message="),
            "the refusal is logged: {logged}"
        );
        assert!(!holds_planted(&logged), "{logged}");
    }

    #[test]
    fn a_refused_request_gets_403_or_400_and_the_answer_holds_nothing_of_it() {
        let not_own = refused_answer(&EventRefused::NotOwn);
        assert_eq!(not_own.status(), 403);
        assert!(not_own.body().is_empty());
        let unreadable = refused_answer(&EventRefused::Unreadable);
        assert_eq!(unreadable.status(), 400);
        assert_eq!(unreadable.body(), br#"{"preventDefault":true}"#);
    }

    #[test]
    fn an_event_that_is_not_a_form_event_takes_the_runtime_path() {
        let copy = r#"{"name":"copy","element":4,"bubbles":true,"data":{}}"#;
        let Ok(ParsedEvent::Html(event)) = parse_event(copy.as_bytes()) else {
            panic!("the runtime path");
        };
        assert_eq!((event.name.as_str(), event.element), ("copy", ElementId(4)));
    }

    #[test]
    fn the_hex_decoder_takes_only_whole_lowercase_or_uppercase_pairs() {
        assert_eq!(decode_hex("41c3a9").unwrap().as_str(), "Aé");
        assert_eq!(decode_hex("41C3A9").unwrap().as_str(), "Aé");
        assert_eq!(decode_hex("").unwrap().as_str(), "");
        for refused in ["4", "4g", "c3", "+41", " 41"] {
            assert!(decode_hex(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_wipe_of_the_form_data_zeroes_every_buffer_it_holds() {
        let mut form = DesktopFormData {
            value: PLANTED.to_owned(),
            valid: true,
            values: vec![("password".to_owned(), FormValue::Text(PLANTED.to_owned()))],
        };
        let buffers: Vec<(*const u8, usize)> = {
            let FormValue::Text(text) = &form.values[0].1 else {
                unreachable!()
            };
            vec![
                (form.value.as_ptr(), form.value.len()),
                (text.as_ptr(), text.len()),
                (form.values[0].0.as_ptr(), form.values[0].0.len()),
            ]
        };
        form.wipe();
        for (pointer, len) in buffers {
            // The buffers are still allocated: `wipe` zeroes and clears, it frees nothing.
            let bytes = unsafe { std::slice::from_raw_parts(pointer, len) };
            assert!(bytes.iter().all(|byte| *byte == 0), "{bytes:?}");
        }
    }

    #[test]
    fn the_boot_script_sends_every_event_in_the_body_with_form_text_as_hex() {
        let script = crate::protocol::module_loader("main", true);
        assert!(script.contains("window.interpreter.sendSerializedEvent = function (body) {"));
        assert!(script.contains(&format!(
            "xhr.setRequestHeader(\"{EVENT_HEADER}\", \"{EVENT_MARK}\");"
        )));
        assert!(script.contains("xhr.send(JSON.stringify("));
        assert!(script.contains("padStart(2, \"0\")"));
        assert!(script.contains(
            "const formEvents = [\"change\", \"input\", \"invalid\", \"reset\", \"submit\"];"
        ));
        assert!(script.contains("delete data.values;"));
        for refused in ["dioxus-data", "btoa(", "handleVirtualdomEventSync("] {
            let own_part = &script[script
                .find("window.interpreter.sendSerializedEvent =")
                .unwrap()..];
            assert!(!own_part.contains(refused), "{refused}");
        }
    }
}
