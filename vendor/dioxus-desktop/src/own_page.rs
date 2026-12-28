//! Which requests and messages come from the page of this webview.
//!
//! Pigeon Swarm patch: upstream answered every request for a reserved path of the custom protocol,
//! whoever made it. The custom protocol and the message channel are reachable only from content
//! inside this webview, so the checks here are about a frame of another origin. Every reserved
//! path goes through [`marked_request`], and every message through [`is_own_uri`].

use wry::http::{header, HeaderValue, Method, Request, Uri};

/// Returns whether `uri` has the scheme and the host of `base_uri`, the URL the page is served
/// from.
///
/// On macOS the URL of a message is the URL of the frame that sent it. On Linux it is the URL of
/// the main frame, so there the check holds only while the page has no frame of another origin.
pub(crate) fn is_own_uri(uri: &Uri, base_uri: &str) -> bool {
    let Ok(base) = base_uri.parse::<Uri>() else {
        return false;
    };
    uri.scheme().is_some()
        && uri.scheme() == base.scheme()
        && uri.authority().is_some()
        && uri.authority() == base.authority()
}

/// Returns the value of the header `marker` when the page of this webview made `request` for the
/// reserved path `path`, and `None` for any other request.
///
/// - the method is `method`, the URL has the scheme and the host of `base_uri`, no query, and the
///   path `path` (upstream script joins the base and the path with a second slash, so leading
///   slashes do not count);
/// - the header `marker` is there. No element (`img`, `script`, a form) and no `no-cors` request
///   can set a header of that name;
/// - there is no `Origin` header, or it names the origin of `base_uri`. A frame of another origin
///   can set `marker` only on a CORS request, and the webview puts `Origin` on that one. WKWebView
///   sends such a request to a custom protocol without a preflight, so this is the check that
///   refuses it.
pub(crate) fn marked_request<'a, T>(
    request: &'a Request<T>,
    base_uri: &str,
    method: &Method,
    path: &str,
    marker: &str,
) -> Option<&'a HeaderValue> {
    let uri = request.uri();
    let own_origin = base_uri.trim_end_matches('/');
    let origin = request.headers().get(header::ORIGIN);
    if request.method() != method
        || !is_own_uri(uri, base_uri)
        || uri.query().is_some()
        || uri.path().trim_start_matches('/') != path
        || origin.is_some_and(|origin| origin.as_bytes() != own_origin.as_bytes())
    {
        return None;
    }
    request.headers().get(marker)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "dioxus://index.html/";
    const MARKER: &str = "dioxus-data";

    fn marked(method: &str, uri: &str, headers: &[(&str, &str)]) -> Option<String> {
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Vec::<u8>::new()).unwrap();
        marked_request(&request, BASE, &Method::POST, "__events", MARKER)
            .map(|value| value.to_str().unwrap().to_owned())
    }

    #[test]
    fn only_a_marked_request_of_the_own_page_is_taken() {
        let uri = "dioxus://index.html/__events";
        let data = (MARKER, "e30=");
        let own = ("origin", "dioxus://index.html");
        assert_eq!(marked("POST", uri, &[data]), Some("e30=".to_owned()));
        assert_eq!(marked("POST", uri, &[data, own]), Some("e30=".to_owned()));
        // The second slash of the upstream script.
        assert_eq!(
            marked("POST", "dioxus://index.html//__events", &[data, own]),
            Some("e30=".to_owned())
        );
        // No marker: a form or a `no-cors` request of any frame.
        assert_eq!(marked("POST", uri, &[own]), None);
        // Another origin that sets the marker, and a preflight.
        assert_eq!(marked("POST", uri, &[data, ("origin", "null")]), None);
        assert_eq!(
            marked("POST", uri, &[data, ("origin", "https://example.invalid")]),
            None
        );
        assert_eq!(
            marked(
                "POST",
                uri,
                &[data, ("origin", "dioxus://index.html.invalid")]
            ),
            None
        );
        assert_eq!(marked("OPTIONS", uri, &[("origin", "null")]), None);
        assert_eq!(marked("GET", uri, &[data]), None);
        // Another scheme, host or path, and a query.
        assert_eq!(marked("POST", "https://index.html/__events", &[data]), None);
        assert_eq!(marked("POST", "dioxus://other/__events", &[data]), None);
        assert_eq!(
            marked("POST", "dioxus://index.html/__events/", &[data]),
            None
        );
        assert_eq!(
            marked("POST", "dioxus://index.html/x/__events", &[data]),
            None
        );
        assert_eq!(
            marked("POST", "dioxus://index.html/__events?x", &[data]),
            None
        );
        assert_eq!(marked("POST", "/__events", &[data]), None);
    }

    #[test]
    fn only_the_scheme_and_host_of_the_page_are_own() {
        let own = |uri: &str| is_own_uri(&uri.parse().unwrap(), BASE);
        assert!(own("dioxus://index.html/"));
        assert!(own("dioxus://index.html/any/path?query"));
        assert!(!own("dioxus://index.html.invalid/"));
        assert!(!own("dioxus://other/"));
        assert!(!own("https://index.html/"));
        assert!(!own("about:blank"));
        assert!(!own("/"));
        assert!(!is_own_uri(&BASE.parse().unwrap(), "not a url"));
    }
}
