<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0016 — Link previews built by the sender

- Status: **Proposed** (2026-10-24). A design note. Decided on 2026-10-24:
  - the sender's client builds the preview;
  - it travels inside the encrypted message;
  - nobody else fetches the link (no node, no receiver);
  - creating previews is on by default and the user can turn it off (O1, closed).

  Everything else below (every number, field, default and option) is proposed and needs a decision. No code follows
  from this note. What it relies on exists: the image decoding policy is ADR 0017 (Accepted), and the payload
  envelope is built (`crates/proto/src/payload_envelope.rs`) but has no preview kind yet (O7).
- Date: 2026-10-24
- Rules this note relies on: image decoding, ADR 0017 sections 2.1 (IC1, IC4, IC6) and 2.4, and the profile image
  format, ADR 0011 section 2.6.4; padding buckets, ADR 0021 section 2.0 (`MAX_PLAINTEXT`) and ADR 0011 section 2.6.5;
  what each actor learns, [threat model section 2](../security/threat-model.md#2-attacker-classes); the `sdk` and
  `sdk-node` crates, ADR 0004 sections 13.1, 13.2 and 13.4
- Inputs: ADR 0004 (crate graph and ports), ADR 0015 §3 (how the call-signal note states what an actor learns)
- Non-goals: any code; the payload envelope itself (built, see the status); the image codec and its limits (ADR 0017);
  the markdown parser (not built yet); link previews in communities (the communities work, milestone M6); an edit of
  another document (the sentence proposed in section 7 is proposed text).
- Where the values are: **the values of this page are proposals.** The decided facts are listed in the status; the
  rules this note relies on are cited in the line "Rules this note relies on".

Amended 2026-10-24: written; reworked with the address list, URL form, pinning, certificate rules, the shared wrapper, own fuzz targets, link-author case and SDK view.
Amended 2026-10-30: O1 closed (decided on 2026-10-24).
Amended 2026-11-16: standard form; decided values cited.
Amended 2026-12-05: status, citations and open points follow ADR 0017 and the code; no value changed.
Amended 2026-12-05: section 2.5: no received link-preview role exists in ADR 0017 or the code until O4 is decided; the proposed values stay proposed here.

## 1. Context

A link preview is a small card under a message: the title, a short description and a small picture of the page the
link points to. Somebody has to fetch the page to build it. It is decided that this somebody is the **sender's
client**, and that the finished preview is sent inside the encrypted message. Two other choices were available and
are ruled out: the receiver fetches (the receiver's IP address would reach any site a stranger can name in a
message, with no click), or a node fetches (it is decided that no node does, and a node would read the link, which
threat model section 2 says a gateway never learns).

What is left is a smaller problem, and it has three honest costs, which this note exists to state:

1. **The fetch reveals the sender's IP address** to the site, and the fact that the sender is about to share that
   link (2.3).
2. **The preview is the sender's claim.** The receiver cannot check it against the page (it must not fetch), so a
   preview may not match the link, by a sender's lie or by a page that shows different things to different clients
   (2.7).
3. **The picture comes from an arbitrary site** and then goes to every receiver, so it is untrusted input twice and
   follows the image decoding policy (2.5).

Facts this note builds on:

- ADR 0017 (Accepted): pictures that arrive from the network are untrusted (section 2.4); decoding happens in Rust,
  never in libwebp or the webview (IC1, IC4, ADR 0011 section 2.6.4); the sender always re-encodes, so metadata
  (location, camera) is dropped (IC6, not built yet).
- ADR 0021 section 2.0: a message is padded to a fixed bucket; the buckets and the largest plaintext of one message
  (`MAX_PLAINTEXT`) are defined there.
- Not built yet (no milestone is planned yet): markdown is a safe subset, parsed in Rust, with **no HTML at all**. A
  preview must not reopen that door.
- `core` does no I/O (ADR 0004): the fetch needs ports that an adapter implements.
- Decided on 2026-10-24: no node fetches a link. That excludes any design where a node fetches or proxies a preview
  (2.3, option C); it is a decided rule, not an open question.

## 2. Decision (all proposed, needs decision)

### 2.1 Who fetches, and when

- Only the **sender's client** fetches, and only a link that the user wrote or pasted into a message. A received link
  is never fetched, by anybody (2.6).
- **When (proposed):** while the user composes, once a link is complete and a short pause has passed, the client
  fetches and shows the preview in the composer. The user can remove it with one tap before sending, and the send
  button never waits for the fetch. The cost is that a link typed and then deleted without sending has still
  contacted the site, and that **a person who authored a link learns the address of whoever fetches it** (2.3: the
  tokenised link given to one contact, or a link received in a message and pasted back), with no message sent. The
  alternative is to fetch only at send time, which removes the unsent case but not the author case, and lets the user
  send a preview they never saw. **Proposed: fetch while composing**, because a preview the sender cannot see is a
  worse default for a claim the sender vouches for (2.7). Needs decision (O2).
- **One fetch per final link (proposed):** the client fetches once the link is complete and the text has been still
  for a pause (value proposed, needs decision), never for a typed prefix, never twice for the same link in one
  composer, and at most a stated number of fetches per minute per device (proposed, needs decision). Pasting a long
  list of links fetches at most the first one.
- One preview per message, for the first link in the body (proposed). Editing the message re-checks the link; a
  deleted-for-everyone message takes its preview with it.
- **The safety rules do not live in the adapter.** A `LinkFetcher` that the platform or a bot supplies as a whole
  would let a bot bypass every rule of 2.2, so the whole is not a port. Proposed split: one **shared
  implementation** (a checked wrapper in `core`, pure code) does the URL parsing and checks, the address check, the
  address pinning, the redirect loop, the size and time caps, the header rules and the parsing and sanitizing. The
  adapter supplies only two small ports: **resolve a name to addresses**, and **open a connection to this exact
  address, with this server name for TLS and the Host header**. It cannot choose another address, follow a
  redirect, widen a cap, skip certificate validation or add a header. The wrapper is the only caller of the ports,
  and the SDK exposes no way to call them directly.
- **What a bot-supplied adapter may be:** only an implementation of those two ports (for example a different
  socket stack, or one that goes through a proxy of 2.3, option B). It cannot replace the wrapper. A bot that gives
  no adapter makes no fetch (proposed), so a headless bot never contacts a site by accident. `sdk-node` only forwards
  the setting and the data.
- Each rule of 2.2 has a **negative control** in the wrapper's tests, with a stub adapter that tries to break it
  (hands out a private address, answers a redirect to a private address, returns a second different address on a
  second resolution, streams more than the cap, stalls past the time cap); a rule with no control that fails when the
  rule is removed does not count.
- **Open point (O8):** certificate validation needs a TLS library, and ADR 0004 gives cryptographic libraries only to
  `crypto`. Where the TLS stack of the adapter sits has to be settled there. It stays open until it is settled, and no
  code for the fetch starts before that.

### 2.2 What is fetched, and how

All values here are proposed, needs decision.

| Rule | Proposed value | Why |
|---|---|---|
| Scheme | `https` only. `http` links get no preview; there is no upgrade attempt | An `http` fetch shows the page and the link to everyone on the path |
| Method and headers | One `GET`, never retried. No cookies, no `Referer`, no credentials, no stored state between fetches, a generic fixed `User-Agent`, no `Accept-Language` | The fetch must not identify the user beyond the IP address |
| JavaScript and subresources | **None.** The page is read as bytes and tokenized; scripts, styles, frames, fonts and trackers are never loaded or run. No headless browser, no webview | A preview is a text extraction, not a rendering |
| What is read | The start of the HTML only: stop at `</head>`, at `<body>` or after 128 KiB of decoded bytes, whichever comes first | The fields needed are in the head; a hostile page cannot make the client read more |
| Content type | `text/html` (or `application/xhtml+xml`) in UTF-8 only; anything else, or a different charset, gives no preview | Avoids a charset converter and a second parser |
| Compression | The 128 KiB cap counts bytes **after** decompression | A small compressed body must not expand without bound |
| Time | 5 s to connect and 10 s in total for the page; the picture has its own 10 s | A slow site delays only its own preview, never the message |
| Redirects | At most 3, `https` only, each hop is parsed and judged again by every rule in this table (URL form, address, pinning, certificate) | Short links need redirects; loops and long chains do not |
| URL form | Parsed by one URL parser before anything else, and judged **after** parsing. Refused: a scheme other than `https`; **any userinfo** (`user:pass@`); a URL longer than a cap (proposed 2 048 bytes); a host that is an **IP literal** in any form (dotted, decimal, hex, octal, shortened, bracketed IPv6) or that the parser normalizes to one; port other than **443** (an allowlist can be added by decision) | A pasted link must not name an internal service by an odd spelling, hide the real host behind userinfo, or reach a non-web port |
| Destination address | The name is resolved **once**; every returned address is checked, and one that is not allowed gives no preview. Refused: unspecified (`0.0.0.0`, `::`), loopback, private (10/8, 172.16/12, 192.168/16), link-local (169.254/16, fe80::/10), **CGNAT** 100.64/10, unique-local fc00::/7, multicast, broadcast and every reserved or documentation range (192.0.0.0/24, 192.0.2.0/24, 198.18/15, 198.51.100/24, 203.0.113/24, 240/4, 2001:db8::/32), **Teredo `2001::/32`**, **site-local `fec0::/10`**, the cloud metadata address, and **embedded IPv4**: IPv4-mapped and IPv4-compatible IPv6 (`::ffff:a.b.c.d`, `::a.b.c.d`) judged by the IPv4 inside, NAT64 `64:ff9b::/96` and the local-use `64:ff9b:1::/48`, and 6to4 `2002::/16` judged by the IPv4 inside | A blind request to a router or a local service from the user's machine; the list follows the special-purpose registries and is checked by tests against each range |
| DNS rebinding | The client **connects to the exact address it checked** (the server name is kept for TLS and the Host header) and never resolves the name a second time. The same holds on every redirect hop, which is checked from the start as a new URL | Otherwise an attacker's DNS server answers a public address for the check and `127.0.0.1` or the router for the connection |
| Certificate | Validated against the system trust store; the fetcher has **no switch** to accept an invalid, expired or self-signed certificate, for any reason | A bypass for "just a preview" would be a bypass for everyone |
| Logging | The URL (it may hold a secret token), the host and the page are never written to a log or an error message | A tokenised link must not end up in a log file |
| Failure | Any error, timeout or cap gives **no preview**; the message is sent with the plain link and no error text that quotes the page | Failing closed keeps the page's bytes out of the UI |

The page text is parsed by a small purpose-written tokenizer in Rust (no DOM, no script engine, no entity-expansion
beyond a fixed table). The fuzz target of the markdown parser (not built yet, like the parser) does not reach an HTML head, so this
needs **its own fuzz targets** under `fuzz/`: one for the tokenizer and sanitizer together (any bytes in, a bounded
preview or nothing out, never a panic or an over-cap field) and one for the receiver-side preview validator (2.7).
Both are follow-ups in section 4. Which parser or crate is a code decision for the work that builds it.

The picture address (`og:image`) is **page-controlled**, which makes it the easiest request-forgery, redirect and
tracking vector. Its fetch follows **every rule of this table**: `https` only, URL form, address check, pinning,
certificate, redirect re-check, no cookies, no `Referer`, no retry, its own time and size caps. A relative address is
resolved against the final URL of the page and then judged like any other.

### 2.3 The sender's IP address: what the site learns, and the options

**What the site (and anything on the path) learns:** the sender's IP address, the moment, the exact URL, and that
somebody at that address is about to share it. If the link carries a secret (a private document link with a token
in it), the site operator now sees that secret URL from the sender's address even if the message never goes out.
The receiver learns nothing about the fetch. No Pigeon node is involved at all, so threat model section 2 gains no row for a node
that fetches (3).

**Who else sees it:** the name resolver sees the host name; and **anyone on the path between the sender and the site
sees the host by DNS and by the server name in the TLS handshake (SNI)** even though the page itself is encrypted. A
proxy of option B moves all of this to the proxy operator.

**The link-author case (deanonymisation).** Whoever authored a link learns the address of whoever fetches it: a
tokenised URL that a person gave to exactly one contact, a tracking link, or a link the user received in a message
and pasted back. With a fetch while composing, that happens **without any message being sent**, and the author can
tell which contact it was, because the link was unique. This is the sharpest cost of the sender's fetch and the
reason the first-use notice names it; it is also a reason to prefer option B for such users and to keep the
setting one tap away.

Options, and the proposal. Needs decision on each.

| # | Option | What it does | Verdict |
|---|---|---|---|
| A | **Direct fetch, with a notice on first use** | The first time a user's message would trigger a fetch, a dialog says in plain words: the site will see your IP address and that you are sharing the link. Buttons: send with a preview, send without, turn previews off. The answer is remembered; the setting stays visible in the settings screen | **Proposed baseline** |
| B | **Fetch through the user's own proxy setting** | An optional setting (an HTTPS or SOCKS5 proxy address, for example a Tor client or a VPN the user runs). The fetcher uses it and refuses to fall back to a direct connection if it fails. No Pigeon infrastructure. Details below | **Proposed as an addition to A**, optional, off by default |
| C | **Fetch through the user's node** | The node fetches for the client | **Rejected (decided on 2026-10-24):** no node fetches the link. It would also let the node read the plain URL, which threat model section 2 says a gateway never learns, and add an outbound-HTTP surface to every node |
| D | **A preview service run by the project** | One server fetches for everybody | **Rejected.** A central party that sees every shared link |
| E | **Previews off** | No fetch, ever | Always available (2.8) |

Option B, in detail (proposed):

- The proxy address can contain credentials, so it is a **secret**: stored only in the encrypted store, never
  logged, and its type has no `Debug` or `Serialize` (the rule for every secret type).
- With a SOCKS5 proxy the **name is resolved at the proxy** and never locally, so there is no local DNS leak. The
  consequence is that the client cannot see the final address, so its address check (2.2) cannot run; **the proxy
  is then the request-forgery boundary**, and the settings screen says so. The URL-form rules, the caps and the
  certificate rule still run in the wrapper.
- The wrapper refuses to fall back to a direct connection when the proxy fails.

The notice of option A is honest about its limit: it informs the first send; it does not remove the exposure of
later ones. That is why the setting stays one tap away and why option B exists for users who share links they do not
want tied to their address.

### 2.4 Fields, and what is done to them

The preview carries only these fields (proposed, needs decision on each):

| Field | Source on the page | Rules |
|---|---|---|
| `url` | The link in the message body, as the user wrote it | Must be byte-for-byte equal to the target of a link in the body (2.7); never the address after redirects |
| `title` | `og:title`, else `<title>` | At most 200 bytes, cut on a character boundary |
| `description` | `og:description`, else `<meta name="description">` | At most 500 bytes, cut on a character boundary |
| `image` | `og:image` (or `twitter:image`) | Optional; fetched by the sender (2.5); sent as bytes, **never as a URL** |

Text rules for `title` and `description`: valid UTF-8 only; plain Unicode text only; entities decoded once; markup
and control characters removed; **all bidirectional controls** (embeddings, overrides, isolates and the marks
U+200E, U+200F and U+061C) and **all invisible format characters** (general category Cf, including zero-width
characters and the byte order mark) removed; runs of whitespace collapsed. The receiver shows them as **plain
text**, never as markdown and never as HTML, so the markdown safe-subset rule (not built yet) is untouched. The site name, the
favicon, the author, the date and any video or audio field are not carried in v1 (less data, less surface).
**The receiver applies all of these rules again** to what arrives (UTF-8, the length caps, control and format
characters) and drops the preview when anything fails; it does not trust the sender to have sanitized.

The `og:image` address is used by the sender only. It is not put in the message, so no receiver can ever be pointed at
a tracker through the preview (2.6).

### 2.5 Preview images follow the image decoding policy

The rule is in ADR 0017 (Accepted): image bytes from outside are untrusted; they are decoded in Rust, never in libwebp
or the webview (IC1, IC4, section 2.4); the sender always re-encodes (IC6 and ADR 0011 section 2.6.4; the sender's
pipeline is not built yet). Previews follow the **same rule**, with one difference that makes the
sender's side harder: a profile picture is a file the user chose, while a preview picture comes from an arbitrary
site.

- **Sender.** Fetches the picture under every rule of 2.2; downloads it (own time cap, proposed
  2 MiB download cap, not retried); decodes it in Rust, scales it down and **re-encodes** it into the one format
  that travels. Proposed: the format of the profile thumbnails (WebP, lossy VP8 only, the simple form of ADR 0017 section 2.4), a box of at most 320 x 320 pixels and at most **12 KiB**, the same size as an avatar thumbnail. These values are open (O4): no received link-preview role exists in ADR 0017 section 2.4 or in `crates/image` until O4 is decided. Metadata is
  dropped because the bytes are rebuilt. A picture that fails any step is left out and the preview goes without it.
- **Requirements on the decoder (the numbers are ADR 0017's).** The transfer cap is not enough, because a small
  file can decode to a huge picture. The decoder must enforce an **allocation limit on decoded bytes itself**, not
  only by reading the header first (ADR 0017 IC2, section 2.4), and must accept **one frame only**: an animated
  picture (a GIF, an animated WebP or PNG) is refused, not cut to its first frame (IC3). The limits for the picture
  of a site are in ADR 0017 section 2.5 (proposed there).
- **Input formats.** ADR 0017 IC5 and section 2.7 accept JPEG, PNG and WebP as source formats of the sender, each
  detected by its magic bytes (not built yet, like the whole source path). SVG is refused because it is a document,
  not a picture.
- **Receiver.** Never sees the original. Checks the byte length against the cap, then validates the container, then
  decodes in Rust with the profile-image decoder (no second decoder is added). The rule that the webview is given
  only a picture that our own code generated (a PNG regenerated from the decode) is ADR 0017 IC7 (Accepted, not built
  yet). The picture is decoded **lazily, when the card is shown**, not on receipt, and **not at all** if the user switched
  showing off (2.8) or the sender is not yet accepted (a message from a stranger waiting for acceptance, if the
  conversation design has such a state).
- **The decoder itself** is fixed by ADR 0017 section 2.2 (`image-webp`). This note does not choose a crate.

### 2.6 The receiver never fetches anything

- The message holds the title, the description and the picture bytes. It holds no address the receiver could be sent
  to, other than the link in the body, which the receiver opens only when the user clicks it (a confirmation before leaving
  the app is proposed for the client design; none exists today).
- The receiver's client makes **no request** for a preview: not for the page, not for the picture, not for a
  favicon, not to a Pigeon node on behalf of the preview. A client that is offline shows the same preview as one that
  is online.
- No node ever fetches a link. A node sees an ordinary padded blob (threat model section 2).

### 2.7 The preview is asserted by the sender

The sender can put any title, description and picture next to any link, by editing a client or by serving a page that
shows one thing to a preview fetcher and another to a person. The receiver cannot tell. So the display rules are
(proposed, needs decision on the wording; the behaviour is the point):

1. The card is always labelled **"Preview provided by the sender. It may not match the link."** The label is part of
   the card, not a tooltip, and it is not removable by a setting.
2. The card shows the **real host of the link**, taken by the URL parser from the URL in the message and not from the
   preview text. An internationalized host is shown in its ASCII (punycode) form beside the readable one, so a
   lookalike name is visible. A link with **userinfo** (`https://a.com@evil.com`) gets no preview, and the plain link
   shows its full authority.
3. The preview's `url` must be **byte-for-byte equal to the target of a link** in the body, the target and not the
   visible label, as the Rust markdown parser extracts it, with no normalization (no lowercasing, no trailing-slash
   or port change). If not, the client drops the preview and shows the plain link; a preview cannot point at an
   address that the text does not show.
4. The preview never makes the link look verified or safe: no padlock, no "checked" wording, no colour that implies
   it.
5. A preview over its size cap, with a malformed field or a picture that fails validation is dropped on its own; the
   message itself is still delivered. The receiver-side validator that does this has its own fuzz target (2.2).

### 2.8 Settings and privacy defaults

Two independent switches in the user settings (not built yet), because sending and showing expose different things:

| Switch | Turns off | Effect |
|---|---|---|
| **Create previews for links I send** | The fetch of 2.1 | No request to any site from this device; messages go with the plain link |
| **Show previews on links I receive** | The cards of 2.7 | Previews in received messages are not rendered and their pictures are not decoded; the link shows as a plain link. This also closes the picture-decoder surface for users who want that |

Defaults:

- **Show: on (proposed, needs decision).** Showing costs no network request and no address exposure; only the
  decoder surface of 2.5 remains, and that is the same decoder the profile pictures already use.
- **Create: on by default (decided on 2026-10-24; O1 closed).** The sender's device creates the preview
  and the user can turn creating off. The decision does not change the rest of this section: the first-use notice of
  option A (2.1) still comes before the first fetch, and it stays proposed with the other options of this note.
- Option B (own proxy) is **off** until the user enters an address.
- Settings are stored locally per device in v1. Whether they follow the account across the user's devices depends on
  a settings-sync design, which does not exist yet (open point O5).
- A per-conversation override ("no previews in this chat") is a follow-up, not v1 (O6).

### 2.9 Size: inside the 256 KiB bucket, and the bucket leak

The whole preview (all four fields and the picture bytes, framed) is capped at proposed **14 KiB**: 200 + 500 bytes of
text, at most 12 KiB of picture, and framing. The 16 KiB padding bucket of an ordinary message has 13 296 bytes of payload room
([ADR 0011 section 2.6.5, plain ratchet padding](0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2)),
so a full 14 KiB preview does not fit it: a message with a full preview lands in the **64 KiB** bucket (62 448 bytes of
room), and one with a smaller picture can still fit the 16 KiB bucket (O10). Either way the preview stays far under the
256 KiB maximum (ADR 0021 section 2.0), so it can never push a message toward the limit or crowd out the text. The receiver checks the size **before** it parses the preview (the same rule as every
network input).

One honest leak: a node, and a watcher of the connection, see the padded size (threat model section 2). A short message is normally
in the 4 KiB bucket; with a preview it lands in the 16 KiB or the 64 KiB bucket, so an observer can guess "this
message carries a preview picture". It cannot see the link, the site or the picture. Proposed: accept it for v1; the alternative (padding every message that
has a link up to the bucket that a preview needs, or every message) trades bandwidth for hiding a fact that is already weak. Needs decision.

### 2.10 The web client

A browser cannot fetch an arbitrary site's page from a web app (the same-origin rules block it), so the web client
has no way to do option A or B by itself. In v1 the web client **sends no previews** and shows received ones as in
2.7 (proposed). A node-side fetch is not an option (2.3, option C), so the web accepts this limit.

### 2.11 What the SDK hands a bot

For a received message, the SDK gives a bot the preview as **typed, already validated data**: the `url`, the sanitized
text and the picture as size-checked bytes of the one accepted format (2.4, 2.5, 2.7). It never fetches anything for a
received preview, never hands out a fetch function for it, and a bot that wants the picture decoded asks the decoder
of the SDK. For a preview a bot sends, the bot uses the same wrapper as every client (2.1) or sends none.

## 3. Consequences: what each actor learns (rows proposed for the spec threat table, if accepted)

| Actor | Can learn | Cannot learn |
|---|---|---|
| The site that is linked (including whoever authored the link) | The sender's IP address, the exact URL, the time, and that somebody at that address is about to share the link, even if the message is never sent (when the sender's fetch is direct; through the proxy of option B, the proxy's address instead, and the proxy operator learns the rest). For a unique link (a tokenised URL given to one contact, or a link pasted back from a message) the author learns who fetched it | Who the receivers are, the message text, the account |
| The sender's name resolver, and anyone on the path to the site | The host name, by the lookup and by the server name (SNI) in the handshake, and the time; the path observer also sees the address of the site | The message, the page, the rest of the URL |
| Receiver | The title, description and picture the sender chose, which may not match the page | Whether the sender really fetched them; anything about the site from a fetch of its own, because it makes none |
| Gateway node, swarm node | A padded blob; a size that may hint at a preview picture (2.9) | The link, the preview or the picture |

## 4. Open points and follow-ups

| # | Point |
|---|---|
| O1 | Default of "Create previews": on, or off until accepted in the first-use notice (2.8). **Closed: on by default, the user can turn it off (decided on 2026-10-24)** |
| O2 | Fetch while composing or at send time (2.1) |
| O3 | Option B (own proxy address) in v1 or later (2.3). Option C (a node fetches) is not an open point: the decision of 2026-10-24 rules it out |
| O4 | Fetch limits (128 KiB, timings, 3 redirects, 200/500 bytes, 12/14 KiB, 320 pixels): confirm or change. The accepted input picture formats (IC5), the decoded-size check (IC2) and the no-animation rule (IC3) are in ADR 0017; the limits of a site picture are proposed in its section 2.5 (2.2, 2.4, 2.5, 2.9) |
| O5 | Whether the two switches follow the account to its other devices (needs a settings-sync design) |
| O6 | Per-conversation override; showing the redirect target for short links ("goes to example.org") |
| O7 | The wire field names and where the preview sits in the payload envelope (built, `crates/proto/src/payload_envelope.rs`; no preview kind is assigned yet) |
| O8 | Where the TLS stack of the fetch adapter sits, since ADR 0004 gives cryptographic libraries only to `crypto` (2.1). **Stays open until it is settled; no code for the fetch starts before that** |
| O9 | The numbers of 2.1 (pause before the fetch, fetches per minute) and the URL length cap and port rule of 2.2 |
| O10 | The size claim of 2.9: the 16 KiB padding bucket of an ordinary message has 13 296 bytes of payload room (padding version 2; 13 307 bytes for the first message of a session; [ADR 0011 section 2.6.5](0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2)), so a full preview (proposed 14 KiB) lands in the 64 KiB bucket and the bucket leak of 2.9 follows. Either the preview cap shrinks or the 64 KiB bucket is accepted. **Decided before this ADR leaves Proposed** |

Work that would follow after acceptance:

- The shared fetch wrapper in `core` with the two small ports (resolve, connect), and a negative control for each rule
  of 2.2, including a stub adapter that tries to bypass the wrapper.
- The tokenizer and sanitizer, with **their own fuzz target** under `fuzz/`.
- The receiver-side preview validator, with **its own fuzz target** under `fuzz/`.
- The preview field in the payload envelope and the two settings.
- The UI and its labels.
- The e2e flow for sending a link with a preview in 1:1 conversations (registered in `e2e/flows.yaml` by the work that builds it).
- No milestone is planned yet for any of this work.

## 5. Alternatives rejected

1. **The receiver fetches.** Shows every receiver's IP address to any site a stranger can name, with no click; also a
   tracking pixel with extra steps.
2. **A node fetches or proxies.** Ruled out (decided on 2026-10-24); the node reads the plain URL; every node gains an outbound
   HTTP surface (2.3, option C).
3. **A project preview service.** A central party that sees every shared link.
4. **Send the picture address and let the receiver load it.** Same as 1, for the picture.
5. **Forward the original picture.** Carries whatever the site served, metadata included, and makes the receiver a
   decoder of an arbitrary format (2.5).
6. **Render the page in a webview or headless browser.** Runs the site's script on the sender's machine and widens the
   attack surface for a few text fields.
7. **Label a preview "verified" when the sender's client fetched it.** The sender is the party being doubted; a label
   would only hide that (2.7).

## 6. Sources

- The decisions of 2026-10-24 on link previews (the four facts of the status), profile images (ADR 0011 section 2.6.4)
  and mailbox padding buckets (ADR 0021 section 2.0, ADR 0011 section 2.6.5).
- ADR 0017 (image decoding policy), ADR 0004 (ports; sections 13.1 and 13.4 for the SDK crates), ADR 0015 §3 (form of the "what
  each actor learns" statement), threat model section 2.

## 7. Proposed spec sentence (for the maintainers of the spec; this note does not edit the spec)

If this note is accepted, this sentence joins the decision of 2026-10-24 on link previews, marked as a consequence and not as a decision (the decided half, creating is on by default and the user can turn it off, is in the status):

> **Consequences (design, proposed; ADR 0016):** the sender's fetch shows the sender's IP address, and
> the fact that they are sharing the link, to the linked site (and so to whoever authored the link), so the first use
> asks and an optional proxy setting is offered; the preview is the sender's claim, so the receiver shows it labelled
> as provided by the sender next to the real host of the link; preview pictures are re-encoded by the sender and
> decoded only in Rust under the image decoding policy of ADR 0017; two settings turn previews off, one for creating them
> and one for showing them.
