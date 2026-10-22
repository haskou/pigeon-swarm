# SPDX-FileCopyrightText: Pigeon Swarm contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Static checks for the landing page in this folder (stdlib only).

Run: ./dev python3 -B site/check_site.py

Rules (card PS-149):
- No external origin is loaded: every resource reference (`src`, `srcset`,
  `<link href>`, `poster`, `data`, CSS `url()` / `@import`) must be local.
- Plain `<a href>` links to external sites ARE allowed (a click is a visitor's
  choice, nothing is loaded); the shipped page uses none.
- No `<script>`, no inline event handlers, no `<iframe>`/`<object>`/`<embed>`.
- Every local target exists; every `#fragment` has an id; ids are unique.
- SPDX header, viewport meta, `lang`, image `alt`, dark-mode and narrow-width CSS.
"""
from __future__ import annotations

import re
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

SITE = Path(__file__).resolve().parent
# Built in two pieces so REUSE does not read this literal as a licence tag.
SPDX_MARKER = "SPDX-" + "License-Identifier: AGPL-3.0-only"
RESOURCE_ATTRS = {"src", "poster", "data", "srcset"}
BANNED_TAGS = {"script", "iframe", "object", "embed", "frame"}
CSS_URL = re.compile(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", re.I)
CSS_IMPORT = re.compile(r"@import\s+(?:url\(\s*)?['\"]?([^'\")\s;]+)", re.I)


def is_external(ref: str) -> bool:
    ref = ref.strip()
    if ref.startswith("//"):
        return True
    parts = urlsplit(ref)
    return bool(parts.scheme) and parts.scheme != "data"


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.errors: list[str] = []
        self.ids: list[str] = []
        self.fragments: list[str] = []
        self.local_refs: list[str] = []
        self.lang = False
        self.viewport = False
        self.doctype = False

    def handle_decl(self, decl: str) -> None:
        if decl.lower().startswith("doctype html"):
            self.doctype = True

    def handle_starttag(self, tag, attrs) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag in BANNED_TAGS:
            self.errors.append(f"banned tag <{tag}>")
        for name in a:
            if name.startswith("on"):
                self.errors.append(f"inline event handler {name} on <{tag}>")
        if tag == "html" and a.get("lang"):
            self.lang = True
        if tag == "meta" and a.get("name") == "viewport" and "width=device-width" in a.get("content", ""):
            self.viewport = True
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.errors.append("meta refresh")
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "img" and "alt" not in a:
            self.errors.append(f"<img src={a.get('src')!r}> has no alt attribute")
        refs: list[tuple[str, str]] = []
        for name in RESOURCE_ATTRS & a.keys():
            if name == "srcset":
                refs += [(name, c.strip().split()[0]) for c in a[name].split(",") if c.strip()]
            else:
                refs.append((name, a[name]))
        if tag == "link" and "href" in a:
            refs.append(("href", a["href"]))
        if "style" in a:
            refs += [("style url()", m) for m in CSS_URL.findall(a["style"])]
        for name, ref in refs:
            self.check_ref(tag, name, ref)
        if tag == "a" and "href" in a:
            href = a["href"]
            if href.startswith("#"):
                self.fragments.append(href[1:])
            elif not is_external(href):
                self.local_refs.append(href)

    def check_ref(self, tag: str, name: str, ref: str) -> None:
        if ref.startswith("data:"):
            return
        if is_external(ref):
            self.errors.append(f"external resource loaded: <{tag} {name}={ref!r}>")
        elif ref.startswith("#"):
            self.fragments.append(ref[1:])
        else:
            self.local_refs.append(ref)


def check_css(css: str, label: str, base: Path) -> list[str]:
    errors: list[str] = []
    for ref in CSS_URL.findall(css) + CSS_IMPORT.findall(css):
        if ref.startswith("data:"):
            continue
        if is_external(ref):
            errors.append(f"{label}: external resource in CSS: {ref!r}")
        elif not (base / urlsplit(ref).path).exists():
            errors.append(f"{label}: missing local CSS target {ref!r}")
    return errors


def check_page(page: Path) -> list[str]:
    """Return the list of problems found in `page` and the CSS it links."""
    errors: list[str] = []
    text = page.read_text(encoding="utf-8")
    if SPDX_MARKER not in text[:600]:
        errors.append(f"{page.name}: missing SPDX header")
    parser = PageParser()
    parser.feed(text)
    errors += [f"{page.name}: {e}" for e in parser.errors]
    if not parser.doctype:
        errors.append(f"{page.name}: missing <!DOCTYPE html>")
    if not parser.lang:
        errors.append(f"{page.name}: <html> has no lang")
    if not parser.viewport:
        errors.append(f"{page.name}: missing viewport meta (width=device-width)")
    duplicates = {i for i in parser.ids if parser.ids.count(i) > 1}
    errors += [f"{page.name}: duplicate id {i!r}" for i in sorted(duplicates)]
    errors += [
        f"{page.name}: fragment #{f} has no matching id"
        for f in parser.fragments
        if f and f not in parser.ids
    ]
    stylesheets = 0
    for ref in dict.fromkeys(parser.local_refs):
        target = (page.parent / urlsplit(ref).path).resolve()
        if not target.exists():
            errors.append(f"{page.name}: missing local target {ref!r}")
        elif target.suffix == ".css":
            stylesheets += 1
            errors += check_css(target.read_text(encoding="utf-8"), target.name, target.parent)
            errors += check_css_features(target)
    if stylesheets == 0:
        errors.append(f"{page.name}: no local stylesheet linked")
    return errors


def check_css_features(css_path: Path) -> list[str]:
    css = css_path.read_text(encoding="utf-8")
    errors = []
    if SPDX_MARKER not in css[:400]:
        errors.append(f"{css_path.name}: missing SPDX header")
    if "prefers-color-scheme: dark" not in css:
        errors.append(f"{css_path.name}: no prefers-color-scheme: dark rules")
    if re.search(r"(?<![-\w])(?:width|min-width)\s*:\s*\d+(?:\.\d+)?px", css):
        errors.append(f"{css_path.name}: fixed pixel width (breaks phone width)")
    return errors


GOOD = f"""<!DOCTYPE html>
<!-- {SPDX_MARKER} -->
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="s.css"></head>
<body><h1 id="top">x</h1><a href="#top">t</a><a href="https://example.org/">ext</a></body></html>
"""
GOOD_CSS = "/* " + SPDX_MARKER + " */\n@media (prefers-color-scheme: dark){body{color:#fff}}\n"
BAD_CASES = {
    "external script": GOOD.replace("</body>", '<script src="https://cdn.example/x.js"></script></body>'),
    "inline script": GOOD.replace("</body>", "<script>1</script></body>"),
    "external image": GOOD.replace("</body>", '<img src="https://t.example/p.png" alt=""></body>'),
    "external stylesheet": GOOD.replace('href="s.css"', 'href="//fonts.example/css"'),
    "missing local target": GOOD.replace("</body>", '<img src="nope.png" alt=""></body>'),
    "dangling fragment": GOOD.replace("</body>", '<a href="#nowhere">x</a></body>'),
    "event handler": GOOD.replace("<h1", '<h1 onclick="x()"'),
    "missing alt": GOOD.replace("</body>", '<img src="s.css"></body>'),
    "no viewport": GOOD.replace('<meta name="viewport" content="width=device-width, initial-scale=1">', ""),
    "no spdx": GOOD.replace("<!-- " + SPDX_MARKER + " -->", ""),
}


def self_test() -> list[str]:
    """Planted-bad-page control: the good page passes, every bad one fails."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "s.css").write_text(GOOD_CSS, encoding="utf-8")
        (root / "index.html").write_text(GOOD, encoding="utf-8")
        if check_page(root / "index.html"):
            failures.append(f"self-test: good page rejected: {check_page(root / 'index.html')}")
        for name, html in BAD_CASES.items():
            (root / "index.html").write_text(html, encoding="utf-8")
            if not check_page(root / "index.html"):
                failures.append(f"self-test: bad page accepted: {name}")
        bad_css = {
            "css external url": GOOD_CSS + "body{background:url(https://t.example/p.png)}",
            "css import": GOOD_CSS + '@import "https://f.example/f.css";',
            "css fixed width": GOOD_CSS + ".a{width:600px}",
            "css no dark": "/* " + SPDX_MARKER + " */\nbody{}",
        }
        (root / "index.html").write_text(GOOD, encoding="utf-8")
        for name, css in bad_css.items():
            (root / "s.css").write_text(css, encoding="utf-8")
            if not check_page(root / "index.html"):
                failures.append(f"self-test: bad CSS accepted: {name}")
    return failures


def main() -> int:
    problems = self_test()
    pages = sorted(SITE.glob("*.html"))
    if not pages:
        problems.append("no .html page found in site/")
    for page in pages:
        problems += check_page(page)
    for problem in problems:
        print("FAIL:", problem)
    if not problems:
        print(f"OK: {len(pages)} page(s) checked, self-test passed")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
