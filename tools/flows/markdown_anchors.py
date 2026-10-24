# SPDX-License-Identifier: AGPL-3.0-only
"""The fragments (`#anchor`) that a Markdown text offers to links: heading slugs by the GitHub rules, and explicit anchors.

Used by `check_links.py` (PS-329). Pure functions over text; reading files is the caller's job.

- `heading_slugs`: ATX (`# Title`, optional closing hashes) and setext (`Title` over `===` / `---`) headings, outside
  fenced code blocks and front matter. The slug is github-slugger's: lowercase; keep letters, marks, numbers, `_`, `-` and
  spaces; each space becomes `-`; a repeated slug gets `-1`, `-2`, ... (a suffix that is already taken is skipped).
- `explicit_anchors`: the `id` and `name` attributes of `<a>` tags, read as real attributes by the HTML parser (so
  `href="?id=x"`, `data-id` and `title="name=x"` are not anchors), outside fences and code spans.

Limits, by design (a miss makes the link check fail loudly, never pass silently): headings written as raw HTML (`<h2>`)
are not recognised, and a heading-looking line inside an HTML comment is counted as a heading. Headings inside
blockquotes and list items are not recognised either.

Python 3.9+, standard library only.
"""

import html
import re
import unicodedata
from html.parser import HTMLParser

# A fence may be indented by any amount (a fence inside a list item is indented), as `check_links.py` always allowed.
FENCE_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})")
FENCE_CLOSE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
CODE_SPAN = re.compile(r"`+[^`]*`+")
ATX_HEADING = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$")
ATX_CLOSING = re.compile(r"(?:^|[ \t]+)#+[ \t]*$")
SETEXT_UNDERLINE = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
BLOCK_START = re.compile(r"^ {0,3}(?:[-*+][ \t]|\d{1,9}[.)][ \t]|>|\||<)")
FRONT_MATTER_FENCE = re.compile(r"^---[ \t]*$")
INLINE_CODE = re.compile(r"(`+)(.+?)(?<!`)\1(?!`)")
INLINE_IMAGE_OR_LINK = re.compile(r"!?\[((?:[^\[\]]|\[[^\]]*\])*)\](?:\([^)]*\)|\[[^\]]*\])?")
HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>")
UNDERSCORE_EMPHASIS = re.compile(r"(?<![\w])(_+)(?=\S)(.+?)(?<=\S)\1(?![\w])")
ESCAPABLE = re.compile(r"\\([!-/:-@\[-`{-~])")
# Private-use range: an escaped character must not act as emphasis or link syntax while the other rules run.
ESCAPE_PLACEHOLDER_BASE = 0xE000
ASCII_CHARACTERS = 128


def fenced_code_aware_lines(text):
    """Yield (line number, line) for every line outside fenced code blocks.

    A fence closes only on a fence line of the same character that is at least as long as the opening one, so a
    ``` line inside a ```` block does not end it. An unclosed fence runs to the end of the text (CommonMark).
    """
    fence = None  # (character, length) of the open fence
    for number, line in enumerate(text.splitlines(), 1):
        if fence:
            closing = FENCE_CLOSE.match(line)
            if closing and closing.group(1)[0] == fence[0] and len(closing.group(1)) >= fence[1]:
                fence = None
            continue
        opening = FENCE_OPEN.match(line)
        if opening:
            fence = (opening.group(1)[0], len(opening.group(1)))
            continue
        yield number, line


def prose_lines(text):
    """Yield (line number, line without code spans) for every line outside fenced code blocks."""
    for number, line in fenced_code_aware_lines(text):
        yield number, CODE_SPAN.sub("", line)


def _plain_text(markup):
    """The text a reader sees for the inline Markdown of a heading (code spans verbatim, links by their text)."""
    pieces = []
    position = 0
    for code in INLINE_CODE.finditer(markup):
        pieces.append(_inline_text(markup[position:code.start()]))
        pieces.append(code.group(2).strip())
        position = code.end()
    pieces.append(_inline_text(markup[position:]))
    return "".join(pieces)


def _inline_text(markup):
    protected = ESCAPABLE.sub(lambda match: chr(ESCAPE_PLACEHOLDER_BASE + ord(match.group(1))), markup)
    text = INLINE_IMAGE_OR_LINK.sub(lambda match: match.group(1), protected)
    text = HTML_TAG.sub("", text)
    text = UNDERSCORE_EMPHASIS.sub(lambda match: match.group(2), text)
    text = "".join(chr(ord(char) - ESCAPE_PLACEHOLDER_BASE)
                   if ESCAPE_PLACEHOLDER_BASE <= ord(char) < ESCAPE_PLACEHOLDER_BASE + ASCII_CHARACTERS else char
                   for char in text)
    return html.unescape(text)


def github_slug(text):
    """GitHub's heading anchor (github-slugger): lowercase; keep letters, marks, numbers, `_`, `-` and spaces; space -> `-`."""
    kept = [char for char in text.lower()
            if char in " -" or unicodedata.category(char)[0] in "LMN" or unicodedata.category(char) == "Pc"]
    return "".join(kept).replace(" ", "-")


def _front_matter_end(lines):
    """Number of leading lines taken by a `---` front matter block (0 when there is none or it is not closed)."""
    if not lines or not FRONT_MATTER_FENCE.match(lines[0]):
        return 0
    closing = [index for index, line in enumerate(lines[1:], 1) if FRONT_MATTER_FENCE.match(line)]
    return closing[0] + 1 if closing else 0


def _headings(text):
    """Yield the plain text of every ATX and setext heading outside fenced code blocks and front matter."""
    skipped = _front_matter_end(text.splitlines())
    paragraph = []
    previous_number = skipped
    for number, line in fenced_code_aware_lines(text):
        if number <= skipped:
            continue
        if number != previous_number + 1:  # a fenced block sat between the two lines
            paragraph = []
        previous_number = number
        atx = ATX_HEADING.match(line)
        if atx:
            yield _plain_text(ATX_CLOSING.sub("", atx.group(2) or ""))
            paragraph = []
        elif SETEXT_UNDERLINE.match(line) and paragraph:
            yield _plain_text(" ".join(paragraph))
            paragraph = []
        elif not line.strip() or (not paragraph and BLOCK_START.match(line)) or SETEXT_UNDERLINE.match(line):
            paragraph = []
        else:
            paragraph.append(line.strip())


def heading_slugs(text):
    """Anchors of the headings of one Markdown text, with GitHub's duplicate suffixes (`-1`, `-2`, ...)."""
    used = {}
    anchors = set()
    for heading in _headings(text):
        base = slug = github_slug(heading)
        while slug in used:
            used[base] += 1
            slug = "%s-%d" % (base, used[base])
        used[slug] = 0
        anchors.add(slug)
    return anchors


class _AnchorTags(HTMLParser):
    """Collects the `id` and `name` attributes of the `<a>` tags of a text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = set()

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        seen = set()
        for name, value in attrs:
            if name in ("id", "name") and name not in seen:  # the first duplicate wins, as in browsers
                seen.add(name)
                if value:
                    self.anchors.add(value)


def explicit_anchors(text):
    """Values of `id` / `name` of every `<a ...>` tag outside code, read as attributes (not as text inside the tag)."""
    parser = _AnchorTags()
    parser.feed("\n".join(line for _, line in prose_lines(text)))
    parser.close()
    return parser.anchors
