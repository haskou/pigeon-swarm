# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: shellcheck does not expose its parser; `shfmt --to-json` is the candidate replacement, not in the ./dev image.
"""A small shell lexer for the scan of broken-pipe shapes (used by shell_pipes.py).

It reads a script the way the shell does: quotes, `$(...)` (also inside double quotes), backquotes, `${...}`,
here-document bodies, comments and line continuations. A quoted `#` or a quoted pipe is not a comment or a pipe,
and a command inside a string is found. It cuts the script into simple commands (`Command`), each with its words,
whether a `<` redirect names its input and whether it reads a pipe.
"""

import re

OPENERS = frozenset(("{", "if", "while", "until", "for", "select", "case"))
CLOSERS = frozenset(("}", "fi", "done", "esac"))
PREFIX_KEYWORDS = frozenset(("then", "do", "else", "elif", "!", "time"))
SUBSTITUTION = "\x00"
PROCESS_SUBSTITUTION = "\x01"
SEPARATORS = frozenset((";", ";;", ";&", ";;&", "&&", "||", "|", "|&", "&", "(", ")", "\n"))
REDIRECTS = ("<<<", "<<-", "<<", "<&", "<>", "&>>", "&>", ">>", ">&", ">|", ">", "<")
MAXIMUM_NESTING = 4


class LexError(Exception):
    """A text the lexer cannot read to its end: an unterminated quote, substitution or here-document, or a nesting
    deeper than `MAXIMUM_NESTING`. The scan reports it as a problem: a text that is not read must not pass as clean."""

    def __init__(self, line, message):
        super().__init__(message)
        self.line = line
        self.message = message


class Word:
    """One word: its source text and its value with the quotes removed (a substitution is one NUL)."""

    def __init__(self, raw, value, line):
        self.raw = raw
        self.value = value
        self.line = line


class Operator:
    """A separator or a redirect operator."""

    def __init__(self, text, line):
        self.text = text
        self.line = line


class Command:
    """A simple command: its words, whether a redirect names its input, and whether it reads a pipe."""

    def __init__(self, line):
        self.line = line
        self.words = []
        self.names_input = False
        self.reads_pipe = False


class Lexer:
    """Reads a shell text into commands; a command substitution is lexed into commands of its own."""

    def __init__(self, text, first_line, commands, depth=0):
        self.text = text
        self.pos = 0
        self.line = first_line
        self.commands = commands
        self.depth = depth
        self.tokens = []
        self.pending_heredocs = []

    def run(self):
        self._tokenise()
        if self.pending_heredocs:
            raise LexError(self.pending_heredocs[0][2], "here-document without a body")
        self._group()

    # ---- characters ----

    def _peek(self, offset=0):
        index = self.pos + offset
        return self.text[index] if index < len(self.text) else ""

    def _advance(self, count=1):
        for _ in range(count):
            if self._peek() == "\n":
                self.line += 1
            self.pos += 1

    def _newline(self):
        """A newline ends a command; the bodies of the here-documents opened on the line follow and are skipped."""
        self.tokens.append(Operator("\n", self.line))
        self._advance()
        for delimiter, strip_tabs, opened_on in self.pending_heredocs:
            self._skip_heredoc_body(delimiter, strip_tabs, opened_on)
        self.pending_heredocs = []

    def _skip_heredoc_body(self, delimiter, strip_tabs, opened_on):
        """Skips the lines of a here-document up to its delimiter line; a delimiter that never comes is an error."""
        while self.pos < len(self.text):
            end = self.text.find("\n", self.pos)
            line_text = self.text[self.pos:] if end < 0 else self.text[self.pos:end]
            self._advance(len(line_text) + (0 if end < 0 else 1))
            if (line_text.lstrip("\t") if strip_tabs else line_text) == delimiter:
                return
        raise LexError(opened_on, "here-document without its closing delimiter line '%s'" % delimiter)

    def _nested(self, inner, line):
        """Lexes the text of a command substitution into commands of its own."""
        if self.depth >= MAXIMUM_NESTING:
            raise LexError(line, "substitutions nested deeper than %d are not scanned" % MAXIMUM_NESTING)
        Lexer(inner, line, self.commands, self.depth + 1).run()

    # ---- tokens ----

    def _tokenise(self):
        heredoc_strips_tabs = None  # set after `<<` or `<<-`: the next word is the delimiter
        while self.pos < len(self.text):
            character = self._peek()
            if character == "\n":
                self._newline()
                heredoc_strips_tabs = None
            elif character in " \t":
                self._advance()
            elif character == "\\" and self._peek(1) == "\n":
                self._advance(2)
            elif character == "#":
                while self.pos < len(self.text) and self._peek() != "\n":
                    self._advance()
            elif character in "|&;()<>":
                operator = self._operator()
                self.tokens.append(operator)
                if isinstance(operator, Operator) and operator.text in ("<<", "<<-"):
                    heredoc_strips_tabs = operator.text == "<<-"
                else:
                    heredoc_strips_tabs = None
            else:
                word = self._word()
                self.tokens.append(word)
                if heredoc_strips_tabs is not None:
                    self.pending_heredocs.append((word.value, heredoc_strips_tabs, word.line))
                heredoc_strips_tabs = None

    def _operator(self):
        line = self.line
        character = self._peek()
        if character in "<>" and self._peek(1) == "(":
            return self._process_substitution()
        for candidate in (";;&", ";;", ";&", "&&", "||", "|&"):
            if self.text.startswith(candidate, self.pos):
                self._advance(len(candidate))
                return Operator(candidate, line)
        for candidate in REDIRECTS:
            if self.text.startswith(candidate, self.pos):
                self._advance(len(candidate))
                self._drop_attached_descriptor(candidate)
                return Operator(candidate, line)
        self._advance()
        return Operator(character, line)

    def _drop_attached_descriptor(self, operator_text):
        """`2>file`: the digits right before a redirect belong to it, they are no word."""
        if self.tokens and isinstance(self.tokens[-1], Word):
            word = self.tokens[-1]
            if re.fullmatch(r"[0-9]+", word.raw):
                end = self.pos - len(operator_text)
                if self.text[end - len(word.raw):end] == word.raw:
                    self.tokens.pop()

    def _process_substitution(self):
        line = self.line
        start = self.pos
        close = self._matching_parenthesis(self.pos + 1)
        self._nested(self.text[self.pos + 2:close], line)
        self._advance(close + 1 - self.pos)
        return Word(self.text[start:close + 1], PROCESS_SUBSTITUTION, line)

    def _word(self):
        line = self.line
        start = self.pos
        value = []
        while self.pos < len(self.text):
            character = self._peek()
            if character in " \t\n|&;()<>":
                break
            if character == "\\":
                value.append(self._peek(1))
                self._advance(2)
            elif character == "'":
                value.append(self._single_quoted())
            elif character == '"':
                value.append(self._double_quoted())
            elif character == "$" and self._peek(1) == "'":
                self._advance()
                value.append(self._ansi_quoted())
            elif character == "$" and self._peek(1) == '"':
                self._advance()
                value.append(self._double_quoted())
            elif character == "$" and self._peek(1) == "(":
                value.append(self._substitution())
            elif character == "$" and self._peek(1) == "{":
                value.append(self._parameter())
            elif character == "`":
                value.append(self._backquoted())
            else:
                value.append(character)
                self._advance()
        return Word(self.text[start:self.pos], "".join(value), line)

    def _single_quoted(self):
        self._advance()
        end = self.text.find("'", self.pos)
        if end < 0:
            raise LexError(self.line, "unterminated single quote")
        value = self.text[self.pos:end]
        self._advance(end + 1 - self.pos)
        return value

    def _ansi_quoted(self):
        opened_on = self.line
        self._advance()
        value = []
        while self.pos < len(self.text) and self._peek() != "'":
            if self._peek() == "\\":
                value.append(self._peek(1))
                self._advance(2)
            else:
                value.append(self._peek())
                self._advance()
        if self.pos >= len(self.text):
            raise LexError(opened_on, "unterminated $'...' quote")
        self._advance()
        return "".join(value)

    def _double_quoted(self):
        opened_on = self.line
        self._advance()
        value = []
        while self.pos < len(self.text) and self._peek() != '"':
            character = self._peek()
            if character == "\\":
                value.append(self._peek(1))
                self._advance(2)
            elif character == "$" and self._peek(1) == "(":
                value.append(self._substitution())
            elif character == "$" and self._peek(1) == "{":
                value.append(self._parameter())
            elif character == "`":
                value.append(self._backquoted())
            else:
                value.append(character)
                self._advance()
        if self.pos >= len(self.text):
            raise LexError(opened_on, "unterminated double quote")
        self._advance()
        return "".join(value)

    def _parameter(self):
        """`${...}`: read to its closing brace (nested braces and quotes counted) as one value."""
        opened_on = self.line
        depth = 0
        while self.pos < len(self.text):
            character = self._peek()
            if character == "\\":
                self._advance(2)
                continue
            if character == "{":
                depth += 1
            elif character == "}":
                depth -= 1
                if depth == 0:
                    self._advance()
                    return SUBSTITUTION
            self._advance()
        raise LexError(opened_on, "unterminated ${...}")

    def _substitution(self):
        """`$(...)` is lexed into commands of its own; `$((...))` is arithmetic and skipped."""
        close = self._matching_parenthesis(self.pos + 1)
        if self._peek(2) != "(":
            self._nested(self.text[self.pos + 2:close], self.line)
        self._advance(close + 1 - self.pos)
        return SUBSTITUTION

    def _backquoted(self):
        end = self.pos + 1
        while end < len(self.text) and self.text[end] != "`":
            end += 2 if self.text[end] == "\\" else 1
        if end >= len(self.text):
            raise LexError(self.line, "unterminated backquote")
        self._nested(self.text[self.pos + 1:end], self.line)
        self._advance(end + 1 - self.pos)
        return SUBSTITUTION

    def _matching_parenthesis(self, open_index):
        """Index of the `)` that closes the `(` at open_index; quotes and nested substitutions are skipped."""
        depth = 0
        index = open_index
        text = self.text
        opened_on = self.line
        while index < len(text):
            character = text[index]
            if character == "\\":
                index += 2
                continue
            if character == "'":
                end = text.find("'", index + 1)
                if end < 0:
                    raise LexError(opened_on, "unterminated single quote in a substitution")
                index = end + 1
                continue
            if character == '"':
                index += 1
                while index < len(text) and text[index] != '"':
                    if text[index] == "\\":
                        index += 1
                    elif text[index] == "$" and text[index + 1:index + 2] == "(":
                        index = self._matching_parenthesis(index + 1)
                    index += 1
                index += 1
                continue
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
                if depth == 0:
                    return index
            index += 1
        raise LexError(opened_on, "unterminated $( or <( substitution")

    # ---- commands ----

    def _group(self):
        """Splits the tokens into simple commands at the separators; a redirect target is no operand."""
        state = {"stack": [], "pipe_before": False}
        current = Command(self.line)
        tokens = self.tokens
        index = 0
        while index < len(tokens):
            token = tokens[index]
            index += 1
            if isinstance(token, Operator) and token.text == "\n" and not current.words and not current.names_input:
                continue  # a blank line, or the line after a trailing `|`: the pipe is still open
            if isinstance(token, Operator) and token.text in SEPARATORS:
                closed_group = bool(state["stack"]) and state["stack"][-1][0] == "paren"
                was_piped = state["pipe_before"]
                if token.text == ")" and not closed_group:
                    # A `)` that closes no group ends a case pattern: the words before it are no command, except
                    # the `case x in` of the first arm, which still opens the `case` body.
                    if "case" in self._leading_keywords(current):
                        self._finish(current, state)
                    current = Command(token.line)
                    state["pipe_before"] = False
                    continue
                self._finish(current, state)
                state["pipe_before"] = token.text in ("|", "|&")
                if token.text == "(":
                    state["stack"].append(("paren", was_piped or self._inherited(state)))
                    state["pipe_before"] = False
                elif token.text == ")" and state["stack"] and state["stack"][-1][0] == "paren":
                    state["stack"].pop()
                current = Command(token.line)
            elif isinstance(token, Operator):
                if token.text.startswith("<"):
                    current.names_input = True
                if index < len(tokens) and isinstance(tokens[index], Word):
                    index += 1
            else:
                if not current.words:
                    current.line = token.line
                current.words.append(token)
        self._finish(current, state)

    @staticmethod
    def _inherited(state):
        return bool(state["stack"]) and state["stack"][-1][1]

    @staticmethod
    def _leading_keywords(command):
        """The keywords that open a command (`{ if`, `then case`, `do while`), up to its first other word."""
        keywords = []
        for word in command.words:
            if word.value not in OPENERS and word.value not in CLOSERS and word.value not in PREFIX_KEYWORDS:
                break
            keywords.append(word.value)
        return keywords

    def _finish(self, command, state):
        """Fixes `reads_pipe` of a command from the pipe before it and the groups it stands in."""
        stack = state["stack"]
        command.reads_pipe = state["pipe_before"] or self._inherited(state)
        for keyword in self._leading_keywords(command):
            if keyword in CLOSERS and stack and stack[-1][0] == "keyword":
                stack.pop()
            elif keyword in OPENERS:
                # The commands in the body of a group, a loop, an `if` or a `case` that follows a pipe have the
                # pipe as their standard input, so each of them reads it.
                stack.append(("keyword", command.reads_pipe))
        if command.words or command.names_input:
            self.commands.append(command)


def lex_file(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    commands = []
    Lexer(text, 1, commands).run()
    return text, commands
