"""A small reader for shell command lines. It splits text into simple commands and never runs or expands anything.

A word that depends on something only the shell knows (`$VAR`, `$(...)`) is marked dynamic. Text inside `$(...)`,
backticks and subshells is read as commands of its own. Broken input gives a best-effort answer, never an exception.
"""

from __future__ import annotations

import re
from typing import NamedTuple

MAX_TEXT = 100_000
MAX_DEPTH = 25


class Word(NamedTuple):
    text: str
    dynamic: bool = False


class Command(NamedTuple):
    words: list
    stdin: str = ""  # the body of a here-document, for `bash <<EOF`


class _Reader:
    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.out: list = []

    def run(self, stop: str = "", depth: int = 0) -> None:
        """Read until the unquoted character `stop`, or the end. Commands go to self.out."""
        s = self.s
        words: list = []
        buf: list = []
        started = dynamic = False
        skip_next = False      # the next word is the target of a redirection
        heredoc_next = None    # "<<" or "<<-": the next word is a here-document delimiter
        heredocs: list = []
        body: list = []

        def end_word():
            nonlocal buf, started, dynamic, skip_next, heredoc_next
            if started:
                text = "".join(buf)
                if heredoc_next:
                    heredocs.append((text, heredoc_next == "<<-"))
                    heredoc_next = None
                elif skip_next:
                    skip_next = False
                else:
                    words.append(Word(text, dynamic))
            buf, started, dynamic = [], False, False

        def end_command():
            nonlocal words, body, skip_next
            end_word()
            skip_next = False
            if words:
                self.out.append(Command(words, "\n".join(body)))
            words, body = [], []

        while self.i < len(s):
            c = s[self.i]
            if stop and c == stop:
                break
            if c in " \t\r":
                end_word()
                self.i += 1
            elif c == "\n":
                end_word()
                self.i += 1
                for delimiter, dash in heredocs:
                    body += self._heredoc(delimiter, dash)
                heredocs = []
                end_command()
            elif c == "#" and not started:
                nl = s.find("\n", self.i)
                self.i = len(s) if nl < 0 else nl
            elif c == "&" and s[self.i + 1:self.i + 2] == ">":
                end_word()
                self.i += 1
            elif c in "<>":
                if started and "".join(buf).isdigit():
                    buf, started = [], False
                end_word()
                if s[self.i + 1:self.i + 2] == "(":  # process substitution
                    self.i += 2
                    self._nested(depth)
                    started = dynamic = True
                    continue
                op = re.compile(r"<<<|<<-|<<|[<>]+[&|]?").match(s, self.i).group()
                self.i += len(op)
                if op in ("<<", "<<-"):
                    heredoc_next = op
                else:
                    skip_next = True
            elif c == "(":
                end_command()
                self.i += 1
                self._nested(depth)
            elif c in ";&|)":
                # a here-document's body starts on the next line, so it belongs to the command before the separator
                if heredocs and c in "|;&":
                    end_word()
                    nl = s.find("\n", self.i)
                    if nl >= 0:
                        keep, self.i = self.i, nl + 1
                        for delimiter, dash in heredocs:
                            body += self._heredoc(delimiter, dash)
                        s = self.s = s[:nl + 1] + s[self.i:]
                        self.i = keep
                    heredocs = []
                end_command()
                self.i += 1
            else:
                started = True
                dynamic = self._piece(buf, depth) or dynamic
        for delimiter, dash in heredocs:
            body += self._heredoc(delimiter, dash)
        end_command()

    def _nested(self, depth: int) -> None:
        if depth >= MAX_DEPTH:
            self.i = len(self.s)
            return
        self.run(")", depth + 1)
        self.i += 1

    def _heredoc(self, delimiter: str, dash: bool) -> list:
        lines = []
        while self.i < len(self.s):
            nl = self.s.find("\n", self.i)
            end = len(self.s) if nl < 0 else nl
            line = self.s[self.i:end]
            self.i = min(end + 1, len(self.s))
            if (line.lstrip("\t") if dash else line) == delimiter:
                break
            lines.append(line)
        return lines

    def _piece(self, buf: list, depth: int) -> bool:
        """Read one character or quoted part of a word into buf. True if its value is not known here."""
        s, c = self.s, self.s[self.i]
        if c == "\\":
            nxt = s[self.i + 1:self.i + 2]
            self.i += 2
            if nxt != "\n":
                buf.append(nxt)
            return False
        if c == "'":
            end = s.find("'", self.i + 1)
            end = len(s) if end < 0 else end
            buf.append(s[self.i + 1:end])
            self.i = end + 1
            return False
        if c == '"':
            self.i += 1
            dynamic = False
            while self.i < len(s) and s[self.i] != '"':
                if s[self.i] == "\\" and s[self.i + 1:self.i + 2] in ("$", "`", '"', "\\", "\n"):
                    if s[self.i + 1] != "\n":
                        buf.append(s[self.i + 1])
                    self.i += 2
                elif s[self.i] in "$`":
                    dynamic = self._expansion(buf, depth, quoted=True) or dynamic
                else:
                    buf.append(s[self.i])
                    self.i += 1
            self.i += 1
            return dynamic
        if c in "$`":
            return self._expansion(buf, depth, quoted=False)
        buf.append(c)
        self.i += 1
        return False

    def _expansion(self, buf: list, depth: int, quoted: bool) -> bool:
        s = self.s
        if s[self.i] == "`":
            end = self.i + 1
            while end < len(s) and s[end] != "`":
                end += 2 if s[end] == "\\" else 1
            if depth < MAX_DEPTH:
                inner = _Reader(s[self.i + 1:end].replace("\\`", "`"))
                inner.run(depth=depth + 1)
                self.out += inner.out
            self.i = min(end, len(s)) + 1
            return True
        nxt = s[self.i + 1:self.i + 2]
        if nxt == "(":
            self.i += 2
            self._nested(depth)
            return True
        if nxt == "{":
            end = s.find("}", self.i)
            self.i = len(s) if end < 0 else end + 1
            return True
        if nxt == "'" and not quoted:
            self.i += 1
            return self._piece(buf, depth)
        name = re.compile(r"\$(\w+|[@*#?$!-])").match(s, self.i)
        if name:
            self.i = name.end()
            return True
        buf.append("$")
        self.i += 1
        return False


def read(text: str, depth: int = 0) -> list:
    """All simple commands in the text, in order; commands inside `$(...)` come before the one that uses them."""
    reader = _Reader(text[:MAX_TEXT])
    while reader.i < len(reader.s):
        reader.run(depth=depth)
    return reader.out
