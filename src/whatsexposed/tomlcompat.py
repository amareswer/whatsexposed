"""TOML parsing without a dependency.

Python 3.11+ ships `tomllib`, which is used there. Older Pythons use the small parser below, which implements the TOML 1.0
value syntax that matters for config files (basic and literal strings, multi-line strings, escapes including \\uXXXX, arrays,
inline tables, tables, arrays of tables, dotted keys). Tests compare the two on the same inputs. Malformed input raises TomlError.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

try:  # pragma: no cover - which branch runs depends on the Python version
    import tomllib as _tomllib  # type: ignore[import-not-found]
except ImportError:  # Python < 3.11
    _tomllib = None


class TomlError(ValueError):
    pass


def loads(text: str) -> Dict[str, Any]:
    if _tomllib is not None:
        try:
            return _tomllib.loads(text)
        except (_tomllib.TOMLDecodeError, RecursionError, ValueError) as exc:  # type: ignore[attr-defined]
            raise TomlError(str(exc))
    return loads_fallback(text)


def loads_fallback(text: str) -> Dict[str, Any]:
    try:
        return _Parser(text).parse()
    except TomlError:
        raise
    except (IndexError, ValueError, RecursionError, OverflowError) as exc:
        raise TomlError("invalid TOML: %s" % exc)


_BARE = re.compile(r"[A-Za-z0-9_-]+")
_ESC = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
_WS = " \t"
_MAX_DEPTH = 64


class _Parser:
    def __init__(self, text: str) -> None:
        self.s = text.replace("\r\n", "\n")
        self.i = 0
        self.root: Dict[str, Any] = {}
        self.cur: Dict[str, Any] = self.root

    def err(self, msg: str) -> TomlError:
        return TomlError("%s (line %d)" % (msg, self.s.count("\n", 0, self.i) + 1))

    def ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in _WS:
            self.i += 1

    def skip_ws_comments_newlines(self) -> None:
        while self.i < len(self.s):
            c = self.s[self.i]
            if c in _WS or c == "\n":
                self.i += 1
            elif c == "#":
                while self.i < len(self.s) and self.s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def end_of_line(self) -> None:
        self.ws()
        if self.i < len(self.s) and self.s[self.i] == "#":
            while self.i < len(self.s) and self.s[self.i] != "\n":
                self.i += 1
        if self.i < len(self.s):
            if self.s[self.i] != "\n":
                raise self.err("unexpected text after a value")
            self.i += 1

    def parse(self) -> Dict[str, Any]:
        while True:
            self.skip_ws_comments_newlines()
            if self.i >= len(self.s):
                return self.root
            if self.s.startswith("[[", self.i):
                self.i += 2
                path = self.key_path("]")
                if not self.s.startswith("]]", self.i):
                    raise self.err("bad array-of-tables header")
                self.i += 2
                self.cur = self.open_array_table(path)
                self.end_of_line()
            elif self.s[self.i] == "[":
                self.i += 1
                path = self.key_path("]")
                if self.s[self.i:self.i + 1] != "]":
                    raise self.err("bad table header")
                self.i += 1
                self.cur = self.open_table(path)
                self.end_of_line()
            else:
                path = self.key_path("=")
                if self.s[self.i:self.i + 1] != "=":
                    raise self.err("expected '='")
                self.i += 1
                self.ws()
                val = self.value(0)
                self.set_value(self.cur, path, val)
                self.end_of_line()

    # -- keys
    def key_path(self, stop: str) -> List[str]:
        parts: List[str] = []
        while True:
            self.ws()
            if self.i >= len(self.s):
                raise self.err("unterminated key")
            c = self.s[self.i]
            if c == '"':
                parts.append(self.basic_string())
            elif c == "'":
                parts.append(self.literal_string())
            else:
                m = _BARE.match(self.s, self.i)
                if not m:
                    raise self.err("bad key")
                parts.append(m.group(0))
                self.i = m.end()
            self.ws()
            if self.s[self.i:self.i + 1] == ".":
                self.i += 1
                continue
            return parts

    def descend(self, node: Dict[str, Any], key: str) -> Dict[str, Any]:
        nxt = node.setdefault(key, {})
        if isinstance(nxt, list):
            if not nxt or not isinstance(nxt[-1], dict):
                raise self.err("key %r is not a table" % key)
            return nxt[-1]
        if not isinstance(nxt, dict):
            raise self.err("key %r is not a table" % key)
        return nxt

    def open_table(self, path: List[str]) -> Dict[str, Any]:
        node = self.root
        for k in path:
            node = self.descend(node, k)
        return node

    def open_array_table(self, path: List[str]) -> Dict[str, Any]:
        node = self.root
        for k in path[:-1]:
            node = self.descend(node, k)
        arr = node.setdefault(path[-1], [])
        if not isinstance(arr, list):
            raise self.err("key %r is not an array of tables" % path[-1])
        new: Dict[str, Any] = {}
        arr.append(new)
        return new

    def set_value(self, node: Dict[str, Any], path: List[str], val: Any) -> None:
        for k in path[:-1]:
            node = self.descend(node, k)
        if path[-1] in node:
            raise self.err("duplicate key %r" % path[-1])
        node[path[-1]] = val

    # -- values
    def value(self, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            raise self.err("nesting too deep")
        if self.i >= len(self.s):
            raise self.err("missing value")
        c = self.s[self.i]
        if self.s.startswith('"""', self.i):
            return self.ml_basic()
        if self.s.startswith("'''", self.i):
            return self.ml_literal()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        if c == "[":
            return self.array(depth)
        if c == "{":
            return self.inline_table(depth)
        m = re.match(r"[^\s,\]\}#]+", self.s[self.i:])
        if not m:
            raise self.err("bad value")
        tok = m.group(0)
        self.i += len(tok)
        if tok == "true":
            return True
        if tok == "false":
            return False
        t = tok.replace("_", "")
        try:
            if re.match(r"^[+-]?(0|[1-9]\d*)$", t):
                return int(t)
            if re.match(r"^0x[0-9a-fA-F]+$", t):
                return int(t, 16)
            if re.match(r"^0o[0-7]+$", t):
                return int(t[2:], 8)
            if re.match(r"^0b[01]+$", t):
                return int(t[2:], 2)
            if re.match(r"^[+-]?(\d+(\.\d+)?([eE][+-]?\d+)?|inf|nan)$", t):
                return float(t)
        except ValueError:
            pass
        if re.match(r"^\d{4}-\d{2}-\d{2}([Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})?)?$|^\d{2}:\d{2}:\d{2}(\.\d+)?$", tok):
            return tok  # dates and times are kept as text: nothing here needs their value
        raise self.err("bad value %r" % tok[:20])

    def array(self, depth: int) -> List[Any]:
        self.i += 1
        out: List[Any] = []
        while True:
            self.skip_ws_comments_newlines()
            if self.i >= len(self.s):
                raise self.err("unterminated array")
            if self.s[self.i] == "]":
                self.i += 1
                return out
            out.append(self.value(depth + 1))
            self.skip_ws_comments_newlines()
            if self.s[self.i:self.i + 1] == ",":
                self.i += 1
            elif self.s[self.i:self.i + 1] != "]":
                raise self.err("expected ',' or ']'")

    def inline_table(self, depth: int) -> Dict[str, Any]:
        self.i += 1
        out: Dict[str, Any] = {}
        self.ws()
        if self.s[self.i:self.i + 1] == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            path = self.key_path("=")
            if self.s[self.i:self.i + 1] != "=":
                raise self.err("expected '=' in inline table")
            self.i += 1
            self.ws()
            self.set_value(out, path, self.value(depth + 1))
            self.ws()
            c = self.s[self.i:self.i + 1]
            self.i += 1
            if c == "}":
                return out
            if c != ",":
                raise self.err("expected ',' or '}' in inline table")

    # -- strings
    def escape(self, multiline: bool) -> str:
        self.i += 1  # the backslash
        c = self.s[self.i]
        if c in _ESC:
            self.i += 1
            return _ESC[c]
        if c in "uU":
            n = 4 if c == "u" else 8
            hexs = self.s[self.i + 1:self.i + 1 + n]
            if len(hexs) != n or not re.match(r"^[0-9a-fA-F]+$", hexs):
                raise self.err("bad unicode escape")
            cp = int(hexs, 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                raise self.err("unicode escape is not a scalar value")
            self.i += 1 + n
            return chr(cp)
        if multiline and c in " \t\n":  # line-ending backslash: trims the newline and the whitespace after it
            j = self.i
            while j < len(self.s) and self.s[j] in " \t":
                j += 1
            if j < len(self.s) and self.s[j] == "\n":
                while j < len(self.s) and self.s[j] in " \t\n":
                    j += 1
                self.i = j
                return ""
        raise self.err("bad escape sequence")

    def basic_string(self) -> str:
        self.i += 1
        out: List[str] = []
        while True:
            if self.i >= len(self.s) or self.s[self.i] == "\n":
                raise self.err("unterminated string")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                out.append(self.escape(False))
            else:
                out.append(c)
                self.i += 1

    def literal_string(self) -> str:
        j = self.s.find("'", self.i + 1)
        nl = self.s.find("\n", self.i + 1)
        if j == -1 or (nl != -1 and nl < j):
            raise self.err("unterminated literal string")
        out = self.s[self.i + 1:j]
        self.i = j + 1
        return out

    def ml_basic(self) -> str:
        self.i += 3
        if self.s[self.i:self.i + 1] == "\n":
            self.i += 1
        out: List[str] = []
        while True:
            if self.i >= len(self.s):
                raise self.err("unterminated multi-line string")
            if self.s.startswith('"""', self.i):
                k = self.i + 3
                while self.s[k:k + 1] == '"' and k - self.i < 5:  # up to two quotes may sit right before the closing three
                    k += 1
                extra = k - self.i - 3
                out.append('"' * extra)
                self.i = k
                return "".join(out)
            c = self.s[self.i]
            if c == "\\":
                out.append(self.escape(True))
            else:
                out.append(c)
                self.i += 1

    def ml_literal(self) -> str:
        self.i += 3
        if self.s[self.i:self.i + 1] == "\n":
            self.i += 1
        j = self.s.find("'''", self.i)
        if j == -1:
            raise self.err("unterminated multi-line literal string")
        k = j + 3
        while self.s[k:k + 1] == "'" and k - j < 5:
            k += 1
        out = self.s[self.i:k - 3]
        self.i = k
        return out
