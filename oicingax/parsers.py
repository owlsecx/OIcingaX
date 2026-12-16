from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# PARSERS — Icinga 2 DSL (subset), INI, Nagios key=value, htpasswd
# ═══════════════════════════════════════════════════════════════


def i2_strip_comments(text: str) -> str:
    """Blank out //, # and /* */ comments outside strings; preserves offsets and newlines."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                j += 1
            i = j + 1
            continue
        if text.startswith("{{{", i):
            j = text.find("}}}", i + 3)
            i = n if j < 0 else j + 3
            continue
        if c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)

def i2_split(s: str, start: int, end: int) -> Tuple[List[Tuple[int, int]], int]:
    """Split s[start:end] into top-level statements; returns spans and final bracket depth."""
    spans: List[Tuple[int, int]] = []
    depth = 0
    i = start
    st = start
    while i < end:
        c = s[i]
        if c == '"':
            j = i + 1
            while j < end and s[j] != '"' and s[j] != "\n":
                if s[j] == "\\":
                    j += 1
                j += 1
            i = j + 1
            continue
        if s.startswith("{{{", i):
            j = s.find("}}}", i + 3, end)
            i = end if j < 0 else j + 3
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0 and c == "}":
                # a closing block brace ends a statement unless followed by operators / else
                k = i + 1
                while k < end and s[k] in " \t":
                    k += 1
                if not s.startswith("else", k):
                    spans.append((st, i + 1))
                    st = i + 1
        elif depth <= 0 and c in "\n;":
            if s[st:i].strip():
                spans.append((st, i))
            st = i + 1
            depth = max(depth, 0)
        i += 1
    if s[st:end].strip():
        spans.append((st, end))
    return [(a, b) for a, b in spans if s[a:b].strip()], depth

_I2_OBJ_RE = re.compile(r'\s*(object|template|apply)\s+([A-Za-z_]\w*)\s+("(?:[^"\\]|\\.)*"|[A-Za-z_]\w*)'
                        r'[^{]*\{', re.S)
_I2_ATTR_RE = re.compile(r'\s*([A-Za-z_][\w.]*(?:\[\s*"[^"]*"\s*\])?(?:\.[\w]+)*)\s*(\+=|-=|\*=|/=|=)\s*(.*)\Z', re.S)
_I2_CONST_RE = re.compile(r'\s*const\s+([A-Za-z_]\w*)\s*=\s*(.*)\Z', re.S)

class I2Doc:
    """Parsed Icinga 2 configuration of one or many files."""

    def __init__(self) -> None:
        self.objects: List[Dict[str, Any]] = []
        self.consts: Dict[str, Tuple[str, str, int]] = {}  # name → (raw, file, line)
        self.errors: List[Tuple[str, str, int]] = []

    def parse(self, text: str, disp: str) -> "I2Doc":
        s = i2_strip_comments(text)

        def line_of(idx: int) -> int:
            return s.count("\n", 0, idx) + 1

        spans, depth = i2_split(s, 0, len(s))
        if depth != 0:
            self.errors.append(("unbalanced brackets (depth " + str(depth) + ")", disp, len(s.splitlines())))
        for a, b in spans:
            stmt = s[a:b]
            m = _I2_OBJ_RE.match(stmt)
            if m:
                kind, typ, name = m.group(1), m.group(2), m.group(3).strip('"')
                bo = a + m.end()
                bc = s.rfind("}", bo - 1, b)
                if bc < bo:
                    self.errors.append(("unterminated " + kind + " " + typ, disp, line_of(a)))
                    bc = b
                obj = {"kind": kind, "type": typ, "name": name, "file": disp,
                       "line": line_of(a + len(stmt) - len(stmt.lstrip())), "attrs": {}}
                inner, _d = i2_split(s, bo, bc)
                for ia, ib in inner:
                    am = _I2_ATTR_RE.match(s[ia:ib])
                    if am:
                        key = am.group(1).replace('["', ".").replace('"]', "")
                        raw = am.group(3).strip().rstrip(";").strip()
                        if am.group(2) == "+=" and key in obj["attrs"]:
                            raw = obj["attrs"][key][0] + " + " + raw
                        obj["attrs"][key] = (raw, line_of(ia + len(s[ia:ib]) - len(s[ia:ib].lstrip())))
                self.objects.append(obj)
                continue
            cm = _I2_CONST_RE.match(stmt)
            if cm:
                self.consts[cm.group(1)] = (cm.group(2).strip().rstrip(";").strip(), disp,
                                            line_of(a + len(stmt) - len(stmt.lstrip())))
                continue
            st = stmt.strip()
            if re.match(r"(include|include_recursive|include_zones|library|import|globals\.|"
                        r"if\b|else\b|for\b|function\b|var\b|log\(|object\b|apply\b|template\b|[A-Za-z_][\w.]*\s*[+\-*/]?=)", st):
                continue
            if st in ("}", "{"):
                self.errors.append(("stray brace", disp, line_of(a)))
                continue
            self.errors.append(("unrecognised statement: " + st[:40], disp, line_of(a)))
        return self

    def of_type(self, *types: str) -> List[Dict[str, Any]]:
        return [o for o in self.objects if o["type"] in types and o["kind"] in ("object", "template")]

def i2_str(raw: Any) -> Optional[str]:
    """Return the literal string value or None if the expression is not a single literal."""
    if raw is None:
        return None
    r = str(raw).strip()
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', r, re.S)
    if m:
        return re.sub(r"\\(.)", r"\1", m.group(1))
    m = re.fullmatch(r"\{\{\{(.*)\}\}\}", r, re.S)
    if m:
        return m.group(1)
    return None

def i2_ident(raw: Any) -> Optional[str]:
    r = str(raw or "").strip()
    return r if re.fullmatch(r"[A-Za-z_]\w*", r) and r not in ("true", "false", "null") else None

def i2_bool(raw: Any) -> Optional[bool]:
    r = str(raw or "").strip().lower()
    if r in ("true", "1"):
        return True
    if r in ("false", "0"):
        return False
    return None

def i2_num(raw: Any) -> Optional[float]:
    try:
        return float(str(raw).strip())
    except (TypeError, ValueError):
        return None

def i2_strings(raw: Any) -> List[str]:
    return [re.sub(r"\\(.)", r"\1", x) for x in re.findall(r'"((?:[^"\\]|\\.)*)"', str(raw or ""))]

def i2_value(d: "I2Doc", raw: Any) -> Tuple[Optional[str], str]:
    """Resolve a literal or a constant reference → (value, how)."""
    v = i2_str(raw)
    if v is not None:
        return v, "literal"
    name = i2_ident(raw)
    if name and name in d.consts:
        cv = i2_str(d.consts[name][0])
        if cv is not None:
            return cv, "const " + name
    return None, "expr"

def parse_kv(text: str) -> List[Tuple[str, str, int]]:
    """Nagios / NRPE style key=value lines."""
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s[0] in "#;":
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        out.append((k.strip(), v.strip(), i))
    return out

def kv_last(kv: List[Tuple[str, str, int]], key: str) -> Tuple[Optional[str], int]:
    val: Optional[str] = None
    ln = 0
    for k, v, i in kv:
        if k == key:
            val, ln = v, i
    return val, ln

def parse_ini(text: str) -> Dict[str, Dict[str, Tuple[str, int]]]:
    """INI with line numbers; keys / sections lower-cased; surrounding quotes removed."""
    out: Dict[str, Dict[str, Tuple[str, int]]] = {}
    sec = ""
    out[sec] = {}
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            sec = s[1:-1].strip().lower()
            out.setdefault(sec, {})
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        else:
            v = re.split(r"\s+[;#]", v)[0].strip()
        out[sec][k.strip().lower()] = (v, i)
    return out

def parse_htpasswd(text: str) -> List[Tuple[str, str, int]]:
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        u, h = s.split(":", 1)
        out.append((u.strip(), h.split(":")[0].strip(), i))
    return out

def htpasswd_kind(h: str) -> str:
    if h == "":
        return "empty"
    if h.startswith(("$2y$", "$2b$", "$2a$")):
        return "bcrypt"
    if h.startswith(("$6$", "$5$")):
        return "sha-crypt"
    if h.startswith(("$argon2", "$y$", "$7$")):
        return "modern"
    if h.startswith(("$apr1$", "$1$")):
        return "md5"
    if h.startswith("{SHA}"):
        return "sha1"
    if h.startswith("{PLAIN}") or h.startswith("{CLEAR}"):
        return "plaintext"
    if re.fullmatch(r"[./0-9A-Za-z]{13}", h):
        return "des"
    return "plaintext"
