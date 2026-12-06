"""Find JavaScript libraries and their versions in the scripts a page loaded, using the
retire.js signature repository (Apache-2.0, data/raw/retire/jsrepository-v4.json).

Ported from retire.js's matching rules: `uri` (script URL), `filename`, `filecontent`,
`filecontentreplace` and `hashes` (SHA-1 of the file). The `func` and `ast` extractors need a
JavaScript runtime and are not used, so detection is a lower bound.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path("data/raw/retire/jsrepository-v4.json")
VERSION = r"[0-9][0-9.a-z_\-]+"  # retire.js's versionRegex
MAX_SCAN = 50_000_000  # bytes of one script searched; retire.js reads whole files (bundles of 3-4 MB are common)
_HASHLIKE = re.compile(r"^[0-9a-f]{7,}$")  # retire.js: a dotless hex run in a file name is a build hash, not a version
_LOOKBEHIND_AFTER_VERSION = re.compile(r"\(§§version§§\)\(\?<=((?:[^()]|\([^()]*\))+)\)")


def required_literal(pattern: str) -> str | None:
    """Longest piece of fixed text every match must contain (for a fast `in` pre-check), or None."""
    if "(?i" in pattern:
        return None
    runs, cur, depth, i = [], "", 0, 0
    meta_break = set(".^$+[](){}|")
    while i < len(pattern):
        c = pattern[i]
        if c == "|" and depth == 0:
            return None  # top-level alternation: no single required text
        if c == "\\" and i + 1 < len(pattern):
            n = pattern[i + 1]
            ch, i = (n, i + 2) if not n.isalnum() else (None, i + 2)
        elif c == "[":
            j = pattern.find("]", i + 2)
            ch, i = None, (j + 1 if j > 0 else len(pattern))
        elif c in meta_break or c in "*?":
            depth += (c == "(") - (c == ")")
            if c in "*?{" and cur:
                cur = cur[:-1]  # previous char was optional / repeated
            if c == "{":
                j = pattern.find("}", i)
                i = j + 1 if j > 0 else len(pattern)
            else:
                i += 1
            if c == "(" and pattern[i:i + 2] in ("?:", "?="):
                i += 2
            ch = None
        else:
            ch, i = c, i + 1
        if ch is None or depth > 0:
            runs.append(cur)
            cur = ""
        else:
            cur += ch
    runs.append(cur)
    best = max(runs, key=len)
    return best if len(best) >= 4 else None


@dataclass
class Signatures:
    lib: str
    npm: str | None
    uri: list[_Rx] = field(default_factory=list)
    filename: list[_Rx] = field(default_factory=list)
    content: list[_Rx] = field(default_factory=list)
    replace: list[tuple[_Rx, str]] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    vulns: list[dict] = field(default_factory=list)


class _Rx:
    """A compiled signature with its fixed-text pre-check (and, rarely, a check after the match)."""

    __slots__ = ("rx", "lit", "pattern", "after")

    def __init__(self, rx: re.Pattern, raw: str, after: re.Pattern | None = None):
        self.rx, self.pattern, self.after = rx, rx.pattern, after
        self.lit = required_literal(raw.replace("§§version§§", "(V)"))

    def _ok(self, m: re.Match, text: str) -> bool:
        return self.after is None or bool(self.after.search(text, max(0, m.end(1) - 64), m.end(1)))

    def search(self, text: str):
        if self.lit and self.lit not in text:
            return None
        return next((m for m in self.rx.finditer(text) if self._ok(m, text)), None)

    def finditer(self, text: str):
        """Every match, as retire.js does (a bundle can hold two copies of a library)."""
        if self.lit and self.lit not in text:
            return []
        return [m for m in self.rx.finditer(text) if self._ok(m, text)]


def _rx(pattern: str, anchored: bool = False) -> _Rx | None:
    """JavaScript regex -> Python. A variable-width lookbehind right after the version, which Python's
    re cannot compile (one lodash rule), is checked after the match instead of being dropped."""
    after = None
    if m := _LOOKBEHIND_AFTER_VERSION.search(pattern):
        after = re.compile("(?:" + m.group(1) + r")\Z")
        pattern = pattern[:m.start()] + "(§§version§§)" + pattern[m.end():]
    if anchored:  # retire.js matches file names whole: '^' + regex + '$'
        pattern = "^" + pattern + "$"
    try:
        return _Rx(re.compile(pattern.replace("§§version§§", VERSION)), pattern, after)
    except re.error:
        return None


def _replace_rule(s: str) -> tuple[_Rx, str] | None:
    # "/regex/replacement/" where the replacement uses $1-style groups
    m = re.fullmatch(r"/(.*)/(.*)/", s, re.S)
    if not m or not (rx := _rx(m.group(1))):
        return None
    return rx, re.sub(r"\$(\d)", r"\\\1", m.group(2))


@lru_cache(maxsize=2)
def load_repository(path: str = str(REPO)) -> tuple[Signatures, ...]:
    p = Path(path)
    if not p.exists():
        return ()
    data = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for lib, e in data.items():
        if lib == "retire-example":
            continue
        ex = e.get("extractors", {})
        out.append(Signatures(
            lib=lib, npm=e.get("npmname"),
            uri=[r for s in ex.get("uri", []) if (r := _rx(s))],
            filename=[r for s in ex.get("filename", []) if (r := _rx(s, anchored=True))],
            content=[r for s in ex.get("filecontent", []) if (r := _rx(s))],
            replace=[r for s in ex.get("filecontentreplace", []) if (r := _replace_rule(s))],
            hashes=ex.get("hashes", {}), vulns=e.get("vulnerabilities", [])))
    return tuple(out)


@dataclass(frozen=True)
class Detection:
    lib: str
    version: str
    how: str  # uri | filename | filecontent | hash


def _clean(v: str) -> str:
    """'1.7.2.min' -> '1.7.2' (the version pattern is greedy and also eats file-name suffixes)."""
    v = re.sub(r"([.\-_](min|js|slim|pack|prod|production|umd|bundle|esm|dist))+$", "", v.lower())
    return v.rstrip(".-_")


_content_cache: dict[str, frozenset] = {}


def _detect_address(path: str, repo: tuple[Signatures, ...]) -> set[Detection]:
    """uri rules on the address path, file-name rules on its last part (whole name, as retire.js does).
    Versions that look like a bundler hash (a dotless run of 7+ hex characters) are dropped."""
    found: set[Detection] = set()
    fname = re.split(r"[/\\]", path)[-1]
    for sig in repo:
        for how, pats, target in (("uri", sig.uri, path), ("filename", sig.filename, fname)):
            for rx in pats if target else ():
                for m in rx.finditer(target):
                    if m.groups() and m.group(1) and not _HASHLIKE.match(_clean(m.group(1))):
                        found.add(Detection(sig.lib, _clean(m.group(1)), how))
    return found


def detect(url: str, body: bytes | None, repo: tuple[Signatures, ...] | None = None,
           name_first: bool = False) -> set[Detection]:
    """Libraries in one script. TraceMap combines what the address and the file text say.

    name_first=True reproduces the retire.js command-line tool, which reads the file text only when
    the file name/path matched nothing (used to measure agreement with it; `url` may then be a path).
    """
    repo = load_repository() if repo is None else repo
    if url and url.startswith(("http://", "https://")):
        path = urlsplit(url).path
    else:
        path = "" if not url or url.startswith("inline:") else url.replace("\\", "/")
    found = _detect_address(path, repo) if path else set()
    if name_first and found:
        return found
    if body:  # the same file is often loaded on many pages and sites: search its text once
        key = hashlib.sha256(body).hexdigest()
        if key not in _content_cache:
            if len(_content_cache) > 20000:
                _content_cache.clear()
            _content_cache[key] = frozenset(_detect_content(body, repo))
        content = _content_cache[key]
        if not name_first:
            # the file text wins over its name: rbi.org.in serves jQuery 3.5.1 as "jquery-1.7.2.min.js",
            # a netmeds partner serves 3.7.1 as "jquery-3.4.1.min.js" (retire.js reports the name's version)
            said = {d.lib for d in content}
            found = {d for d in found if d.lib not in said}
        found |= content
    return found


def _detect_content(body: bytes, repo: tuple[Signatures, ...]) -> set[Detection]:
    """retire.js's order: content rules; only if they find nothing, the replace rules; only then the
    file hash. Line endings are normalised to \\n first, as retire.js does (Windows-saved files)."""
    text = body[:MAX_SCAN].decode("utf-8", "replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    found: set[Detection] = set()
    for sig in repo:
        for rx in sig.content:
            for m in rx.finditer(text):
                if m.groups() and m.group(1):
                    found.add(Detection(sig.lib, _clean(m.group(1)), "filecontent"))
    if not found:
        for sig in repo:
            for rx, repl in sig.replace:
                for m in rx.finditer(text):
                    found.add(Detection(sig.lib, _clean(m.expand(repl)), "filecontent"))
    if not found:
        sha1 = hashlib.sha1(text.encode("utf-8")).hexdigest()
        raw_sha1 = hashlib.sha1(body).hexdigest()
        for sig in repo:
            for h in (sha1, raw_sha1):
                if h in sig.hashes:
                    found.add(Detection(sig.lib, sig.hashes[h], "hash"))
    return found


# ---------------------------------------------------------------- version ranges
def _parts(v: str) -> list:
    return [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", v.lower())]


def compare(a: str, b: str) -> int:
    """-1/0/1. A pre-release (1.9.0b1, 2.0.0-rc1) sorts before its release, as in retire.js."""
    pa, pb = _parts(a), _parts(b)
    for x, y in zip(pa, pb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, int):  # release segment beats a pre-release tag
            return 1
        if isinstance(y, int):
            return -1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    longer, sign = (pa, 1) if len(pa) > len(pb) else (pb, -1)
    nxt = longer[min(len(pa), len(pb))]
    return -sign if isinstance(nxt, str) else sign


def affected(version: str, vuln: dict) -> bool:
    lo, hi = vuln.get("atOrAbove"), vuln.get("below")
    if lo and compare(version, lo) < 0:
        return False
    return not hi or compare(version, hi) < 0


def vulnerabilities(lib: str, version: str, repo: tuple[Signatures, ...] | None = None) -> list[dict]:
    repo = load_repository() if repo is None else repo
    sig = next((s for s in repo if s.lib == lib), None)
    return [v for v in (sig.vulns if sig else []) if affected(version, v)]
