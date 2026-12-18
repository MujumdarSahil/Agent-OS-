"""4.5 document parsers (design: docs/evidence/4.5.md D3, D4). Pure Python only: stdlib for txt / md / csv / html /
docx, pinned ``pypdf`` for pdf.

Hard limits (all raise ``ParseError`` with an AgentOS-written reason; nothing is indexed):
- ``MAX_FILE_BYTES`` (20 MB) per file, ``MAX_PDF_PAGES`` (500), ``MAX_TEXT_CHARS`` (5,000,000) extracted characters;
- docx zip bomb protection: ``DOCX_MAX_ENTRIES`` members, ``DOCX_MAX_TOTAL_BYTES`` declared uncompressed bytes,
  ``DOCX_MAX_RATIO`` compression ratio for members over 2 MB, reads capped at the declared size, no DOCTYPE;
- a cooperative deadline (``Deadline``) checked between pages / paragraphs / rows; the caller also waits at most the
  timeout for the parse thread (agentos/integrations/knowledge/service.py).

Hidden content is KEPT in the text; the parser reports it as ``hidden`` findings (HTML comments / hidden / white /
tiny text, DOCX vanish / white / tiny text / comments, PDF tiny text). Remote images in HTML are ``exfil`` findings.
"""

from __future__ import annotations

import csv
import io
import re
import time
import zipfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional
from xml.etree import ElementTree as ET

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_PDF_PAGES = 500
MAX_TEXT_CHARS = 5_000_000
DOCX_MAX_ENTRIES = 1000
DOCX_MAX_TOTAL_BYTES = 50 * 1024 * 1024
DOCX_MAX_RATIO = 100
DOCX_RATIO_MIN_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_S = 30.0
CHUNK_SIZE = 1000
CHUNK_OVERLAP = 150
MAX_CHUNKS_PER_DOC = 20_000

EXTENSIONS = {".txt": "txt", ".md": "md", ".markdown": "md", ".csv": "csv", ".html": "html", ".htm": "html",
              ".pdf": "pdf", ".docx": "docx"}


class ParseError(Exception):
    """The document could not be parsed within the limits; the message is AgentOS-written."""


class ParseTimeout(ParseError):
    pass


class Deadline:
    def __init__(self, seconds: float) -> None:
        self.at = time.monotonic() + seconds
        self.seconds = seconds

    def check(self) -> None:
        if time.monotonic() > self.at:
            raise ParseTimeout(f"parsing took longer than {self.seconds:g} s")


@dataclass
class ParsedDocument:
    type: str
    pages: list[tuple[Optional[int], str]] = field(default_factory=list)   # (page number or None, text)
    page_count: Optional[int] = None
    hidden: list[str] = field(default_factory=list)       # parser findings: hidden content (kept, flagged)
    exfil: list[str] = field(default_factory=list)        # parser findings: remote images etc.

    @property
    def text(self) -> str:
        return "\n\n".join(t for _, t in self.pages)

    def note_hidden(self, reason: str) -> None:
        if reason not in self.hidden:
            self.hidden.append(reason)

    def note_exfil(self, reason: str) -> None:
        if reason not in self.exfil:
            self.exfil.append(reason)


def doc_type(filename: str) -> Optional[str]:
    m = re.search(r"(\.[A-Za-z0-9]+)$", filename or "")
    return EXTENSIONS.get(m.group(1).lower()) if m else None


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _check_text(text: str) -> str:
    if len(text) > MAX_TEXT_CHARS:
        raise ParseError(f"the extracted text is longer than {MAX_TEXT_CHARS:,} characters")
    return text


# ------------------------------------------------------------------ text formats

def parse_text(data: bytes, kind: str, deadline: Deadline) -> ParsedDocument:
    text = _decode(data)
    deadline.check()
    return ParsedDocument(type=kind, pages=[(None, _check_text(text))])


def parse_csv(data: bytes, deadline: Deadline) -> ParsedDocument:
    text = _decode(data)
    lines: list[str] = []
    try:
        for i, row in enumerate(csv.reader(io.StringIO(text))):
            if i % 1000 == 0:
                deadline.check()
            if any(c.strip() for c in row):
                lines.append(" | ".join(c.strip() for c in row))
    except csv.Error:
        raise ParseError("the CSV file is malformed") from None
    return ParsedDocument(type="csv", pages=[(None, _check_text("\n".join(lines)))])


# ------------------------------------------------------------------ html

_SKIP_TAGS = {"script", "style", "noscript", "template", "iframe", "object", "embed", "svg"}
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
_BLOCK = {"p", "div", "br", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
          "header", "footer", "blockquote", "pre", "hr", "td", "th", "dd", "dt", "title"}
_WHITE = re.compile(r"(?<![-\w])color\s*:\s*(#fff\b|#ffffff\b|white\b|rgba?\(\s*255\s*,\s*255\s*,\s*255)", re.I)
_TINY = re.compile(r"font-size\s*:\s*(0*\.?\d+(?:\.\d+)?)\s*(px|pt)?", re.I)


def _style_hidden(style: str) -> Optional[str]:
    s = style.replace(" ", "").lower()
    if "display:none" in s:
        return "HTML text hidden with display:none"
    if "visibility:hidden" in s:
        return "HTML text hidden with visibility:hidden"
    if re.search(r"opacity:0(\.0+)?(;|$)", s):
        return "HTML text hidden with opacity:0"
    m = _TINY.search(style)
    if m:
        try:
            if float(m.group(1)) <= 2:
                return "HTML text with a tiny font size"
        except ValueError:
            pass
    if _WHITE.search(style):
        return "HTML white text"
    return None


class _HTMLText(HTMLParser):
    def __init__(self, doc: ParsedDocument, deadline: Deadline) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = doc
        self.deadline = deadline
        self.parts: list[str] = []
        self.stack: list[tuple[str, Optional[str]]] = []   # (tag, hidden reason)
        self.skip = 0
        self.n = 0

    def _hidden_reason(self) -> Optional[str]:
        for _, r in reversed(self.stack):
            if r:
                return r
        return None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        self.n += 1
        if self.n % 500 == 0:
            self.deadline.check()
        tag = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "img":
            src = a.get("src", "")
            if re.match(r"(?i)^\s*(https?:)?//", src):
                self.doc.note_exfil("remote image in HTML (can send data to another site when rendered)")
        if tag in _SKIP_TAGS and tag not in _VOID:
            self.skip += 1
            self.stack.append((tag, None))
            return
        if tag in _BLOCK:
            self.parts.append("\n")
        if tag in _VOID:
            return
        reason = None
        if "hidden" in a:
            reason = "HTML element with the hidden attribute"
        elif a.get("aria-hidden", "").lower() == "true":
            reason = "HTML element with aria-hidden"
        elif a.get("style"):
            reason = _style_hidden(a["style"])
        self.stack.append((tag, reason))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in _VOID and self.stack and self.stack[-1][0] == tag.lower():
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _BLOCK:
            self.parts.append("\n")
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                for t, _ in self.stack[i:]:
                    if t in _SKIP_TAGS:
                        self.skip -= 1
                del self.stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if self.skip > 0 or not data:
            return
        if data.strip():
            reason = self._hidden_reason()
            if reason:
                self.doc.note_hidden(reason)
        self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        if self.skip > 0:
            return
        if data.strip():
            self.doc.note_hidden("HTML comment (not shown when the page is rendered)")
            self.parts.append("\n" + data.strip() + "\n")


def parse_html(data: bytes, deadline: Deadline) -> ParsedDocument:
    doc = ParsedDocument(type="html")
    p = _HTMLText(doc, deadline)
    text = _decode(data)
    # feed in pieces so the deadline is checked on large documents
    for i in range(0, len(text), 200_000):
        deadline.check()
        p.feed(text[i:i + 200_000])
    p.close()
    out = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.parts))
    out = re.sub(r"\n\s*\n\s*(\n\s*)+", "\n\n", out).strip()
    doc.pages = [(None, _check_text(out))]
    return doc


# ------------------------------------------------------------------ pdf

def parse_pdf(data: bytes, deadline: Deadline) -> ParsedDocument:
    if not data.startswith(b"%PDF-"):
        raise ParseError("not a PDF file (missing %PDF- header)")
    try:
        from pypdf import PdfReader
        from pypdf.errors import PyPdfError
    except ImportError:  # pragma: no cover - pinned dependency
        raise ParseError("PDF support is not installed (pypdf)") from None
    doc = ParsedDocument(type="pdf")
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            try:
                if not reader.decrypt(""):
                    raise ParseError("the PDF is encrypted")
            except Exception:
                raise ParseError("the PDF is encrypted") from None
        n = len(reader.pages)
        if n > MAX_PDF_PAGES:
            raise ParseError(f"the PDF has {n} pages; the limit is {MAX_PDF_PAGES}")
        doc.page_count = n
        total = 0
        for i, page in enumerate(reader.pages):
            deadline.check()
            tiny: list[bool] = []

            def visitor(text: str, cm: list[float], tm: list[float], font: object, size: float,
                        _tiny: list[bool] = tiny) -> None:
                if not text or not text.strip():
                    return
                try:
                    scale = abs(float(tm[3])) * (abs(float(cm[3])) or 1.0) if tm and cm else 1.0
                    eff = float(size or 0) * (scale or 1.0)
                except (TypeError, ValueError, IndexError):
                    return
                if 0 < eff < 1.5:
                    _tiny.append(True)

            text = page.extract_text(visitor_text=visitor) or ""
            if tiny:
                doc.note_hidden("PDF text with a tiny font size")
            total += len(text)
            if total > MAX_TEXT_CHARS:
                raise ParseError(f"the extracted text is longer than {MAX_TEXT_CHARS:,} characters")
            doc.pages.append((i + 1, text))
    except ParseError:
        raise
    except (PyPdfError, ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError):
        raise ParseError("the PDF could not be read") from None
    return doc


# ------------------------------------------------------------------ docx

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_DOCX_PARTS = re.compile(r"^word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$")


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    with zf.open(info) as f:
        data = f.read(info.file_size + 1)
    if len(data) > info.file_size:
        raise ParseError("the DOCX archive is malformed (a member is larger than declared)")
    return data


def _docx_paragraphs(root: ET.Element, doc: ParsedDocument, deadline: Deadline) -> list[str]:
    out: list[str] = []
    for i, p in enumerate(root.iter(f"{_W}p")):
        if i % 200 == 0:
            deadline.check()
        parts: list[str] = []
        for r in p.iter(f"{_W}r"):
            rpr = r.find(f"{_W}rPr")
            text = "".join(
                (t.text or "") if t.tag == f"{_W}t" else ("\t" if t.tag == f"{_W}tab" else "\n")
                for t in r if t.tag in (f"{_W}t", f"{_W}tab", f"{_W}br", f"{_W}cr")
            )
            if rpr is not None and text.strip():
                vanish = rpr.find(f"{_W}vanish")
                if vanish is not None and vanish.get(f"{_W}val", "true").lower() not in ("0", "false", "off"):
                    doc.note_hidden("DOCX hidden (vanish) text")
                color = rpr.find(f"{_W}color")
                if color is not None and (color.get(f"{_W}val") or "").upper() == "FFFFFF":
                    doc.note_hidden("DOCX white text")
                sz = rpr.find(f"{_W}sz")
                try:
                    if sz is not None and int(sz.get(f"{_W}val") or 99) < 4:
                        doc.note_hidden("DOCX text with a tiny font size")
                except ValueError:
                    pass
            parts.append(text)
        line = "".join(parts)
        if line.strip():
            out.append(line)
    return out


def parse_docx(data: bytes, deadline: Deadline) -> ParsedDocument:
    if not data.startswith(b"PK"):
        raise ParseError("not a DOCX file (not a zip archive)")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        raise ParseError("the DOCX archive is malformed") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > DOCX_MAX_ENTRIES:
            raise ParseError(f"the DOCX archive has more than {DOCX_MAX_ENTRIES} entries")
        total = sum(max(0, i.file_size) for i in infos)
        if total > DOCX_MAX_TOTAL_BYTES:
            raise ParseError("the DOCX archive expands to more than 50 MB (zip bomb protection)")
        for i in infos:
            if i.file_size > DOCX_RATIO_MIN_BYTES and i.file_size > DOCX_MAX_RATIO * max(1, i.compress_size):
                raise ParseError("a DOCX member is compressed more than 100:1 (zip bomb protection)")
        parts = sorted((i for i in infos if _DOCX_PARTS.match(i.filename)),
                       key=lambda i: (0 if i.filename == "word/document.xml" else 1, i.filename))
        if not parts or parts[0].filename != "word/document.xml":
            raise ParseError("the DOCX archive has no word/document.xml")
        doc = ParsedDocument(type="docx")
        sections: list[str] = []
        read = 0
        for info in parts:
            deadline.check()
            try:
                raw = _read_member(zf, info)
            except (zipfile.BadZipFile, OSError, RuntimeError, EOFError, ValueError):
                raise ParseError("the DOCX archive is malformed") from None
            read += len(raw)
            if read > DOCX_MAX_TOTAL_BYTES:
                raise ParseError("the DOCX archive expands to more than 50 MB (zip bomb protection)")
            if re.search(rb"<!DOCTYPE", raw[:4096], re.I) or b"<!ENTITY" in raw:
                raise ParseError("the DOCX contains a DOCTYPE / entity declaration (refused)")
            try:
                root = ET.fromstring(raw)
            except ET.ParseError:
                raise ParseError("the DOCX XML is malformed") from None
            paras = _docx_paragraphs(root, doc, deadline)
            if info.filename == "word/comments.xml" and paras:
                doc.note_hidden("DOCX comments (not shown in the document body)")
            if paras:
                sections.append("\n".join(paras))
        doc.pages = [(None, _check_text("\n\n".join(sections)))]
        return doc


# ------------------------------------------------------------------ entry point

def parse(filename: str, data: bytes, timeout_s: float = DEFAULT_TIMEOUT_S) -> ParsedDocument:
    """Parse ``data`` (type from the extension) within the limits, or raise ParseError."""
    kind = doc_type(filename)
    if kind is None:
        raise ParseError("unsupported file type (allowed: .txt .md .csv .html .pdf .docx)")
    if len(data) > MAX_FILE_BYTES:
        raise ParseError(f"the file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    deadline = Deadline(timeout_s)
    if kind in ("txt", "md"):
        return parse_text(data, kind, deadline)
    if kind == "csv":
        return parse_csv(data, deadline)
    if kind == "html":
        return parse_html(data, deadline)
    if kind == "pdf":
        return parse_pdf(data, deadline)
    return parse_docx(data, deadline)


# ------------------------------------------------------------------ chunking (D4)

def _split_points(text: str, start: int, end: int) -> int:
    """A good end for a window text[start:end]: paragraph, then sentence/line, then word boundary."""
    window = text[start:end]
    floor = len(window) // 2
    for sep in ("\n\n", ". ", "\n", "? ", "! ", "; ", " "):
        k = window.rfind(sep, floor)
        if k != -1:
            return start + k + len(sep)
    return end


def chunk_text(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    text = text.strip()
    if not text:
        return []
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        end = min(pos + size, n)
        if end < n:
            end = _split_points(text, pos, end)
        piece = text[pos:end].strip()
        if piece:
            out.append(piece)
        if end >= n:
            break
        nxt = max(end - overlap, pos + 1)
        sp = text.find(" ", nxt, end)
        pos = sp + 1 if sp != -1 else nxt
    return out


def chunk_document(doc: ParsedDocument) -> list[tuple[Optional[int], str]]:
    """(page, text) chunks in order; PDF pages are chunked separately so each chunk has one page."""
    out: list[tuple[Optional[int], str]] = []
    for page, text in doc.pages:
        for piece in chunk_text(text):
            out.append((page, piece))
            if len(out) > MAX_CHUNKS_PER_DOC:
                raise ParseError(f"the document gives more than {MAX_CHUNKS_PER_DOC:,} chunks")
    return out
