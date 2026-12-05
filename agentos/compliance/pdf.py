"""Deterministic pure-Python PDF 1.4 writer for local compliance reports.

Zero external dependencies: renders wrapped text blocks, section headers, and tables
using built-in Type1 Helvetica / Helvetica-Bold / Courier fonts. Output is strictly
deterministic for identical inputs.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from typing import List


PAGE_WIDTH = 612   # US Letter width in points
PAGE_HEIGHT = 792  # US Letter height in points
MARGIN_X = 48
MARGIN_TOP = 52
MARGIN_BOTTOM = 48
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN_X


@dataclass(frozen=True)
class PdfLine:
    text: str
    font: str = "F1"   # F1=Helvetica, F2=Helvetica-Bold, F3=Courier
    size: int = 9
    leading: int = 13
    indent: int = 0


def _sanitize_latin1(text: str) -> str:
    """Normalize common Unicode punctuation to WinAnsi/Latin-1 and escape PDF string chars."""
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2192": "->",
        "\u2026": "...",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    out_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 32 <= code <= 126:
            if ch in ("\\", "(", ")"):
                out_chars.append("\\" + ch)
            else:
                out_chars.append(ch)
        elif 160 <= code <= 255:
            out_chars.append(ch)
        else:
            out_chars.append("?")
    return "".join(out_chars)


class PdfBuilder:
    """Collects styled lines and paginates them into a deterministic PDF 1.4 byte stream."""

    def __init__(self, title: str = "AgentOS Compliance Evidence Report") -> None:
        self.title = title
        self.lines: List[PdfLine] = []

    def add_heading(self, text: str, level: int = 1) -> None:
        if self.lines:
            self.lines.append(PdfLine("", size=6, leading=8))
        if level == 1:
            self.lines.append(PdfLine(text, font="F2", size=14, leading=19))
        elif level == 2:
            self.lines.append(PdfLine(text, font="F2", size=11, leading=16))
        else:
            self.lines.append(PdfLine(text, font="F2", size=10, leading=14))

    def add_paragraph(self, text: str, *, font: str = "F1", size: int = 9, indent: int = 0) -> None:
        max_chars = max(30, int((CONTENT_WIDTH - indent) / (size * 0.52)))
        for raw_line in (text or "").splitlines() or [""]:
            wrapped = textwrap.wrap(raw_line, width=max_chars) or [""]
            for w in wrapped:
                self.lines.append(PdfLine(w, font=font, size=size, leading=size + 4, indent=indent))

    def add_bullet(self, text: str, *, font: str = "F1", size: int = 9) -> None:
        max_chars = max(30, int((CONTENT_WIDTH - 14) / (size * 0.52)))
        wrapped = textwrap.wrap(text or "", width=max_chars) or [""]
        for idx, w in enumerate(wrapped):
            prefix = "* " if idx == 0 else "  "
            self.lines.append(PdfLine(prefix + w, font=font, size=size, leading=size + 4, indent=8))

    def add_spacer(self, pts: int = 6) -> None:
        self.lines.append(PdfLine("", size=6, leading=pts))

    def build(self) -> bytes:
        pages: List[List[tuple[PdfLine, int]]] = []
        cur_page: List[tuple[PdfLine, int]] = []
        y = PAGE_HEIGHT - MARGIN_TOP

        for line in self.lines:
            if y - line.leading < MARGIN_BOTTOM and cur_page:
                pages.append(cur_page)
                cur_page = []
                y = PAGE_HEIGHT - MARGIN_TOP
            cur_page.append((line, y))
            y -= line.leading
        if cur_page or not pages:
            pages.append(cur_page)

        total_pages = len(pages)

        # Objects:
        # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        # Then per page i: page_obj (6 + 2*i), content_obj (7 + 2*i)
        objects: List[bytes] = []

        def _add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        page_ids: List[int] = []
        first_page_obj = 6
        for i in range(total_pages):
            page_ids.append(first_page_obj + 2 * i)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
        _add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
        _add_obj(f"<< /Type /Pages /Kids [ {kids_str} ] /Count {total_pages} >>".encode("ascii"))
        _add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        _add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        _add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        for idx, page_lines in enumerate(pages, start=1):
            stream_cmds: List[str] = ["BT"]
            for line, ly in page_lines:
                if not line.text:
                    continue
                x = MARGIN_X + line.indent
                safe = _sanitize_latin1(line.text)
                stream_cmds.append(f"/{line.font} {line.size} Tf 1 0 0 1 {x} {ly} Tm ({safe}) Tj")
            # Footer
            footer = _sanitize_latin1(
                f"{self.title} -- Page {idx} of {total_pages} (Evidence only, not a certification)"
            )
            stream_cmds.append(f"/F1 8 Tf 1 0 0 1 {MARGIN_X} 26 Tm ({footer}) Tj")
            stream_cmds.append("ET")
            stream_bytes = ("\n".join(stream_cmds) + "\n").encode("latin-1", errors="replace")

            page_obj_id = len(objects) + 1
            content_obj_id = page_obj_id + 1
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_obj_id} 0 R >>"
            ).encode("ascii")
            _add_obj(page_dict)
            content_obj = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"endstream"
            )
            _add_obj(content_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = [0]
        for obj_id, obj_body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(obj_body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)
