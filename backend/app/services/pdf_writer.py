"""Pure-Python US-Letter PDF 1.4 layout engine with wrapping, pagination, repeating headers, and FlateDecode compression."""

from __future__ import annotations

import io
import re
import zlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

PAGE_WIDTH = 612.0
PAGE_HEIGHT = 792.0
MARGIN_LEFT = 40.0
MARGIN_RIGHT = 40.0
MARGIN_TOP = 752.0
MARGIN_BOTTOM = 54.0
CONTENT_WIDTH = PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT  # 532 pt
MAX_PDF_PAYLOAD_BYTES = 1_500_000
MAX_PDF_PAGES = 45

FontKey = Literal["F1", "F2", "F3"]

_AVG_CHAR_WIDTH_RATIO: dict[str, float] = {
    "F1": 0.51,  # Helvetica
    "F2": 0.54,  # Helvetica-Bold
    "F3": 0.60,  # Courier (exact fixed pitch)
}

_WIDE_CHARS = frozenset("MWQG@#%&")
_NARROW_CHARS = frozenset("iljt.,:;!'|()[] ")


def pdf_escape(text: str) -> str:
    """Escape text safely for PDF literal strings in ASCII/WinAnsi Type1 fonts."""
    cleaned = (
        text.replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
        .replace("\u2014", "-")
        .replace("\u2013", "-")
        .replace("\u2022", "*")
        .replace("\u00b7", "|")
        .replace("\u2192", "->")
    )
    ascii_text = cleaned.encode("ascii", errors="replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def estimate_text_width(text: str, font_key: FontKey, font_size: float) -> float:
    """Estimate rendered point width conservatively to avoid right-margin clipping."""
    if not text:
        return 0.0
    base = _AVG_CHAR_WIDTH_RATIO.get(font_key, 0.55)
    if font_key == "F3":
        return len(text) * font_size * base
    width = 0.0
    for ch in text:
        if ch in _WIDE_CHARS:
            width += font_size * (base + 0.19)
        elif ch in _NARROW_CHARS:
            width += font_size * max(0.24, base - 0.22)
        elif ch.isupper():
            width += font_size * (base + 0.10)
        else:
            width += font_size * base
    return width


def max_chars_for_width(width_pt: float, font_key: FontKey, font_size: float) -> int:
    """Conservative character budget that fits inside ``width_pt``."""
    ratio = _AVG_CHAR_WIDTH_RATIO.get(font_key, 0.55)
    return max(4, int(width_pt / max(1.0, font_size * ratio)))


def wrap_text(
    text: str,
    *,
    width_pt: float,
    font_key: FontKey = "F1",
    font_size: float = 8.5,
    max_lines: int = 12,
) -> list[str]:
    """Word-wrap text to fit strictly within ``width_pt``, hard-breaking long unbroken tokens."""
    normalized = " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())
    if not normalized:
        return [""]

    limit = max(4, max_chars_for_width(width_pt, font_key, font_size))
    out: list[str] = []
    current = ""

    def _split_long_token(tok: str) -> list[str]:
        parts: list[str] = []
        start = 0
        while start < len(tok):
            parts.append(tok[start : start + limit])
            start += limit
        return parts

    for word in normalized.split(" "):
        candidate = f"{current} {word}" if current else word
        if (
            estimate_text_width(candidate, font_key, font_size) <= width_pt
            and len(candidate) <= limit + 6
        ):
            current = candidate
            continue
        if current:
            out.append(current)
            current = ""
            if len(out) >= max_lines:
                break
        if estimate_text_width(word, font_key, font_size) > width_pt or len(word) > limit + 4:
            chunks = _split_long_token(word)
            for chunk in chunks:
                if len(out) >= max_lines:
                    break
                if chunk is chunks[-1]:
                    current = chunk
                else:
                    out.append(chunk)
        else:
            current = word

    if current and len(out) < max_lines:
        out.append(current)

    if not out:
        return [normalized[:limit]]

    # Clamp final line gracefully if we hit max_lines with leftover content
    joined_len = sum(len(line) for line in out)
    if len(out) == max_lines and joined_len + max_lines < len(normalized) and len(out[-1]) > 3:
        out[-1] = out[-1][: max(1, limit - 3)].rstrip() + "..."
    return out


@dataclass(frozen=True)
class TableColumn:
    """Explicit point-width table column specification."""

    header: str
    width: float
    align: Literal["left", "right"] = "left"
    font_key: FontKey = "F3"
    max_lines: int = 3


@dataclass
class _PdfPageBuffer:
    ops: list[str] = field(default_factory=list)
    y: float = MARGIN_TOP


class PdfDocument:
    """Structured multi-page US-Letter PDF 1.4 document builder with FlateDecode compression."""

    def __init__(
        self,
        *,
        title: str,
        subtitle: str = "",
        footer_left: str = "Kavach Security Platform",
        max_bytes: int = MAX_PDF_PAYLOAD_BYTES,
        max_pages: int = MAX_PDF_PAGES,
        compress: bool = True,
    ) -> None:
        self._title = title
        self._subtitle = subtitle
        self._footer_left = footer_left
        self._max_bytes = max(16_384, int(max_bytes))
        self._max_pages = max(1, int(max_pages))
        self._compress = compress
        self._pages: list[_PdfPageBuffer] = [_PdfPageBuffer(y=MARGIN_TOP)]
        self.truncated = False
        self._omitted_lines = 0

    @property
    def page_count(self) -> int:
        return len(self._pages)

    def _current(self) -> _PdfPageBuffer:
        return self._pages[-1]

    def _start_new_page(self) -> bool:
        if len(self._pages) >= self._max_pages:
            self.truncated = True
            return False
        page = _PdfPageBuffer(y=MARGIN_TOP)
        # Compact running header on continuation pages (2..N)
        short_title = self._title[:76]
        page.ops.append(
            f"BT /F2 8 Tf 0.35 0.39 0.45 rg 1 0 0 1 {MARGIN_LEFT:.1f} {page.y:.1f} Tm ({pdf_escape(short_title)}) Tj ET"
        )
        page.ops.append(
            f"0.78 0.82 0.86 RG 0.5 w {MARGIN_LEFT:.1f} {page.y - 4:.1f} m {PAGE_WIDTH - MARGIN_RIGHT:.1f} {page.y - 4:.1f} l S"
        )
        page.y -= 18.0
        self._pages.append(page)
        return True

    def _ensure_space(self, height_pt: float) -> bool:
        if self._current().y - height_pt >= MARGIN_BOTTOM:
            return True
        return self._start_new_page()

    def _draw_text(
        self,
        *,
        x: float,
        y: float,
        text: str,
        font_key: FontKey,
        font_size: float,
        rgb: tuple[float, float, float] = (0.09, 0.12, 0.16),
    ) -> None:
        r, g, b = rgb
        self._current().ops.append(
            f"BT /{font_key} {font_size:.1f} Tf {r:.2f} {g:.2f} {b:.2f} rg "
            f"1 0 0 1 {x:.1f} {y:.1f} Tm ({pdf_escape(text)}) Tj ET"
        )

    def _draw_rect(
        self,
        *,
        x: float,
        y: float,
        w: float,
        h: float,
        fill_rgb: tuple[float, float, float] | None = None,
        stroke_rgb: tuple[float, float, float] | None = None,
        line_width: float = 0.5,
    ) -> None:
        parts: list[str] = [f"{line_width:.2f} w"]
        if fill_rgb is not None:
            parts.append(f"{fill_rgb[0]:.2f} {fill_rgb[1]:.2f} {fill_rgb[2]:.2f} rg")
        if stroke_rgb is not None:
            parts.append(f"{stroke_rgb[0]:.2f} {stroke_rgb[1]:.2f} {stroke_rgb[2]:.2f} RG")
        op = (
            "B"
            if (fill_rgb is not None and stroke_rgb is not None)
            else ("f" if fill_rgb is not None else "S")
        )
        parts.append(f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re {op}")
        self._current().ops.append(" ".join(parts))

    def _draw_rule(
        self, *, y: float, rgb: tuple[float, float, float] = (0.78, 0.82, 0.86), width: float = 0.6
    ) -> None:
        self._current().ops.append(
            f"{rgb[0]:.2f} {rgb[1]:.2f} {rgb[2]:.2f} RG {width:.2f} w "
            f"{MARGIN_LEFT:.1f} {y:.1f} m {PAGE_WIDTH - MARGIN_RIGHT:.1f} {y:.1f} l S"
        )

    def add_title_block(self, metadata_lines: Sequence[str]) -> None:
        """Render the opening report title header block with wrapped metadata lines."""
        title_lines = wrap_text(
            self._title, width_pt=CONTENT_WIDTH - 16, font_key="F2", font_size=14, max_lines=2
        )
        meta_wrapped: list[str] = []
        for raw in metadata_lines:
            meta_wrapped.extend(
                wrap_text(
                    raw, width_pt=CONTENT_WIDTH - 16, font_key="F1", font_size=8.5, max_lines=2
                )
            )
        block_h = (
            16 + len(title_lines) * 18 + (12 if self._subtitle else 0) + len(meta_wrapped) * 11
        )
        self._ensure_space(block_h + 6)
        top_y = self._current().y
        self._draw_rect(
            x=MARGIN_LEFT,
            y=top_y - block_h,
            w=CONTENT_WIDTH,
            h=block_h,
            fill_rgb=(0.95, 0.96, 0.98),
            stroke_rgb=(0.78, 0.82, 0.86),
            line_width=0.8,
        )
        cur_y = top_y - 16
        for tl in title_lines:
            self._draw_text(
                x=MARGIN_LEFT + 8,
                y=cur_y,
                text=tl,
                font_key="F2",
                font_size=14,
                rgb=(0.06, 0.09, 0.16),
            )
            cur_y -= 17
        if self._subtitle:
            self._draw_text(
                x=MARGIN_LEFT + 8,
                y=cur_y,
                text=self._subtitle,
                font_key="F1",
                font_size=8.5,
                rgb=(0.28, 0.33, 0.41),
            )
            cur_y -= 12
        for ml in meta_wrapped:
            self._draw_text(
                x=MARGIN_LEFT + 8,
                y=cur_y,
                text=ml,
                font_key="F1",
                font_size=8.2,
                rgb=(0.20, 0.25, 0.33),
            )
            cur_y -= 11
        self._current().y = top_y - block_h - 10

    def add_spacer(self, pt: float = 8.0) -> None:
        self._current().y -= max(0.0, pt)

    def add_section_heading(self, heading: str, *, min_body_height: float = 34.0) -> None:
        """Render a section heading while preventing orphan headings stranded at page bottoms."""
        if not self._ensure_space(18.0 + min_body_height):
            self._omitted_lines += 1
            return
        y = self._current().y
        self._draw_text(
            x=MARGIN_LEFT, y=y, text=heading, font_key="F2", font_size=10.5, rgb=(0.06, 0.09, 0.16)
        )
        self._draw_rule(y=y - 3.5, rgb=(0.20, 0.25, 0.33), width=0.8)
        self._current().y = y - 16.0

    def add_subheading(self, heading: str, *, min_body_height: float = 28.0) -> None:
        """Render a wrapped subheading (e.g., per-asset header) with orphan protection."""
        lines = wrap_text(
            heading, width_pt=CONTENT_WIDTH, font_key="F2", font_size=9.5, max_lines=2
        )
        needed = len(lines) * 13.0 + min_body_height
        if not self._ensure_space(needed):
            self._omitted_lines += 1
            return
        for line in lines:
            self._draw_text(
                x=MARGIN_LEFT,
                y=self._current().y,
                text=line,
                font_key="F2",
                font_size=9.5,
                rgb=(0.10, 0.14, 0.21),
            )
            self._current().y -= 12.5
        self._current().y -= 1.5

    def add_paragraph(
        self,
        text: str,
        *,
        font_key: FontKey = "F1",
        font_size: float = 8.5,
        indent: float = 0.0,
        rgb: tuple[float, float, float] = (0.14, 0.18, 0.24),
        max_lines: int = 8,
    ) -> None:
        """Draw word-wrapped body text strictly bounded inside page margins."""
        usable = max(80.0, CONTENT_WIDTH - indent)
        step = font_size + 3.2
        for line in wrap_text(
            text, width_pt=usable, font_key=font_key, font_size=font_size, max_lines=max_lines
        ):
            if not self._ensure_space(step):
                self._omitted_lines += 1
                return
            self._draw_text(
                x=MARGIN_LEFT + indent,
                y=self._current().y,
                text=line,
                font_key=font_key,
                font_size=font_size,
                rgb=rgb,
            )
            self._current().y -= step

    def add_banner(self, text: str, *, tone: Literal["warning", "info"] = "warning") -> None:
        """Draw a highlighted notice banner (e.g., staging test safety notice)."""
        lines = wrap_text(
            text, width_pt=CONTENT_WIDTH - 14, font_key="F2", font_size=8.0, max_lines=4
        )
        h = len(lines) * 11.0 + 10.0
        if not self._ensure_space(h + 4):
            self._omitted_lines += 1
            return
        fill = (1.0, 0.96, 0.88) if tone == "warning" else (0.93, 0.96, 1.0)
        stroke = (0.85, 0.65, 0.13) if tone == "warning" else (0.37, 0.56, 0.85)
        fg = (0.45, 0.25, 0.05) if tone == "warning" else (0.10, 0.22, 0.45)
        top_y = self._current().y
        self._draw_rect(
            x=MARGIN_LEFT,
            y=top_y - h,
            w=CONTENT_WIDTH,
            h=h,
            fill_rgb=fill,
            stroke_rgb=stroke,
            line_width=0.7,
        )
        cur_y = top_y - 11.0
        for line in lines:
            self._draw_text(
                x=MARGIN_LEFT + 7, y=cur_y, text=line, font_key="F2", font_size=8.0, rgb=fg
            )
            cur_y -= 11.0
        self._current().y = top_y - h - 7.0

    def add_table(
        self,
        *,
        columns: Sequence[TableColumn],
        rows: Sequence[Sequence[object]],
        font_size: float = 7.4,
        empty_message: str = "No records.",
        repeat_header: bool = True,
    ) -> None:
        """Render a bounded multi-page table with cell wrapping and repeating column headers."""
        if not rows:
            self.add_paragraph(empty_message, font_size=8.2, indent=6.0, rgb=(0.40, 0.45, 0.52))
            return

        total_w = sum(c.width for c in columns)
        scale = (CONTENT_WIDTH / total_w) if total_w > CONTENT_WIDTH else 1.0
        scaled_cols = [
            TableColumn(
                header=c.header,
                width=c.width * scale,
                align=c.align,
                font_key=c.font_key,
                max_lines=c.max_lines,
            )
            for c in columns
        ]
        pad_x = 3.0
        line_h = font_size + 2.6
        header_h = 15.0

        def _draw_header() -> bool:
            if not self._ensure_space(header_h + line_h + 4.0):
                return False
            top = self._current().y
            self._draw_rect(
                x=MARGIN_LEFT,
                y=top - header_h,
                w=CONTENT_WIDTH,
                h=header_h,
                fill_rgb=(0.91, 0.93, 0.96),
                stroke_rgb=(0.74, 0.78, 0.84),
                line_width=0.5,
            )
            x = MARGIN_LEFT
            for col in scaled_cols:
                hdr_txt = wrap_text(
                    col.header,
                    width_pt=max(12.0, col.width - 2 * pad_x),
                    font_key="F2",
                    font_size=7.4,
                    max_lines=1,
                )[0]
                self._draw_text(
                    x=x + pad_x,
                    y=top - 10.5,
                    text=hdr_txt,
                    font_key="F2",
                    font_size=7.4,
                    rgb=(0.10, 0.14, 0.21),
                )
                x += col.width
            self._current().y = top - header_h
            return True

        if not _draw_header():
            self._omitted_lines += len(rows)
            return

        for idx, row in enumerate(rows):
            wrapped_cells: list[list[str]] = []
            max_lines_in_row = 1
            for col_idx, col in enumerate(scaled_cols):
                val = row[col_idx] if col_idx < len(row) else ""
                lines = wrap_text(
                    str("" if val is None else val),
                    width_pt=max(12.0, col.width - 2 * pad_x),
                    font_key=col.font_key,
                    font_size=font_size,
                    max_lines=col.max_lines,
                )
                wrapped_cells.append(lines)
                if len(lines) > max_lines_in_row:
                    max_lines_in_row = len(lines)

            row_h = max(12.5, max_lines_in_row * line_h + 4.0)
            if self._current().y - row_h < MARGIN_BOTTOM:
                if not self._start_new_page():
                    self._omitted_lines += len(rows) - idx
                    return
                if repeat_header and not _draw_header():
                    self._omitted_lines += len(rows) - idx
                    return

            top = self._current().y
            if idx % 2 == 1:
                self._draw_rect(
                    x=MARGIN_LEFT,
                    y=top - row_h,
                    w=CONTENT_WIDTH,
                    h=row_h,
                    fill_rgb=(0.98, 0.985, 0.995),
                    stroke_rgb=None,
                )
            self._draw_rule(y=top - row_h, rgb=(0.86, 0.89, 0.92), width=0.35)

            x = MARGIN_LEFT
            for col, cell_lines in zip(scaled_cols, wrapped_cells, strict=True):
                cy = top - (font_size + 2.5)
                for cl in cell_lines:
                    tx = x + pad_x
                    if col.align == "right":
                        tw = estimate_text_width(cl, col.font_key, font_size)
                        tx = max(x + pad_x, x + col.width - pad_x - tw)
                    self._draw_text(
                        x=tx,
                        y=cy,
                        text=cl,
                        font_key=col.font_key,
                        font_size=font_size,
                        rgb=(0.12, 0.16, 0.22),
                    )
                    cy -= line_h
                x += col.width
            self._current().y = top - row_h

        self._current().y -= 6.0

    def _serialize_pages(
        self, pages: Sequence[_PdfPageBuffer], *, footer_note: str | None = None
    ) -> bytes:
        total_pages = len(pages)
        objects: list[bytes] = []
        page_obj_ids: list[int] = []
        next_id = 6
        page_pairs: list[tuple[int, int, bytes]] = []

        for page_num, page in enumerate(pages, start=1):
            ops = list(page.ops)
            # Footer rule & labels
            ops.append(
                f"0.78 0.82 0.86 RG 0.5 w {MARGIN_LEFT:.1f} 38.0 m {PAGE_WIDTH - MARGIN_RIGHT:.1f} 38.0 l S"
            )
            left_text = self._footer_left[:70]
            if footer_note and page_num == total_pages:
                left_text = f"{left_text} | {footer_note}"[:92]
            ops.append(
                f"BT /F1 7.5 Tf 0.40 0.45 0.52 rg 1 0 0 1 {MARGIN_LEFT:.1f} 27.0 Tm ({pdf_escape(left_text)}) Tj ET"
            )
            page_label = f"Page {page_num} of {total_pages}"
            label_x = PAGE_WIDTH - MARGIN_RIGHT - estimate_text_width(page_label, "F1", 7.5)
            ops.append(
                f"BT /F1 7.5 Tf 0.40 0.45 0.52 rg 1 0 0 1 {label_x:.1f} 27.0 Tm ({pdf_escape(page_label)}) Tj ET"
            )

            raw_stream = "\n".join(ops).encode("ascii", errors="replace")
            pid = next_id
            cid = next_id + 1
            next_id += 2
            page_obj_ids.append(pid)
            page_pairs.append((pid, cid, raw_stream))

        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
        objects.append(
            f"2 0 obj\n<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>\nendobj\n".encode(
                "ascii"
            )
        )
        objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
        objects.append(
            b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
        )
        objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

        for pid, cid, raw_stream in page_pairs:
            if self._compress:
                stream_bytes = zlib.compress(raw_stream, level=9)
                hdr = f"<< /Length {len(stream_bytes)} /Filter /FlateDecode >>"
            else:
                stream_bytes = raw_stream
                hdr = f"<< /Length {len(stream_bytes)} >>"
            objects.append(
                (
                    f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {cid} 0 R >>\nendobj\n"
                ).encode("ascii")
            )
            objects.append(
                f"{cid} 0 obj\n{hdr}\nstream\n".encode("ascii")
                + stream_bytes
                + b"\nendstream\nendobj\n"
            )

        buf = io.BytesIO()
        buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj in objects:
            offsets.append(buf.tell())
            buf.write(obj)
        xref_pos = buf.tell()
        total = len(objects) + 1
        buf.write(f"xref\n0 {total}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
        buf.write(
            f"trailer\n<< /Size {total} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
                "ascii"
            )
        )
        return buf.getvalue()

    def render(self) -> bytes:
        """Finalize and return valid PDF 1.4 bytes strictly bounded under ``max_bytes``."""
        note = (
            f"Truncated ({self._omitted_lines} item(s) omitted for serverless PDF limit)"
            if self.truncated or self._omitted_lines > 0
            else None
        )
        pages = list(self._pages)
        raw = self._serialize_pages(pages, footer_note=note)
        while len(raw) > self._max_bytes and len(pages) > 1:
            pages.pop()
            self.truncated = True
            note = "Truncated to stay within serverless PDF size limit"
            raw = self._serialize_pages(pages, footer_note=note)
        return raw


_STREAM_RE = re.compile(rb"<<\s*(.*?)\s*>>\s*stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_TJ_LITERAL_RE = re.compile(rb"\(((?:\\.|[^\\()])*)\)\s*Tj")


def _pdf_unescape(raw: bytes) -> str:
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == 0x5C and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in (0x28, 0x29, 0x5C):
                out.append(nxt)
                i += 2
                continue
        out.append(b)
        i += 1
    return out.decode("ascii", errors="replace")


def extract_pdf_pages_text(pdf_bytes: bytes) -> list[str]:
    """Pure-Python text extractor for Kavach-generated PDF 1.4 files (supports FlateDecode)."""
    pages: list[str] = []
    for match in _STREAM_RE.finditer(pdf_bytes):
        header, body = match.group(1), match.group(2)
        data = zlib.decompress(body) if b"/FlateDecode" in header else body
        tokens = [_pdf_unescape(m.group(1)) for m in _TJ_LITERAL_RE.finditer(data)]
        if tokens:
            pages.append("\n".join(tokens))
    return pages
