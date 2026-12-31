"""Build and encrypt a branded PDF report for a run.

The layout mirrors the Strix cloud pentest report (cover page, executive
severity grid, per-finding detail with colored severity badges) but is rendered
entirely locally with reportlab, so it ships without a browser or heavy system
deps and keeps the report on the user's machine.

The PDF carries FULL finding detail, including proof-of-concept scripts, so it
is encrypted end to end with AES-256. The password is generated locally with a
CSPRNG, shown only to the local browser, and never leaves the machine except in
the user's own hands. Strix cannot read the delivered report.
"""

from __future__ import annotations

import html
import re
import secrets
from datetime import datetime
from io import BytesIO
from typing import TYPE_CHECKING, Any

from markdown_it import MarkdownIt
from pypdf import PdfReader, PdfWriter
from pypdf.constants import UserAccessPermissions
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    Flowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from strix.core.paths import run_record_path
from strix.interface.viewer import catalog, engagements, settings
from strix.interface.viewer.transcript import (
    primary_target,
    read_run_summary,
    read_vulnerabilities,
    severity_counts,
)


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from markdown_it.token import Token


# Palette lifted from the cloud report theme (styles/base.ts, docx/theme.ts).
_INK = colors.HexColor("#000000")
_TEXT = colors.HexColor("#1a1a1a")
_MUTED = colors.HexColor("#666666")
_FAINT = colors.HexColor("#999999")
_BORDER = colors.HexColor("#e5e5e5")
_LIGHT_BG = colors.HexColor("#f7f7f7")

_SEVERITY_ORDER = ("critical", "high", "medium", "low")
_SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#2563eb"),
}

# Helvetica stands in for Geist: a clean sans with no font file to ship.
_SANS = "Helvetica"
_SANS_BOLD = "Helvetica-Bold"
_MONO = "Courier"

_PAGE_W, _PAGE_H = A4
_INLINE_MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).disable(
    ["autolink", "image", "link"]
)
_UNSAFE_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")


def _normalize_text(value: Any) -> str:
    """Normalize characters that ReportLab cannot safely serialize."""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_TEXT_RE.sub("\ufffd", text)


def _esc(value: Any) -> str:
    """Escape a value for reportlab's Paragraph markup."""
    return html.escape(_normalize_text(value)).replace("\n", "<br/>")


class _NumberedCanvas(pdfcanvas.Canvas):  # type: ignore[misc]  # reportlab base is untyped
    """Two-pass canvas that prints 'Page X of Y' on every page after the cover."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_states: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 - reportlab API
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_states)
        for index, state in enumerate(self._saved_states):
            self.__dict__.update(state)
            if index > 0:  # skip the cover page
                self._draw_footer(index + 1, total)
            super().showPage()
        super().save()

    def _draw_footer(self, page: int, total: int) -> None:
        self.setFont(_SANS, 8)
        self.setFillColor(_FAINT)
        self.drawCentredString(_PAGE_W / 2, 14 * mm, f"Page {page} of {total}")


class _LogoMark(Flowable):  # type: ignore[misc]  # reportlab base is untyped
    """The rounded-square Strix mark drawn inline (no raster asset to ship)."""

    def __init__(self, size: float = 30) -> None:
        super().__init__()
        self.size = size
        self.width = size
        self.height = size

    def draw(self) -> None:
        c = self.canv
        s = self.size
        c.setFillColor(_INK)
        c.roundRect(0, 0, s, s, s * 0.28, fill=1, stroke=0)
        c.setFillColor(colors.white)
        c.setFont(_SANS_BOLD, s * 0.56)
        c.drawCentredString(s / 2, s * 0.27, "S")


def _styles() -> dict[str, ParagraphStyle]:
    styles: dict[str, ParagraphStyle] = {}
    styles["wordmark"] = ParagraphStyle(
        "Wordmark", fontName=_SANS_BOLD, fontSize=17, leading=20, textColor=_INK
    )
    styles["badge_label"] = ParagraphStyle(
        "BadgeLabel", fontName=_SANS_BOLD, fontSize=9, leading=12, textColor=_MUTED
    )
    styles["cover_title"] = ParagraphStyle(
        "CoverTitle", fontName=_SANS_BOLD, fontSize=34, leading=38, textColor=_INK
    )
    styles["cover_org"] = ParagraphStyle(
        "CoverOrg", fontName=_SANS, fontSize=13, leading=18, textColor=_MUTED
    )
    styles["meta_label"] = ParagraphStyle(
        "MetaLabel", fontName=_SANS_BOLD, fontSize=8, leading=12, textColor=_MUTED
    )
    styles["meta_value"] = ParagraphStyle(
        "MetaValue", fontName=_SANS, fontSize=10.5, leading=14, textColor=_TEXT
    )
    styles["section"] = ParagraphStyle(
        "Section", fontName=_SANS_BOLD, fontSize=18, leading=22, textColor=_INK, spaceAfter=6
    )
    styles["finding"] = ParagraphStyle(
        "Finding", fontName=_SANS_BOLD, fontSize=13, leading=17, textColor=_INK, spaceBefore=6
    )
    styles["field_label"] = ParagraphStyle(
        "FieldLabel",
        fontName=_SANS_BOLD,
        fontSize=8.5,
        leading=12,
        textColor=_MUTED,
        spaceBefore=10,
        spaceAfter=2,
    )
    styles["body"] = ParagraphStyle(
        "Body", fontName=_SANS, fontSize=10, leading=15, textColor=_TEXT, spaceAfter=8
    )
    styles["md_heading"] = ParagraphStyle(
        "MdHeading",
        fontName=_SANS_BOLD,
        fontSize=11,
        leading=15,
        textColor=_INK,
        spaceBefore=10,
        spaceAfter=4,
    )
    styles["bullet"] = ParagraphStyle(
        "Bullet",
        fontName=_SANS,
        fontSize=10,
        leading=15,
        textColor=_TEXT,
        leftIndent=16,
        firstLineIndent=-11,
        spaceAfter=3,
    )
    styles["meta_inline"] = ParagraphStyle(
        "MetaInline", fontName=_SANS, fontSize=9, leading=13, textColor=_MUTED, spaceBefore=4
    )
    # spaceBefore/spaceAfter must exceed borderPadding: reportlab does not reserve
    # a bordered paragraph's top padding, so too small a gap lets the background
    # box bleed up over the field label above it.
    styles["code"] = ParagraphStyle(
        "Code",
        fontName=_MONO,
        fontSize=8,
        leading=11,
        textColor=_TEXT,
        backColor=_LIGHT_BG,
        borderColor=_BORDER,
        borderWidth=0.5,
        borderPadding=8,
        spaceBefore=12,
        spaceAfter=12,
    )
    styles["count"] = ParagraphStyle(
        "Count", fontName=_SANS_BOLD, fontSize=30, leading=32, alignment=TA_CENTER
    )
    styles["count_label"] = ParagraphStyle(
        "CountLabel",
        fontName=_SANS_BOLD,
        fontSize=8,
        leading=12,
        textColor=_MUTED,
        alignment=TA_CENTER,
        spaceBefore=4,
    )
    styles["badge"] = ParagraphStyle(
        "Badge",
        fontName=_SANS_BOLD,
        fontSize=9,
        leading=11,
        textColor=colors.white,
        alignment=TA_CENTER,
    )
    styles["confidential"] = ParagraphStyle(
        "Confidential",
        fontName=_SANS_BOLD,
        fontSize=9,
        leading=12,
        textColor=colors.white,
        alignment=TA_CENTER,
    )
    return styles


def _parse_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip().replace(" UTC", "Z").replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _fmt_time(raw: Any) -> str:
    parsed = _parse_time(raw)
    return parsed.strftime("%Y-%m-%d %H:%M UTC") if parsed else "n/a"


def _duration(start: Any, end: Any) -> str:
    start_dt = _parse_time(start)
    end_dt = _parse_time(end)
    if not start_dt or not end_dt:
        return "n/a"
    try:
        seconds = int((end_dt - start_dt).total_seconds())
    except (OverflowError, TypeError):
        return "n/a"
    if seconds < 0:
        return "n/a"
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _normalize_severity(value: Any) -> str:
    severity = str(value or "").lower().strip()
    if severity == "informational":
        return "info"
    return severity if severity in {*_SEVERITY_COLORS, "info"} else "low"


def _severity_badge(styles: dict[str, ParagraphStyle], severity: Any) -> Table:
    """A colored pill matching .severity-badge in the cloud report."""
    severity = _normalize_severity(severity)
    color = _SEVERITY_COLORS.get(severity, _MUTED)
    cell = Paragraph(_esc(severity.upper()), styles["badge"])
    table = Table([[cell]], colWidths=[len(severity) * 6.5 + 20])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), color),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    table.hAlign = "LEFT"
    return table


def _severity_grid(styles: dict[str, ParagraphStyle], counts: dict[str, int]) -> Table:
    """The four-card severity grid from the executive summary."""
    cells: list[list[Flowable]] = []
    for name in _SEVERITY_ORDER:
        color = _SEVERITY_COLORS[name]
        count_style = ParagraphStyle(f"Count{name}", parent=styles["count"], textColor=color)
        cells.append(
            [
                Paragraph(str(counts.get(name, 0)), count_style),
                Paragraph(name.upper(), styles["count_label"]),
            ]
        )
    col = (_PAGE_W - 40 * mm) / 4
    table = Table([cells], colWidths=[col] * 4)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 16),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
        ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
    ]
    for index, name in enumerate(_SEVERITY_ORDER):
        style.append(("LINEABOVE", (index, 0), (index, 0), 3, _SEVERITY_COLORS[name]))
    table.setStyle(TableStyle(style))
    return table


def _section(styles: dict[str, ParagraphStyle], title: str) -> Table:
    """Section title with the underline rule from h2.section-title."""
    table = Table([[Paragraph(_esc(title), styles["section"])]], colWidths=[_PAGE_W - 40 * mm])
    table.setStyle(
        TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -1), 1, _BORDER),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return table


def _brand_header(styles: dict[str, ParagraphStyle], branding: dict[str, Any] | None) -> Table:
    """The cover header: the operator's logo + brand name if set, else the Strix mark."""
    logo_file = (branding or {}).get("logo")
    brand_name = str((branding or {}).get("brandName") or "").strip() or "Strix"
    mark: Flowable
    if logo_file:
        try:
            mark = Image(logo_file, width=30, height=30, kind="proportional")
        except Exception:  # noqa: BLE001 - a bad image never breaks the report
            mark = _LogoMark(30)
    else:
        mark = _LogoMark(30)
    header = Table(
        [[mark, Paragraph(_esc(brand_name), styles["wordmark"])]],
        colWidths=[38, _PAGE_W - 40 * mm - 38],
    )
    header.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return header


def _prepared_by_flowables(
    styles: dict[str, ParagraphStyle], branding: dict[str, Any] | None
) -> list[Flowable]:
    """A 'Prepared by' line plus contact details, omitting whatever is unset."""
    if not branding:
        return []
    bits: list[str] = []
    prepared = str(branding.get("preparedBy") or "").strip()
    if prepared:
        bits.append(f"Prepared by {_esc(prepared)}")
    for field in ("contactEmail", "contactPhone"):
        value = str(branding.get(field) or "").strip()
        if value:
            bits.append(_esc(value))
    if not bits:
        return []
    return [Spacer(1, 10), Paragraph("&nbsp;&nbsp;·&nbsp;&nbsp;".join(bits), styles["meta_inline"])]


def _cover(
    styles: dict[str, ParagraphStyle],
    record: dict[str, Any],
    run_name: str,
    branding: dict[str, Any] | None = None,
) -> list[Flowable]:
    header = _brand_header(styles, branding)

    target = primary_target(record) or "Target"
    meta_rows = [
        ("TARGET", primary_target(record) or "unknown target"),
        ("RUN", run_name),
        ("SCAN MODE", str(record.get("scan_mode") or "n/a")),
        ("STATUS", str(record.get("status") or "n/a")),
        ("STARTED", _fmt_time(record.get("start_time"))),
        ("COMPLETED", _fmt_time(record.get("end_time"))),
        ("DURATION", _duration(record.get("start_time"), record.get("end_time"))),
    ]
    meta_table = Table(
        [
            [Paragraph(label, styles["meta_label"]), Paragraph(_esc(value), styles["meta_value"])]
            for label, value in meta_rows
        ],
        colWidths=[38 * mm, _PAGE_W - 40 * mm - 38 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, -2), 0.5, _BORDER),
            ]
        )
    )

    confidential = Table([[Paragraph("CONFIDENTIAL", styles["confidential"])]], colWidths=[120])
    confidential.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _INK),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    confidential.hAlign = "CENTER"

    return [
        header,
        Spacer(1, 150),
        Paragraph("PENETRATION TEST REPORT", styles["badge_label"]),
        Spacer(1, 20),
        Paragraph("Security Assessment", styles["cover_title"]),
        Paragraph(_esc(target), styles["cover_org"]),
        *_prepared_by_flowables(styles, branding),
        Spacer(1, 28),
        meta_table,
        Spacer(1, 90),
        confidential,
        PageBreak(),
    ]


def _inline_md(text: str) -> str:
    """Render a safe subset of inline Markdown as ReportLab markup."""
    tokens = _INLINE_MD.parseInline(_normalize_text(text))[0].children or []
    return "".join(_inline_token_markup(token) for token in tokens)


def _inline_token_markup(token: Token) -> str:
    fixed_markup = {
        "strong_open": "<b>",
        "strong_close": "</b>",
        "em_open": "<i>",
        "em_close": "</i>",
        "hardbreak": "<br/>",
        "softbreak": " ",
    }.get(token.type)
    if fixed_markup is not None:
        return fixed_markup
    if token.type == "code_inline":
        return f'<font face="{_MONO}" color="#b31d28">{html.escape(token.content)}</font>'
    # Unsupported token content remains escaped so parser extensions cannot
    # expose ReportLab tags.
    return html.escape(token.content)


def _markdown_paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    """Build a Markdown paragraph, falling back to escaped source text."""
    source = _normalize_text(text)
    try:
        return Paragraph(_inline_md(source), style)
    except ValueError:
        return Paragraph(_esc(source), style)


def _strip_leading_heading(md: str) -> str:
    """Drop a single leading markdown heading (each section adds its own title)."""
    lines = md.lstrip("\n").split("\n")
    if lines and re.match(r"^#{1,6}\s+", lines[0].strip()):
        return "\n".join(lines[1:]).lstrip("\n")
    return md


def _markdown_flowables(  # noqa: PLR0915 - cohesive block parser, splitting hurts clarity
    md: str, styles: dict[str, ParagraphStyle]
) -> list[Flowable]:
    """Render a markdown block (headings, lists, fenced code, prose) to flowables."""
    flow: list[Flowable] = []
    para: list[str] = []
    bullets: list[tuple[str, str]] = []

    def flush_para() -> None:
        if para:
            flow.append(_markdown_paragraph(" ".join(para), styles["body"]))
            para.clear()

    def flush_bullets() -> None:
        for marker, item in bullets:
            flow.append(_markdown_paragraph(f"{marker}\u00a0{item}", styles["bullet"]))
        bullets.clear()

    lines = md.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("```"):
            flush_para()
            flush_bullets()
            i += 1
            code: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1  # closing fence
            flow.append(Paragraph(_esc("\n".join(code)) or "&nbsp;", styles["code"]))
            continue
        if not stripped:
            flush_para()
            flush_bullets()
            i += 1
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_para()
            flush_bullets()
            flow.append(_markdown_paragraph(heading.group(2), styles["md_heading"]))
            i += 1
            continue
        ordered = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        unordered = re.match(r"^[-*+]\s+(.*)$", stripped)
        if ordered:
            flush_para()
            bullets.append((f"{ordered.group(1)}.", ordered.group(2)))
            i += 1
            continue
        if unordered:
            flush_para()
            bullets.append(("•", unordered.group(1)))
            i += 1
            continue
        flush_bullets()
        para.append(stripped)
        i += 1

    flush_para()
    flush_bullets()
    return flow


_FENCE_RE = re.compile(r"^```([^\n`]*)\n(.*?)\n?```$", re.DOTALL)


def _strip_code_fence(value: Any) -> Any:
    """Drop a wrapping markdown code fence so raw-code fields don't show the
    ``` ```lang ``` marker lines literally in the PDF."""
    if not isinstance(value, str):
        return value
    match = _FENCE_RE.match(value.strip())
    return match.group(2) if match else value


def _field_block(
    styles: dict[str, ParagraphStyle], label: str, value: Any, *, code: bool = False
) -> list[Flowable]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return []
    flow: list[Flowable] = [Paragraph(label.upper(), styles["field_label"])]
    if code:
        flow.append(Paragraph(_esc(value), styles["code"]))
    else:
        flow.extend(_markdown_flowables(str(value), styles))
    return flow


def _finding_flowables(
    styles: dict[str, ParagraphStyle], index: int, vuln: dict[str, Any]
) -> list[Flowable]:
    title = vuln.get("title") or "Untitled finding"
    severity = _normalize_severity(vuln.get("severity"))

    meta_bits = []
    if vuln.get("cvss") is not None:
        meta_bits.append(f"<b>CVSS</b> {_esc(vuln.get('cvss'))}")
    meta_bits.extend(
        f"<b>{key.title()}</b> {_esc(vuln.get(key))}"
        for key in ("target", "endpoint", "method")
        if vuln.get(key)
    )

    header: list[Flowable] = [
        Paragraph(f"{index}. {_esc(title)}", styles["finding"]),
        Spacer(1, 4),
        _severity_badge(styles, severity),
    ]
    if meta_bits:
        header.append(Paragraph("&nbsp;&nbsp;".join(meta_bits), styles["meta_inline"]))

    story: list[Flowable] = [KeepTogether(header)]
    story.extend(_field_block(styles, "Description", vuln.get("description")))
    story.extend(_field_block(styles, "Impact", vuln.get("impact")))
    story.extend(_field_block(styles, "Technical analysis", vuln.get("technical_analysis")))
    story.extend(_field_block(styles, "Proof of concept", vuln.get("poc_description")))
    poc_script = _strip_code_fence(vuln.get("poc_script_code"))
    story.extend(_field_block(styles, "PoC script", poc_script, code=True))
    story.extend(_field_block(styles, "Evidence", vuln.get("evidence"), code=True))

    remediation = vuln.get("remediation_steps")
    if isinstance(remediation, list):
        remediation = "\n".join(str(step) for step in remediation)
    story.extend(_field_block(styles, "Remediation", remediation))

    story.append(Spacer(1, 22))
    return story


def _overview_flowables(
    styles: dict[str, ParagraphStyle], record: dict[str, Any], total: int, counts: dict[str, int]
) -> list[Flowable]:
    story: list[Flowable] = [
        _section(styles, "Executive Summary"),
        Spacer(1, 16),
        _severity_grid(styles, counts),
        Spacer(1, 10),
        Paragraph(f"<b>{total}</b> total findings across this assessment.", styles["body"]),
    ]
    scan_results = record.get("scan_results")
    if not isinstance(scan_results, dict):
        return story
    summary = scan_results.get("executive_summary")
    if isinstance(summary, str) and summary.strip():
        story.append(Spacer(1, 16))
        story.extend(_markdown_flowables(_strip_leading_heading(summary), styles))
    for label, key in (
        ("Methodology", "methodology"),
        ("Technical Analysis", "technical_analysis"),
        ("Recommendations", "recommendations"),
    ):
        value = scan_results.get(key)
        if isinstance(value, str) and value.strip():
            story.append(Spacer(1, 20))
            story.append(_section(styles, label))
            story.append(Spacer(1, 12))
            story.extend(_markdown_flowables(_strip_leading_heading(value), styles))
    return story


# PDF metadata keys carrying the detached signature so a re-uploaded report can
# be checked without the operator re-typing the printed values.
_META_HASH = "/strix_report_hash"
_META_SIG = "/strix_report_sig"


def _load_branding(data_root: Path | None) -> dict[str, Any] | None:
    """Branding fields for the cover, with the logo path resolved if it exists."""
    if data_root is None:
        return None
    record = dict(settings.read_branding(data_root))
    logo = settings.logo_path(data_root)
    if logo.is_file():
        record["logo"] = str(logo)
    return record


def _verification_flowables(
    styles: dict[str, ParagraphStyle], digest: str, signature: str
) -> list[Flowable]:
    return [
        PageBreak(),
        _section(styles, "Verification"),
        Spacer(1, 12),
        Paragraph(
            "This report is digitally signed. Check it has not been altered by "
            "verifying the signature below against the issuer's published Ed25519 "
            "public key, or by re-uploading this PDF to the issuer's verify endpoint.",
            styles["body"],
        ),
        Paragraph("REPORT HASH (SHA-256)", styles["field_label"]),
        Paragraph(_esc(digest), styles["code"]),
        Paragraph("SIGNATURE (Ed25519, base64)", styles["field_label"]),
        Paragraph(_esc(signature), styles["code"]),
    ]


def _apply_owner_password(pdf_bytes: bytes, owner_password: str) -> bytes:
    """Lock editing/copying behind ``owner_password`` while leaving the PDF
    readable without any password (empty user password)."""
    reader = PdfReader(BytesIO(pdf_bytes))
    writer = PdfWriter()
    writer.append(reader)
    writer.encrypt(
        user_password="",
        owner_password=owner_password,
        algorithm="AES-256",
        permissions_flag=UserAccessPermissions.PRINT
        | UserAccessPermissions.PRINT_TO_REPRESENTATION,
    )
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def _embed_signature(pdf_bytes: bytes, digest: str, signature: str) -> bytes:
    reader = PdfReader(BytesIO(pdf_bytes))
    writer = PdfWriter()
    writer.append(reader)
    writer.add_metadata({_META_HASH: digest, _META_SIG: signature})
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def _render_story(title: str, author: str, make_story: Callable[[], list[Flowable]]) -> bytes:
    """Render a fresh story to PDF bytes. ``make_story`` must return a new list
    each call (ReportLab mutates flowables during a build)."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=title,
        author=author,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=22 * mm,
        bottomMargin=24 * mm,
    )
    doc.build(make_story(), canvasmaker=_NumberedCanvas)
    return buffer.getvalue()


def _sign_and_lock(
    data_root: Path, title: str, author: str, make_story: Callable[[], list[Flowable]]
) -> bytes:
    """Render, sign (printing the hash/sig on a verification page and embedding a
    detached signature), and lock editing when a protection password is set.

    The signed hash is the hash of the report *before* the verification page is
    added, so the value printed on that page, the value embedded in metadata, and
    the value the verify endpoint checks are all one and the same."""
    core = _render_story(title, author, make_story)
    digest, signature = settings.sign_bytes(data_root, core)
    styles = _styles()
    final = _render_story(
        title,
        author,
        lambda: [*make_story(), *_verification_flowables(styles, digest, signature)],
    )
    final = _embed_signature(final, digest, signature)
    password = settings.protection_password(data_root)
    if password:
        final = _apply_owner_password(final, password)
    return final


def report_signature(pdf_bytes: bytes) -> tuple[str | None, str | None]:
    """The embedded (hash, signature) of a finished report, or (None, None)."""
    try:
        meta = PdfReader(BytesIO(pdf_bytes)).metadata or {}
    except Exception:  # noqa: BLE001 - a malformed upload is simply unverifiable
        return None, None
    return meta.get(_META_HASH), meta.get(_META_SIG)


def verify_report_pdf(data_root: Path, pdf_bytes: bytes) -> bool:
    """True iff a finished report carries our valid signature over its embedded hash."""
    digest, signature = report_signature(pdf_bytes)
    if not digest or not signature:
        return False
    return settings.verify_signature(data_root, digest, signature)


def generate_report_pdf(run_dir: Path, data_root: Path | None = None) -> bytes:
    """Render a branded, full-detail PDF report for the run at ``run_dir``.

    When ``data_root`` is given the report is branded, signed, and (if a
    protection password is configured) locked against editing. Without it the
    raw unsigned PDF is returned (keeps the pure-render path simple to test)."""
    record = read_run_summary(run_dir)
    vulns = [v for v in read_vulnerabilities(run_dir) if isinstance(v, dict)]
    counts = severity_counts(vulns)
    run_name = str(record.get("run_name") or run_dir.name)
    branding = _load_branding(data_root)
    author = str((branding or {}).get("brandName") or "Strix")

    def make_story() -> list[Flowable]:
        styles = _styles()
        story: list[Flowable] = []
        story.extend(_cover(styles, record, run_name, branding))
        story.extend(_overview_flowables(styles, record, len(vulns), counts))
        story.append(PageBreak())
        story.append(_section(styles, "Findings"))
        story.append(Spacer(1, 16))
        if vulns:
            for index, vuln in enumerate(vulns, start=1):
                story.extend(_finding_flowables(styles, index, vuln))
        else:
            story.append(Paragraph("No findings were recorded for this run.", styles["body"]))
        return story

    if data_root is not None:
        return _sign_and_lock(data_root, "Strix Security Report", author, make_story)
    return _render_story("Strix Security Report", author, make_story)


_CHECKLIST_LABELS = {
    "not_checked": "Not checked",
    "pass": "Pass",
    "fail": "Fail",
    "n_a": "N/A",
}
_HARDENING_LABELS = {
    "not_started": "Not started",
    "in_progress": "In progress",
    "done": "Done",
    "client_declined": "Client declined",
}
_STATUS_COLORS = {
    "pass": colors.HexColor("#16a34a"),
    "done": colors.HexColor("#16a34a"),
    "fail": colors.HexColor("#dc2626"),
    "in_progress": colors.HexColor("#ca8a04"),
    "client_declined": _MUTED,
    "not_checked": _MUTED,
    "not_started": _MUTED,
    "n_a": _MUTED,
}


def _status_pill(styles: dict[str, ParagraphStyle], status: str, label: str) -> Table:
    color = _STATUS_COLORS.get(status, _MUTED)
    cell = Paragraph(_esc(label), styles["badge"])
    table = Table([[cell]], colWidths=[len(label) * 5.6 + 20])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), color),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    table.hAlign = "LEFT"
    return table


def _scan_label(scan: dict[str, Any]) -> str:
    """Human label for one scan in an engagement: its service, or an Ask's title."""
    key = str(scan.get("service_key") or "")
    if key == "ask":
        return f"Ask: {scan.get('title') or 'free-form test'}"
    svc = catalog.service(key)
    return svc.label if svc else (key or "Scan")


def _engagement_cover(
    styles: dict[str, ParagraphStyle],
    client_name: str,
    package_label: str,
    branding: dict[str, Any] | None = None,
    tests: list[str] | None = None,
) -> list[Flowable]:
    header = _brand_header(styles, branding)
    meta_rows = [
        ("CLIENT", client_name or "Client"),
        ("PACKAGE", package_label),
        ("DATE", datetime.now().astimezone().strftime("%Y-%m-%d")),
    ]
    if tests is not None:
        # Exactly which tests this report covers (all of them, or a selection).
        meta_rows.append(("TESTS INCLUDED", "\n".join(tests) if tests else "None"))
    meta_table = Table(
        [
            [
                Paragraph(label, styles["meta_label"]),
                Paragraph(_esc(value).replace("\n", "<br/>"), styles["meta_value"]),
            ]
            for label, value in meta_rows
        ],
        colWidths=[38 * mm, _PAGE_W - 40 * mm - 38 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, -2), 0.5, _BORDER),
            ]
        )
    )
    confidential = Table([[Paragraph("CONFIDENTIAL", styles["confidential"])]], colWidths=[120])
    confidential.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _INK),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    confidential.hAlign = "CENTER"
    # A long test list pushes the badge down; shrink the top spacing to keep the
    # cover on one page where possible.
    top = max(40, 150 - 14 * len(tests or []))
    return [
        header,
        Spacer(1, top),
        Paragraph("PENETRATION TEST REPORT", styles["badge_label"]),
        Spacer(1, 20),
        Paragraph(_esc(client_name or "Client"), styles["cover_title"]),
        Paragraph(_esc(package_label), styles["cover_org"]),
        *_prepared_by_flowables(styles, branding),
        Spacer(1, 28),
        meta_table,
        Spacer(1, 90),
        confidential,
        PageBreak(),
    ]


def _status_table(
    styles: dict[str, ParagraphStyle], header: tuple[str, ...], rows: list[list[Any]]
) -> Table:
    """A two/three-column table (label, status pill, optional note) with a header row."""
    head = [Paragraph(h.upper(), styles["field_label"]) for h in header]
    data = [head, *rows]
    widths = [
        _PAGE_W - 40 * mm - 34 * mm - (70 * mm if len(header) == 3 else 0),
        34 * mm,
    ]
    if len(header) == 3:
        widths.append(70 * mm)
    table = Table(data, colWidths=widths)
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, _BORDER),
                ("LINEBELOW", (0, 0), (-1, 0), 1, _BORDER),
            ]
        )
    )
    return table


def _resolve_engagement_run_dir(base_dir: Path, run_name: str) -> Path | None:
    # Only a direct child of the runs base holding a run record: the name comes
    # from the runner's status file and is not trusted as a path.
    if not isinstance(run_name, str) or run_name in ("", ".", ".."):
        return None
    base = base_dir.resolve()
    candidate = (base / run_name).resolve()
    if candidate.parent != base:
        return None
    return candidate if run_record_path(candidate).is_file() else None


def _engagement_scan_flowables(
    styles: dict[str, ParagraphStyle], scan_runs: list[dict[str, Any]], base_dir: Path
) -> tuple[list[Flowable], int, dict[str, int]]:
    """Per-scan sections plus aggregate totals across the given scans."""
    story: list[Flowable] = []
    totals = dict.fromkeys(_SEVERITY_ORDER, 0)
    grand_total = 0
    for scan in scan_runs:
        service_label = _scan_label(scan)
        target = scan.get("target_value") or ""
        title = service_label + (" (retest)" if scan.get("retest") else "")
        story.append(_section(styles, title))
        story.append(Spacer(1, 8))
        meta_bits = []
        if target:
            meta_bits.append(f"<b>Target</b> {_esc(target)}")
        if scan.get("state"):
            meta_bits.append(f"<b>Status</b> {_esc(scan.get('state'))}")
        if meta_bits:
            story.append(Paragraph("&nbsp;&nbsp;".join(meta_bits), styles["meta_inline"]))
        run_name = scan.get("run_name")
        run_dir = _resolve_engagement_run_dir(base_dir, run_name) if run_name else None
        if run_dir is None:
            story.append(Spacer(1, 6))
            story.append(
                Paragraph(
                    "This scan has not produced results yet."
                    if not run_name
                    else "The results for this scan are no longer on disk.",
                    styles["body"],
                )
            )
            story.append(Spacer(1, 16))
            continue
        vulns = [v for v in read_vulnerabilities(run_dir) if isinstance(v, dict)]
        counts = severity_counts(vulns)
        for name in _SEVERITY_ORDER:
            totals[name] += counts.get(name, 0)
        grand_total += len(vulns)
        story.append(Spacer(1, 10))
        if vulns:
            for index, vuln in enumerate(vulns, start=1):
                story.extend(_finding_flowables(styles, index, vuln))
        else:
            story.append(Paragraph("No findings were recorded for this scan.", styles["body"]))
        story.append(Spacer(1, 8))
    return story, grand_total, totals


def _engagement_checklist_flowables(
    styles: dict[str, ParagraphStyle], engagement: dict[str, Any]
) -> list[Flowable]:
    checklists = engagement.get("checklists") or {}
    if not isinstance(checklists, dict):
        return []
    story: list[Flowable] = []
    for service_key, items in checklists.items():
        if not isinstance(items, list) or not items:
            continue
        svc = catalog.service(str(service_key))
        story.append(PageBreak())
        story.append(_section(styles, (svc.label if svc else service_key) + " — checklist"))
        story.append(Spacer(1, 12))
        rows: list[list[Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "not_checked")
            rows.append(
                [
                    Paragraph(_esc(item.get("label") or ""), styles["body"]),
                    _status_pill(styles, status, _CHECKLIST_LABELS.get(status, status)),
                    Paragraph(_esc(item.get("note") or ""), styles["body"]),
                ]
            )
        if rows:
            story.append(_status_table(styles, ("Item", "Status", "Notes"), rows))
    return story


def _engagement_hardening_flowables(
    styles: dict[str, ParagraphStyle], engagement: dict[str, Any]
) -> list[Flowable]:
    items = engagement.get("hardeningItems") or []
    if not isinstance(items, list) or not items:
        return []
    story: list[Flowable] = [
        PageBreak(),
        _section(styles, "Website hardening — remediation tracker"),
        Spacer(1, 12),
    ]
    rows: list[list[Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "not_started")
        desc = str(item.get("description") or "")
        if item.get("findingId"):
            desc += f"\n(finding {item['findingId']})"
        note = str(item.get("note") or "")
        rows.append(
            [
                Paragraph(_esc(desc), styles["body"]),
                _status_pill(styles, status, _HARDENING_LABELS.get(status, status)),
                Paragraph(_esc(note), styles["body"]),
            ]
        )
    if rows:
        story.append(_status_table(styles, ("Fix", "Status", "Notes"), rows))
    return story


def _engagement_tool_run_flowables(
    styles: dict[str, ParagraphStyle],
    engagement: dict[str, Any],
    data_root: Path | None,
) -> list[Flowable]:
    """A section recording each single-tool run in the pentest (operator or agent).

    Reads the pentest's tool-run log so a manually-run tool and an agent-run tool
    appear the same way, each with the exact resolved argv for audit.
    """
    if data_root is None:
        return []
    runs = engagements.list_tool_runs(data_root, engagement.get("id", ""))
    if not runs:
        return []
    story: list[Flowable] = [
        PageBreak(),
        _section(styles, "Tool runs"),
        Spacer(1, 12),
    ]
    for run in runs:
        argv = " ".join(str(tok) for tok in run.get("argv", []))
        header = str(run.get("label") or run.get("tool") or "tool")
        if run.get("target"):
            header += f" — {run['target']}"
        story.append(Paragraph(_esc(header), styles["finding"]))
        meta = f"<b>Command</b> <font face='Courier'>{_esc(argv)}</font>"
        if run.get("exitCode") is not None:
            meta += f"&nbsp;&nbsp;<b>Exit</b> {run['exitCode']}"
        if run.get("timedOut"):
            meta += "&nbsp;&nbsp;<b>timed out</b>"
        story.append(Paragraph(meta, styles["meta_inline"]))
        output = str(run.get("output") or "").strip()
        if output:
            snippet = output[:4000] + ("\n…" if len(output) > 4000 else "")
            story.append(Spacer(1, 4))
            story.append(Preformatted(snippet, styles["code"]))
        story.append(Spacer(1, 12))
    return story


def generate_engagement_report_pdf(
    engagement: dict[str, Any],
    client: dict[str, Any],
    base_dir: Path,
    data_root: Path | None = None,
    *,
    scans: list[dict[str, Any]] | None = None,
    include_hardening: bool = True,
) -> bytes:
    """One combined client-facing PDF covering an engagement (pentest).

    Scan findings from every run (or only ``scans`` when a selection is given),
    the checklist results of any checklist services (whole-pentest reports
    only), the website-hardening tracker (unless ``include_hardening`` is
    false), and a retest section -- laid out in the same visual family as the
    single-run report. The cover lists exactly which tests are included. With
    ``data_root`` the report is branded, signed, and (if configured)
    password-locked.
    """
    all_scans = [s for s in engagement.get("scanRuns", []) if isinstance(s, dict)]
    selected = all_scans if scans is None else scans
    partial = scans is not None and len(selected) != len(all_scans)
    tests = [
        _scan_label(s)
        + (" (retest)" if s.get("retest") else "")
        + (f" — {s['target_value']}" if s.get("target_value") else "")
        for s in selected
    ]
    # Legacy engagements carry a package tier; today's are simply a pentest.
    legacy_pkg = catalog.package(str(engagement.get("package") or ""))
    package_label = legacy_pkg.label if legacy_pkg else "Penetration test"
    client_name = str(client.get("name") or "Client")
    branding = _load_branding(data_root)
    author = str((branding or {}).get("brandName") or "Strix")
    title = f"Strix Engagement Report — {client_name}"

    def make_story() -> list[Flowable]:
        styles = _styles()
        scan_story, total, counts = _engagement_scan_flowables(styles, selected, base_dir)
        story: list[Flowable] = []
        story.extend(_engagement_cover(styles, client_name, package_label, branding, tests))
        story.append(_section(styles, "Executive Summary"))
        story.append(Spacer(1, 16))
        story.append(_severity_grid(styles, counts))
        story.append(Spacer(1, 10))
        scan_count = len(selected)
        story.append(
            Paragraph(
                f"<b>{total}</b> findings across {scan_count} "
                f"scan{'s' if scan_count != 1 else ''} in "
                + (f"the {package_label} package" if legacy_pkg else "this penetration test")
                + f" for {_esc(client_name)}."
                + (" This report covers a selection of the tests." if partial else ""),
                styles["body"],
            )
        )
        retest_line = (
            "A retest has been run to confirm the fixes."
            if engagement.get("retestDone")
            else "No retest has been run yet."
        )
        story.append(Spacer(1, 6))
        story.append(Paragraph(f"<b>Retest:</b> {retest_line}", styles["body"]))
        story.append(PageBreak())
        story.append(_section(styles, "Findings"))
        story.append(Spacer(1, 16))
        if scan_story:
            story.extend(scan_story)
        else:
            story.append(
                Paragraph("No scans have been run for this engagement yet.", styles["body"])
            )
        if not partial:
            story.extend(_engagement_checklist_flowables(styles, engagement))
            story.extend(_engagement_tool_run_flowables(styles, engagement, data_root))
        if include_hardening:
            story.extend(_engagement_hardening_flowables(styles, engagement))
        return story

    if data_root is not None:
        return _sign_and_lock(data_root, title, author, make_story)
    return _render_story(title, author, make_story)


def generate_password() -> str:
    """Return a >=20 character URL-safe password from a CSPRNG."""
    return secrets.token_urlsafe(16)


def encrypt_pdf(pdf_bytes: bytes, password: str) -> bytes:
    """Encrypt a PDF with AES-256 using ``password`` as the user password."""
    reader = PdfReader(BytesIO(pdf_bytes))
    writer = PdfWriter()
    writer.append(reader)
    writer.encrypt(user_password=password, algorithm="AES-256")
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def build_encrypted_report(run_dir: Path) -> tuple[bytes, str, str]:
    """Build, encrypt, and name the report. Returns (pdf_bytes, password, filename)."""
    record = read_run_summary(run_dir)
    run_name = str(record.get("run_name") or run_dir.name)
    pdf_bytes = generate_report_pdf(run_dir)
    password = generate_password()
    encrypted = encrypt_pdf(pdf_bytes, password)
    filename = f"strix-report-{run_name}.pdf"
    return encrypted, password, filename


__all__ = [
    "build_encrypted_report",
    "encrypt_pdf",
    "generate_engagement_report_pdf",
    "generate_password",
    "generate_report_pdf",
    "report_signature",
    "verify_report_pdf",
]
