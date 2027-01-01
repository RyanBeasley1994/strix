"""Render a client contract to a branded PDF, for the Client to sign by hand.

The legal wording lives in an editable template (``contract_template.md`` next to
this module, or a copy in the data directory, which wins). The scope, schedule,
test accounts, AI providers and commercial sections are built from the contract
record and appended, so they are always accurate. The document is watermarked as a
draft that needs a solicitor's review. Credentials are never printed: test
accounts show their label and role only."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

from strix.interface.viewer import settings
from strix.interface.viewer.report_pdf import (
    _INK,
    _MUTED,
    _SANS,
    _SANS_BOLD,
    _esc,
    _markdown_flowables,
    _render_story,
    _styles,
)


if TYPE_CHECKING:
    from reportlab.platypus import Flowable

DATA_DELETION_DAYS = 30
TEMPLATE_NAME = "contract_template.md"
_DRAFT = colors.HexColor("#b42318")


def _template(data_root: Path | None) -> str:
    """The editable legal template: the data-directory copy if present, else the
    packaged default."""
    if data_root is not None:
        override = Path(data_root) / TEMPLATE_NAME
        if override.is_file():
            return override.read_text(encoding="utf-8")
    return (Path(__file__).parent / TEMPLATE_NAME).read_text(encoding="utf-8")


def _fill(template: str, contract: dict[str, Any]) -> str:
    client = contract.get("client") or {}
    business = contract.get("business") or {}
    values = {
        "business_name": business.get("name") or "[your business]",
        "business_address": business.get("address") or "[your address]",
        "business_contact": business.get("contact") or "",
        "client_legal_name": client.get("legalName") or "[client]",
        "client_company_number": client.get("companyNumber") or "[company number]",
        "client_address": client.get("address") or "[client address]",
        "data_deletion_days": str(DATA_DELETION_DAYS),
    }
    # Drop the HTML editor comment; it is guidance for whoever edits the file.
    if template.startswith("<!--"):
        template = template.split("-->", 1)[-1]
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", value)
    return template.strip()


def _date(ts: Any) -> str:
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or ts <= 0:
        return ""
    return datetime.fromtimestamp(int(ts), tz=UTC).strftime("%d %b %Y")


def _lines(label: str, items: Any) -> list[str]:
    items = [str(x).strip() for x in (items or []) if str(x).strip()]
    return [f"- **{label}:** {', '.join(items)}"] if items else []


def _data_markdown(contract: dict[str, Any]) -> str:
    in_scope = contract.get("inScope") or {}
    out = contract.get("outOfScope") or {}
    sched = contract.get("schedule") or {}
    commercials = contract.get("commercials") or {}
    emerg = contract.get("emergencyContacts") or {}
    parts: list[str] = ["## Scope (in scope)"]
    scope_lines = (
        _lines("Domains", in_scope.get("domains"))
        + _lines("URLs", in_scope.get("urls"))
        + _lines("IP ranges", in_scope.get("ipRanges"))
        + _lines("Applications", in_scope.get("apps"))
        + _lines("APIs", in_scope.get("apis"))
    )
    parts += scope_lines or ["- No in-scope systems listed yet."]

    parts.append("## Out of scope")
    parts += _lines("Excluded systems", out.get("systems")) or ["- None listed."]
    parts += _lines("Excluded actions", out.get("actions"))

    parts.append("## Dates and testing hours")
    window = f"{_date(sched.get('start'))} to {_date(sched.get('end'))}".strip(" to")
    if window.strip():
        parts.append(f"- **Dates:** {window}")
    if sched.get("hoursStart") and sched.get("hoursEnd"):
        tz = sched.get("timezone") or "UTC"
        parts.append(f"- **Testing hours:** {sched['hoursStart']} to {sched['hoursEnd']} ({tz})")
    if len(parts) and parts[-1] == "## Dates and testing hours":
        parts.append("- To be agreed.")

    if contract.get("testTypes"):
        parts.append("## Test types")
        parts += _lines("Requested", contract.get("testTypes"))

    third = contract.get("thirdParties") or []
    if third:
        parts.append("## Third-party hosting and services")
        for tp in third:
            need = "permission required" if tp.get("permissionNeeded") else "no permission required"
            got = ", obtained" if tp.get("permissionObtained") else ""
            name = tp.get("name") or tp.get("service") or "third party"
            parts.append(f"- **{name}**: {need}{got}")

    accounts = contract.get("testAccounts") or []
    if accounts:
        parts.append("## Test accounts supplied")
        parts.append(
            "- Credentials are supplied separately and securely; they are not printed here."
        )
        for acc in accounts:
            label = acc.get("label") or "account"
            role = f" ({acc['role']})" if acc.get("role") else ""
            parts.append(f"- {label}{role}")

    if contract.get("aiProviders"):
        parts.append("## AI providers processing client data")
        parts += _lines("Providers", contract.get("aiProviders"))

    parts.append("## Commercials")
    if commercials.get("price"):
        parts.append(f"- **Price:** {commercials['price']}")
    if commercials.get("paymentTerms"):
        parts.append(f"- **Payment terms:** {commercials['paymentTerms']}")
    parts += _lines("Deliverables", commercials.get("deliverables"))
    parts.append(f"- **Retest included:** {'yes' if commercials.get('retestIncluded') else 'no'}")

    for side, who in (("Client", emerg.get("client")), ("Tester", emerg.get("us"))):
        who = who or {}
        bits = [who.get("name"), who.get("role"), who.get("email"), who.get("phone")]
        bits = [str(b).strip() for b in bits if str(b or "").strip()]
        if bits:
            parts.append(f"## Emergency contact ({side})")
            parts.append("- " + ", ".join(bits))

    return "\n".join(parts)


def _signature_block(styles: dict[str, ParagraphStyle], contract: dict[str, Any]) -> Flowable:
    client = contract.get("client") or {}
    business = contract.get("business") or {}
    label = ParagraphStyle("sig_label", parent=styles["meta_label"], spaceAfter=2)
    value = ParagraphStyle("sig_value", parent=styles["meta_value"])

    def col(title: str, name: str, role: str) -> list[Flowable]:
        return [
            Paragraph(_esc(title), label),
            Paragraph(_esc(name or "________________________"), value),
            Paragraph(_esc(role), styles["meta_inline"]) if role else Spacer(1, 4),
            Spacer(1, 18),
            Paragraph("Signature", label),
            Paragraph("________________________", value),
            Spacer(1, 12),
            Paragraph("Date", label),
            Paragraph("________________________", value),
        ]

    table = Table(
        [[col("For the Client", client.get("signatoryName", ""), client.get("signatoryRole", "")),
          col("For the Tester", business.get("contact", ""), "")]],
        colWidths=[82 * mm, 82 * mm],
    )
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return table


def generate_contract_pdf(contract: dict[str, Any], data_root: Path | None = None) -> bytes:
    """The unsigned contract PDF for the Client to sign by hand. Watermarked draft."""
    styles = _styles()
    draft = ParagraphStyle(
        "draft_banner", fontName=_SANS_BOLD, fontSize=11, leading=15, textColor=colors.white,
        backColor=_DRAFT, borderPadding=6, spaceAfter=14, alignment=1,
    )
    title_style = ParagraphStyle(
        "contract_title", fontName=_SANS_BOLD, fontSize=24, leading=28, textColor=_INK, spaceAfter=4
    )
    sub = ParagraphStyle("contract_sub", fontName=_SANS, fontSize=10.5, leading=15, textColor=_MUTED)
    version = contract.get("version", 1)
    business_name = (contract.get("business") or {}).get("name") or "Tester"
    data_md = _data_markdown(contract)
    legal_md = _fill(_template(data_root), contract)

    def make_story() -> list[Flowable]:
        story: list[Flowable] = [
            Paragraph(
                "DRAFT — NOT FOR SIGNATURE UNTIL REVIEWED BY A SOLICITOR", draft
            ),
            Paragraph("Penetration Testing Agreement", title_style),
            Paragraph(
                _esc(f"Version {version}. Prepared {datetime.now(tz=UTC).strftime('%d %b %Y')}."),
                sub,
            ),
            Spacer(1, 12),
        ]
        story += _markdown_flowables(legal_md, styles)
        story.append(Spacer(1, 6))
        story += _markdown_flowables(data_md, styles)
        story.append(Spacer(1, 18))
        story.append(Paragraph("Signatures", styles["section"]))
        story.append(_signature_block(styles, contract))
        return story

    return _render_story("Penetration Testing Agreement", business_name, make_story)
