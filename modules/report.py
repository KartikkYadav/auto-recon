from collections import Counter
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    ListFlowable,
    ListItem,
)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_COLORS = {
    "critical": colors.HexColor("#7f1d1d"),
    "high": colors.HexColor("#dc2626"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#4b5563"),
}


def _styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontSize=22, leading=26, spaceAfter=18, textColor=colors.HexColor("#111827")))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=14, leading=16, spaceBefore=10, spaceAfter=8, textColor=colors.HexColor("#111827")))
    styles.add(ParagraphStyle(name="SubSection", parent=styles["Heading3"], fontSize=11, leading=14, spaceBefore=6, spaceAfter=4, textColor=colors.HexColor("#1f2937")))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["BodyText"], fontSize=9, leading=11))
    styles.add(ParagraphStyle(name="Muted", parent=styles["BodyText"], fontSize=9, leading=11, textColor=colors.HexColor("#4b5563")))
    return styles


def _esc(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\n", "<br/>")
    )


def _severity_badge(sev: str, styles):
    sev = (sev or "info").lower()
    color = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["info"])
    return Paragraph(f'<font color="{color.hexval()}" ><b>{sev.upper()}</b></font>', styles["BodySmall"])


def build_summary(results: list[dict]) -> dict:
    counts = Counter()
    total = 0
    for r in results:
        for f in r.get("findings", []):
            sev = (f.get("severity") or "info").lower()
            if sev not in SEVERITY_ORDER:
                sev = "info"
            counts[sev] += 1
            total += 1
    return {"total": total, "by_severity": {s: counts.get(s, 0) for s in SEVERITY_ORDER}}


def generate_pdf_report(target: str, results: list[dict], output_path: str | Path, meta: dict | None = None) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = _styles()
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=0.5 * inch,
        leftMargin=0.5 * inch,
        topMargin=0.5 * inch,
        bottomMargin=0.5 * inch,
        title=f"Recon Report - {target}",
    )

    story = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story.append(Paragraph("Automated Reconnaissance Report", styles["ReportTitle"]))
    story.append(Paragraph(f"<b>Target:</b> {_esc(target)}", styles["BodyText"]))
    story.append(Paragraph(f"<b>Generated:</b> {_esc(now)}", styles["BodyText"]))
    if meta:
        if meta.get("tools_requested"):
            story.append(Paragraph(f"<b>Tools requested:</b> {_esc(', '.join(meta['tools_requested']))}", styles["BodyText"]))
        if meta.get("tools_available"):
            avail = ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in meta["tools_available"].items())
            story.append(Paragraph(f"<b>Tool availability:</b> {_esc(avail)}", styles["BodySmall"]))
    story.append(Spacer(1, 0.15 * inch))

    summary = build_summary(results)
    story.append(Paragraph("Executive Summary", styles["Section"]))
    summary_data = [["Severity", "Count"]]
    for sev in SEVERITY_ORDER:
        summary_data.append([sev.upper(), str(summary["by_severity"].get(sev, 0))])
    summary_data.append(["TOTAL", str(summary["total"])])
    tbl = Table(summary_data, colWidths=[2.0 * inch, 1.0 * inch])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.white, colors.HexColor("#f9fafb")]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("ALIGN", (1, 1), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    # color severity cells
    for i, sev in enumerate(SEVERITY_ORDER, start=1):
        tbl.setStyle(TableStyle([
            ("TEXTCOLOR", (0, i), (0, i), SEVERITY_COLORS[sev]),
            ("FONTNAME", (0, i), (0, i), "Helvetica-Bold"),
        ]))
    story.append(tbl)
    story.append(Spacer(1, 0.15 * inch))

    story.append(Paragraph("Tool Execution Status", styles["Section"]))
    status_rows = [["Tool", "Target", "Status", "Duration (s)", "Findings"]]
    for r in results:
        status = "OK" if r.get("returncode", 1) == 0 else ("TIMEOUT" if r.get("timed_out") else f"ERR ({r.get('returncode')})")
        if r.get("skipped"):
            status = "SKIPPED"
        status_rows.append([
            r.get("tool", "?"),
            (r.get("target") or target)[:45],
            status,
            f"{r.get('duration_sec', 0):.1f}",
            str(len(r.get("findings", []))),
        ])
    st = Table(status_rows, colWidths=[1.0 * inch, 2.4 * inch, 0.9 * inch, 0.9 * inch, 0.7 * inch])
    st.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("PADDING", (0, 0), (-1, -1), 4),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(st)

    for r in results:
        tool = r.get("tool", "unknown").upper()
        story.append(Spacer(1, 0.15 * inch))
        story.append(Paragraph(f"{tool} Findings", styles["Section"]))
        story.append(Paragraph(f"<b>Command:</b> <font name='Courier' size='7'>{_esc(' '.join(r.get('cmd', []))[:500])}</font>", styles["BodySmall"]))
        if r.get("skipped"):
            story.append(Paragraph(f"<i>Skipped: {_esc(r.get('skip_reason', 'not available'))}</i>", styles["Muted"]))
            continue
        if r.get("stderr") and r.get("returncode", 0) != 0:
            err = (r.get("stderr") or "").strip()[:800]
            if err:
                story.append(Paragraph(f"<b>Tool note/error:</b> {_esc(err)}", styles["Muted"]))

        findings = r.get("findings", [])
        if not findings:
            story.append(Paragraph("No findings parsed from tool output.", styles["Muted"]))
            # include a small raw output snippet for context
            raw = (r.get("stdout") or "").strip()
            if raw:
                snippet = raw[:1500]
                story.append(Paragraph("<b>Output snippet:</b>", styles["BodySmall"]))
                story.append(Paragraph(f"<font name='Courier' size='6'>{_esc(snippet)}</font>", styles["BodySmall"]))
            continue

        # group by severity
        grouped = {s: [] for s in SEVERITY_ORDER}
        for f in findings:
            sev = (f.get("severity") or "info").lower()
            if sev not in grouped:
                sev = "info"
            grouped[sev].append(f)

        for sev in SEVERITY_ORDER:
            items = grouped[sev]
            if not items:
                continue
            story.append(Paragraph(f"{sev.upper()} ({len(items)})", styles["SubSection"]))
            for f in items:
                title = _esc(f.get("title", "Finding"))
                desc = _esc(f.get("description", ""))
                evidence = _esc(str(f.get("evidence", ""))[:800])
                block = [
                    Paragraph(f"<b>[{sev.upper()}]</b> {title}", styles["BodySmall"]),
                ]
                if desc and desc != title:
                    block.append(Paragraph(f"<b>Description:</b> {desc}", styles["BodySmall"]))
                if evidence:
                    block.append(Paragraph(f"<b>Evidence:</b> <font name='Courier' size='6'>{evidence}</font>", styles["BodySmall"]))
                extras = []
                if f.get("matched_at"):
                    extras.append(f"Matched at: {f['matched_at']}")
                if f.get("references"):
                    refs = f["references"]
                    if isinstance(refs, list):
                        extras.append("References: " + ", ".join(str(x) for x in refs[:3]))
                if extras:
                    block.append(Paragraph(_esc(" | ".join(extras)), styles["Muted"]))
                block.append(Spacer(1, 0.05 * inch))
                story.append(KeepTogether(block))

    story.append(Spacer(1, 0.2 * inch))
    story.append(Paragraph("<i>Generated by auto-recon. Validate findings manually before taking action.</i>", styles["Muted"]))
    doc.build(story)
    return output_path
