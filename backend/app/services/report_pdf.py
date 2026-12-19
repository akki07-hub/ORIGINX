"""Forensic PDF report built only from stored investigation data. Missing data is stated, never filled in."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Polygon, PolyLine, String
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

NAVY, CYAN, GREY = colors.HexColor("#0B1220"), colors.HexColor("#06B6D4"), colors.HexColor("#64748B")
RISK = {"Safe": "#16A34A", "Low": "#65A30D", "Medium": "#D97706", "High": "#EA580C", "Critical": "#DC2626"}
ss = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=ss["Heading2"], textColor=NAVY, spaceBefore=10, spaceAfter=4, fontSize=13)
BODY = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
SMALL = ParagraphStyle("s", parent=BODY, fontSize=8, leading=10, textColor=GREY)
CELL = ParagraphStyle("c", parent=BODY, fontSize=8, leading=10)


def P(text, style=BODY):
    return Paragraph(escape(str(text if text not in (None, "") else "—")), style)


def logo() -> Drawing:
    """The ORIGINX mark (frontend/public/logo-mark.svg) redrawn in ReportLab shapes, with the wordmark."""
    edge, body, letter, orange = colors.HexColor("#2f9fe6"), colors.HexColor("#163f63"), colors.HexColor("#0f2c47"), colors.HexColor("#ff8a1f")
    s, h = 0.6, 38  # 64-unit SVG grid scaled to ~38 pt; SVG y runs down, PDF y runs up

    def pt(x, y):
        return x * s, h - y * s

    def poly(points, **kw):
        return Polygon([c for p in points for c in pt(*p)], **kw)

    d = Drawing(220, h)
    d.add(PolyLine([c for p in ((8, 27), (20, 18), (44, 18), (56, 27)) for c in pt(*p)], strokeColor=edge, strokeWidth=1.6))
    d.add(poly([(17, 7), (47, 7), (47, 37), (17, 37)], fillColor=letter, strokeColor=edge, strokeWidth=1.6))
    d.add(Line(*pt(32, 29), *pt(45, 15), strokeColor=colors.HexColor("#9ef3ff"), strokeWidth=1.2))
    d.add(Line(*pt(29.3, 23.3), *pt(34.7, 28.7), strokeColor=orange, strokeWidth=1.8, strokeLineCap=1))
    d.add(Line(*pt(34.7, 23.3), *pt(29.3, 28.7), strokeColor=orange, strokeWidth=1.8, strokeLineCap=1))
    d.add(poly([(8, 27), (32, 44), (56, 27), (56, 57), (8, 57)], fillColor=body, strokeColor=edge, strokeWidth=1.6))
    d.add(Line(*pt(10.5, 55), *pt(27.5, 41.5), strokeColor=edge, strokeWidth=1.3))
    d.add(Line(*pt(53.5, 55), *pt(36.5, 41.5), strokeColor=edge, strokeWidth=1.3))
    x0 = 46
    d.add(String(x0, 17, "ORIGIN", fontName="Helvetica-Bold", fontSize=18, fillColor=NAVY))
    d.add(String(x0 + stringWidth("ORIGIN", "Helvetica-Bold", 18), 17, "X", fontName="Helvetica-Bold", fontSize=18, fillColor=CYAN))
    d.add(String(x0, 5, "Trace the Origin. Expose the Threat.", fontName="Helvetica", fontSize=7, fillColor=GREY))
    return d


def table(rows, widths, header=True):
    data = [[c if not isinstance(c, str) else Paragraph(escape(c), CELL) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0"))]
    t.setStyle(TableStyle(style))
    return t


def _ts(v) -> str:
    return v.strftime("%Y-%m-%d %H:%M:%S UTC") if hasattr(v, "strftime") else str(v or "—")


def build_report(inv: dict, campaign: dict | None, generated_by: str, generated_at) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=14 * mm,
                            bottomMargin=14 * mm, title=f"ORIGINX report {inv['_id']}", author="ORIGINX")
    p, auth, ai, origin = inv.get("parsed", {}), inv.get("authentication", {}), inv.get("ai", {}), inv.get("origin", {})
    score = inv.get("score", {})
    W = doc.width
    s = [logo(), Spacer(1, 4)]
    s.append(Paragraph("<b>Email Forensic Investigation Report</b>", ParagraphStyle("t", parent=H1, fontSize=16)))
    if inv.get("is_demo"):
        s.append(P("SYNTHETIC DEMONSTRATION DATA — this email was generated for demonstration and is not real "
                   "evidence.", ParagraphStyle("demo", parent=BODY, textColor=colors.HexColor("#B45309"))))
    s.append(table([["Investigation ID", inv["_id"]], ["Generated", f"{_ts(generated_at)} by {generated_by}"],
                    ["Source", inv.get("source")], ["Status", inv.get("status")]], [45 * mm, W - 45 * mm], header=False))

    s.append(Paragraph("1. Email summary", H1))
    frm = p.get("from") or {}
    s.append(table([["From", f"{frm.get('name') or ''} <{frm.get('address') or 'unknown'}>"],
                    ["Reply-To", ", ".join(r["address"] for r in p.get("reply_to", [])) or "—"],
                    ["To", ", ".join(r["address"] for r in p.get("to", [])[:5]) or "—"],
                    ["Subject", p.get("subject") or "—"], ["Date", p.get("date") or "—"],
                    ["Links / attachments", f"{len(p.get('urls', []))} links, {len(p.get('attachments', []))} attachments"],
                    ["Content-only", "Yes — pasted text without headers; header and origin analysis not possible"
                     if p.get("content_only") else "No"]], [45 * mm, W - 45 * mm], header=False))

    s.append(Paragraph("2. Threat score and classification", H1))
    lvl = inv.get("risk_level") or "—"
    s.append(Paragraph(f'<font size="20" color="{RISK.get(lvl, "#334155")}"><b>{inv.get("risk_score", "—")}/100 '
                       f'{escape(lvl)}</b></font> &nbsp; {escape(inv.get("category") or "")}',
                       ParagraphStyle("score", parent=BODY, leading=26)))
    s.append(Spacer(1, 6))
    rows = [["Signal", "Points", "Source"]] + [[b["signal"], str(b["points"]), b["source"]] for b in score.get("breakdown", [])]
    s.append(table(rows if len(rows) > 1 else rows + [["No risk signals detected", "0", "—"]],
                   [W - 70 * mm, 15 * mm, 55 * mm]))
    s.append(P(score.get("method", ""), SMALL))

    s.append(Paragraph("3. AI threat explanation", H1))
    if ai.get("status") == "ok":
        r = ai["result"]
        s.append(P(f"{r['summary']} (confidence: {r['confidence']}; model: {ai.get('source')})"))
        if r.get("prompt_injection_attempt"):
            s.append(P("The email contains text that attempts to instruct an AI system (prompt injection)."))
        ind = [["Indicator", "Evidence (quoted)", "Explanation"]] + [
            [i["type"].replace("_", " "), i["evidence"] + ("" if i.get("evidence_verified") else "  [quote not found in email]"),
             i["explanation"]] for i in r.get("indicators", [])]
        if len(ind) > 1:
            s.append(table(ind, [32 * mm, 60 * mm, W - 92 * mm]))
    else:
        s.append(P(f"AI analysis not available: {ai.get('status')} — {ai.get('note', '')}"))

    s.append(Paragraph("4. Authentication findings", H1))
    rows = [["Check", "Result", "Detail"]]
    for k, label in (("spf", "SPF (Sender Policy Framework): sending server authorised"),
                     ("dkim", "DKIM (DomainKeys Identified Mail): signature verification"),
                     ("dmarc", "DMARC (Domain-based Message Authentication, Reporting and Conformance): "
                               "sender domain protection")):
        r = auth.get(k, {})
        rows.append([label, (r.get("result") or "—").upper(), r.get("reason") or ""])
    s.append(table(rows, [52 * mm, 25 * mm, W - 77 * mm]))
    s.append(P("Results were verified independently by ORIGINX using DNS and cryptographic checks against current DNS "
               "records. Passing authentication does not mean an email is safe.", SMALL))
    for rep in auth.get("reported", [])[:2]:
        s.append(P(f"Reported by {rep['authserv_id']} ({'trusted mailbox provider' if rep['trusted'] else 'unverified header'}): "
                   + ", ".join(f"{k}={v}" for k, v in rep["results"].items()), SMALL))

    s.append(Paragraph("5. Header anomalies", H1))
    hf = inv.get("header_findings", [])
    s.append(table([["Finding", "Severity", "Detail"]] + [[f["title"], f["severity"], f["detail"]] for f in hf],
                   [55 * mm, 20 * mm, W - 75 * mm]) if hf else P("No header anomalies detected."))

    s.append(Paragraph("6–9. Origin intelligence, reputation and geolocation", H1))
    rec = inv.get("received") or {}
    hops = rec.get("hops", [])
    if hops:
        s.append(table([["#", "From host / IP", "By", "Trust"]] + [
            [str(i + 1), f"{h['from_host']} {h['ip'] or ''} ({h['ip_class'] or 'no IP'})", h["by_host"], h["trust"]]
            for i, h in enumerate(hops[:15])], [8 * mm, 75 * mm, 55 * mm, W - 138 * mm]))
    rows = [["Indicator", "Source", "Status", "Result", "Looked up"]]
    for group, key in (("ips", "ip"), ("domains", "domain"), ("urls", "url")):
        for e in origin.get(group, []):
            if not e.get("lookups"):
                rows.append([e[key], "—", "not looked up", e.get("note", ""), "—"])
            for lk in e.get("lookups", []):
                r = lk.get("result", {})
                summ = ", ".join(f"{k}: {v}" for k, v in r.items() if v not in (None, "", [], 0))[:180] or lk.get("note", "")
                rows.append([e[key][:60], lk["source"], lk["status"] + (" (cached)" if lk.get("cached") else ""),
                             summ, _ts(lk.get("looked_up_at"))])
    s.append(table(rows, [42 * mm, 28 * mm, 22 * mm, W - 127 * mm, 35 * mm]) if len(rows) > 1
             else P("No routable IPs, domains or URLs to look up."))
    s.append(P(origin.get("disclaimer", "Geolocation identifies network infrastructure, not people."), SMALL))

    s.append(Paragraph("10. Campaign correlation", H1))
    if campaign:
        s.append(P(f"{campaign['_id']} — {campaign['name']} ({campaign['confidence']} confidence, "
                   f"{len(campaign['members'])} emails)" + (" [demo data]" if campaign.get("is_demo") else "")))
        s.append(table([["Shared indicator", "Strength", "Detail"]] + [
            [f"{e['type']}: {e['value']}"[:80], e["strength"], e["detail"]] for e in campaign.get("shared_indicators", [])[:12]],
            [60 * mm, 22 * mm, W - 82 * mm]))
    else:
        s.append(P("Not linked to any campaign: no other investigation shares sufficient evidence."))

    s.append(Paragraph("11–12. Supporting evidence and integrity", H1))
    ev = inv.get("evidence", {})
    rows = [["Original email", ev.get("sha256", "—"), f"{ev.get('size', 0)} bytes, stored {_ts(ev.get('stored_at'))}"]]
    rows += [[f"Attachment: {a['filename']}", a["sha256"], f"{a['size']} bytes, {a['content_type']}"]
             for a in p.get("attachments", [])]
    s.append(table([["Item", "SHA-256", "Metadata"]] + rows, [45 * mm, 80 * mm, W - 125 * mm]))
    checks = inv.get("evidence_checks", [])
    s.append(P(f"Last integrity check: {checks[-1]['status']} at {_ts(checks[-1]['checked_at'])}" if checks
               else "No integrity re-verification performed yet."))
    s.append(P("A hash shows the stored file is unchanged since upload; it does not prove the email is authentic or "
               "establish legal chain of custody.", SMALL))

    s.append(Paragraph("13. Investigation timeline", H1))
    s.append(table([["Time", "Event", "Detail"]] + [[_ts(t["at"]), t["event"], t["detail"]] for t in inv.get("timeline", [])],
                   [42 * mm, 38 * mm, W - 80 * mm]))

    s.append(KeepTogether([Paragraph("14. Recommended actions", H1), P(inv.get("recommended_action"))]))

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(GREY)
        canvas.drawString(16 * mm, 8 * mm, f"ORIGINX · {inv['_id']} · confidential")
        canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"Page {d.page}")
        canvas.restoreState()

    doc.build(s, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
