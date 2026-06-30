"""
WebGuard - HTML Report Generator
Defensive audit report with full detail, remediation, and attack scenarios.
"""

from datetime import datetime
from collections import Counter

SEV_COLORS = {
    "CRITICAL": ("#ff1744", "#fff"),
    "HIGH":     ("#ff6d00", "#fff"),
    "MEDIUM":   ("#ffd600", "#000"),
    "LOW":      ("#00e5ff", "#000"),
    "INFO":     ("#69f0ae", "#000"),
    "ERROR":    ("#9e9e9e", "#fff"),
}
GRADE_COLORS = {
    "A": "#00e676", "B": "#69f0ae",
    "C": "#ffd600", "D": "#ff6d00", "F": "#ff1744"
}


def _badge(severity):
    bg, fg = SEV_COLORS.get(severity, ("#9e9e9e", "#fff"))
    return (f'<span style="background:{bg};color:{fg};padding:3px 10px;'
            f'border-radius:4px;font-size:0.75em;font-weight:700;'
            f'letter-spacing:1px;">{severity}</span>')


def generate_html_report(findings, technologies, subdomains, score, grade, target_url):
    now         = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    counts      = Counter(f["severity"] for f in findings)
    grade_color = GRADE_COLORS.get(grade, "#fff")

    # Summary cards
    cards_html = ""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        n = counts.get(sev, 0)
        bg, fg = SEV_COLORS[sev]
        cards_html += f"""
        <div class="card" style="border-top:4px solid {bg};">
            <div class="card-count" style="color:{bg};">{n}</div>
            <div class="card-label">{sev}</div>
        </div>"""

    score_card = f"""
        <div class="card" style="border-top:4px solid {grade_color};min-width:150px;">
            <div class="card-count" style="color:{grade_color};">{score}
                <span style="font-size:0.45em;color:#888">/100</span>
                <span style="font-size:0.55em;margin-left:6px;color:{grade_color};">{grade}</span>
            </div>
            <div class="card-label">SECURITY SCORE</div>
        </div>"""

    # Priority fixes section (CRITICAL + HIGH)
    priority = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH")]
    priority_html = ""
    for f in priority:
        bg, _ = SEV_COLORS[f["severity"]]
        scenario_html = ""
        if f.get("scenario"):
            scenario_html = f'<div class="scenario"><strong>Attack Scenario:</strong> {f["scenario"]}</div>'
        rem_html = ""
        if f.get("remediation"):
            rem_lines = f["remediation"].replace("\n", "<br>")
            rem_html = f'<div class="fix"><strong>Fix:</strong><br>{rem_lines}</div>'
        priority_html += f"""
        <div class="finding-card" style="border-left:4px solid {bg};">
            <div class="finding-header">{_badge(f["severity"])} &nbsp; <strong>{f["title"]}</strong>
                <span class="cwe">{f.get("cwe","")}</span>
            </div>
            <div class="finding-url">URL: <a href="{f["url"]}" target="_blank">{f["url"]}</a></div>
            <div class="finding-detail">{f["detail"]}</div>
            {scenario_html}
            {rem_html}
        </div>"""

    # All findings table
    rows_html = ""
    for i, f in enumerate(findings, 1):
        scenario_cell = ""
        if f.get("scenario"):
            scenario_cell = f'<div class="scenario-sm"><em>Scenario: {f["scenario"]}</em></div>'
        rem_cell = ""
        if f.get("remediation"):
            rem_lines = f["remediation"].replace("\n", "<br>&nbsp;&nbsp;")
            rem_cell = f'<div class="fix-sm"><strong>Fix:</strong> {rem_lines}</div>'

        rows_html += f"""
        <tr>
            <td style="color:#555;font-size:0.8em;">{i}</td>
            <td>{_badge(f["severity"])}</td>
            <td>
                <strong>{f["title"]}</strong>
                <div style="color:#999;font-size:0.85em;margin-top:3px;">{f["detail"]}</div>
                {scenario_cell}
                {rem_cell}
            </td>
            <td style="font-size:0.8em;"><a href="{f["url"]}" target="_blank" style="color:#64b5f6;word-break:break-all;">{f["url"]}</a></td>
            <td><code>{f.get("cwe","—")}</code></td>
        </tr>"""

    tech_pills = " ".join(
        f'<span class="pill">{t}</span>' for t in (technologies or ["None detected"]))
    sub_pills = " ".join(
        f'<span class="pill sub">{s}</span>' for s in (subdomains or ["None found"]))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WebGuard Report — {target_url}</title>
<style>
:root{{--bg:#0d0d0d;--sf:#161616;--sf2:#1e1e1e;--br:#2a2a2a;--tx:#e0e0e0;--mu:#777;--ac:#00e5ff}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--tx);font-family:'Segoe UI',Arial,sans-serif;padding:28px;line-height:1.6}}
h1{{font-size:1.6em;color:var(--ac);letter-spacing:2px}}
h2{{font-size:0.95em;color:var(--ac);margin:28px 0 12px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid var(--br);padding-bottom:5px}}
.meta{{color:var(--mu);font-size:0.83em;margin-top:5px}}
.meta b{{color:var(--tx)}}
.header{{display:flex;align-items:flex-start;gap:18px;margin-bottom:26px;padding-bottom:20px;border-bottom:1px solid var(--br)}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:26px}}
.card{{background:var(--sf);border:1px solid var(--br);border-radius:8px;padding:13px 18px;text-align:center;min-width:95px}}
.card-count{{font-size:1.9em;font-weight:700}}
.card-label{{font-size:0.68em;color:var(--mu);letter-spacing:1px;margin-top:3px}}
.finding-card{{background:var(--sf);border-radius:6px;padding:14px 16px;margin-bottom:12px}}
.finding-header{{margin-bottom:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.finding-url{{font-size:0.82em;color:var(--mu);margin-bottom:6px}}
.finding-url a{{color:#64b5f6}}
.finding-detail{{font-size:0.88em;color:#bbb;margin-bottom:8px}}
.scenario{{background:#1a1a0a;border-left:3px solid #ffd600;padding:7px 10px;font-size:0.84em;color:#ffe082;margin-bottom:7px;border-radius:0 4px 4px 0}}
.scenario-sm{{background:#1a1a0a;border-left:2px solid #555;padding:4px 8px;font-size:0.8em;color:#aaa;margin-top:5px;border-radius:0 3px 3px 0}}
.fix{{background:#0a1a0a;border-left:3px solid #00e676;padding:8px 10px;font-size:0.84em;color:#a5d6a7;border-radius:0 4px 4px 0}}
.fix-sm{{background:#0a1a0a;border-left:2px solid #1b5e20;padding:4px 8px;font-size:0.8em;color:#81c784;margin-top:5px;border-radius:0 3px 3px 0}}
.cwe{{font-size:0.72em;color:var(--mu);margin-left:auto;font-family:monospace}}
table{{width:100%;border-collapse:collapse;background:var(--sf);border-radius:8px;overflow:hidden;font-size:0.85em}}
th{{background:var(--sf2);padding:10px;text-align:left;color:var(--ac);font-size:0.78em;letter-spacing:1px;text-transform:uppercase}}
td{{padding:10px;border-bottom:1px solid var(--br);vertical-align:top}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:#181818}}
code{{background:#111;padding:2px 6px;border-radius:3px;font-family:monospace;color:#a5d6a7;font-size:0.9em}}
.pill{{display:inline-block;background:#1a3a3a;color:var(--ac);padding:3px 10px;border-radius:12px;font-size:0.8em;margin:2px}}
.pill.sub{{background:#1a1a3a;color:#90caf9}}
.disclaimer{{margin-top:24px;padding:12px 14px;background:#111;border:1px solid var(--br);border-radius:6px;color:#555;font-size:0.78em}}
.footer{{margin-top:22px;text-align:center;color:var(--mu);font-size:0.73em}}
</style>
</head>
<body>

<div class="header">
  <div style="font-size:2.2em;margin-top:4px">🛡️</div>
  <div>
    <h1>WebGuard — Defensive Security Audit</h1>
    <div class="meta">
      <b>Target:</b> {target_url} &nbsp;|&nbsp;
      <b>Date:</b> {now} &nbsp;|&nbsp;
      <b>Findings:</b> {len(findings)} &nbsp;|&nbsp;
      <b>Mode:</b> Read-only, no attack payloads
    </div>
  </div>
</div>

<h2>Security Score</h2>
<div class="cards">{score_card}{cards_html}</div>

{"<h2>Priority Issues (CRITICAL &amp; HIGH)</h2>" + priority_html if priority_html else ""}

<h2>Detected Technologies</h2>
<p style="margin-bottom:16px">{tech_pills}</p>

<h2>Subdomains Discovered</h2>
<p style="margin-bottom:16px">{sub_pills}</p>

<h2>All Findings</h2>
<table>
  <thead>
    <tr><th>#</th><th>Severity</th><th>Finding / Detail / Remediation</th><th>URL</th><th>CWE</th></tr>
  </thead>
  <tbody>{rows_html}</tbody>
</table>

<div class="disclaimer">
  <strong>Scope:</strong> This is a passive defensive configuration audit.
  No attack payloads were sent. All checks are read-only (HTTP status codes, response headers,
  DNS lookups, TLS handshake). Findings indicate configuration gaps that should be reviewed
  and fixed by the system owner. Intended for use on infrastructure you own or have written
  permission to audit.
</div>

<div class="footer">WebGuard Defensive Security Audit &nbsp;|&nbsp; {now}</div>
</body>
</html>"""
    return html
