"""Structured JSON and readable HTML/CSS report generation."""

from __future__ import annotations

import html
import json
from pathlib import Path

from vulnradar.models import Confidence, HTTPProbeResult, ScanResult, Severity

_SEVERITY_COLORS: dict[str, tuple[str, str]] = {
    Severity.CRITICAL.value: ("#7f1d1d", "#fee2e2"),
    Severity.HIGH.value: ("#9a3412", "#ffedd5"),
    Severity.MEDIUM.value: ("#854d0e", "#fef9c3"),
    Severity.LOW.value: ("#1e40af", "#dbeafe"),
    Severity.INFORMATIONAL.value: ("#334155", "#f1f5f9"),
}


def _esc(value: object) -> str:
    """Safely HTML-escape any dynamic value before inserting into markup."""
    if value is None:
        return "N/A"
    return html.escape(str(value), quote=True)


def generate_json_report(result: ScanResult, output_path: str | Path) -> Path:
    """Write scan results as a formatted, UTF-8 JSON report."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return path


def _render_probe_section(probe: HTTPProbeResult | None) -> str:
    if probe is None:
        return "<p class=\"muted\">Not scanned.</p>"

    if not probe.available:
        return (
            f"<p><strong>{_esc(probe.scheme.upper())}</strong> ({_esc(probe.url)}): "
            f"<span class=\"status-pill closed\">Unavailable</span> "
            f"<span class=\"muted\">{_esc(probe.error)}</span></p>"
        )

    rows: list[str] = []
    for name, value in probe.present_security_headers.items():
        rows.append(
            f"<tr><td>{_esc(name)}</td><td><span class=\"status-pill open\">Present</span></td>"
            f"<td class=\"mono\">{_esc(value)}</td></tr>"
        )
    for name in probe.missing_security_headers:
        rows.append(
            f"<tr><td>{_esc(name)}</td><td><span class=\"status-pill missing\">Missing</span></td>"
            f"<td class=\"muted\">Not returned</td></tr>"
        )

    redirect_note = ""
    if probe.redirects_to_https:
        redirect_note = (
            f" &middot; Redirects to HTTPS (<code>{_esc(probe.final_url)}</code>)"
        )

    table_html = (
        "<table><thead><tr><th>Security Header</th><th>Status</th><th>Value</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        if rows
        else "<p class=\"muted\">No header checks applicable.</p>"
    )

    return (
        f"<div class=\"subsection\">"
        f"<h3>{_esc(probe.scheme.upper())} &mdash; <code>{_esc(probe.url)}</code> "
        f"(HTTP {_esc(probe.status_code)}){redirect_note}</h3>"
        f"{table_html}</div>"
    )


def _render_findings_html(result: ScanResult) -> str:
    if not result.findings:
        return "<p class=\"muted\">No findings were generated for this scan.</p>"

    cards: list[str] = []
    for f in result.findings:
        fg, bg = _SEVERITY_COLORS.get(f.severity.value, ("#334155", "#f1f5f9"))
        conf_class = (
            "conf-confirmed" if f.confidence == Confidence.CONFIRMED else "conf-potential"
        )
        cards.append(
            f"""
            <article class="finding-card" style="border-left: 4px solid {fg};">
              <div class="finding-header">
                <div>
                  <span class="finding-id">{_esc(f.id)}</span>
                  <h3 class="finding-title">{_esc(f.title)}</h3>
                </div>
                <div class="badges">
                  <span class="badge" style="color:{fg}; background:{bg};">{_esc(f.severity.value)}</span>
                  <span class="badge {conf_class}">{_esc(f.confidence.value)}</span>
                </div>
              </div>
              <p class="finding-meta">Category: {_esc(f.category)}</p>
              <p>{_esc(f.description)}</p>
              <div class="detail-box">
                <strong>Evidence:</strong>
                <span class="mono">{_esc(f.evidence)}</span>
              </div>
              <div class="detail-box remediation">
                <strong>Remediation:</strong>
                <span>{_esc(f.remediation)}</span>
              </div>
            </article>
            """
        )
    return "\n".join(cards)


def _render_ports_html(result: ScanResult) -> str:
    if not result.ports:
        return "<p class=\"muted\">Port scan was skipped or produced no results.</p>"

    rows = []
    for p in result.ports:
        pill_class = p.state if p.state in ("open", "closed", "filtered") else "closed"
        rows.append(
            f"<tr><td>{_esc(p.port)}/tcp</td><td>{_esc(p.service)}</td>"
            f"<td><span class=\"status-pill {pill_class}\">{_esc(p.state.title())}</span></td>"
            f"<td>{_esc(p.detail)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Port</th><th>Service</th><th>State</th><th>Detail</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_tls_html(result: ScanResult) -> str:
    tls = result.tls
    if tls is None:
        return "<p class=\"muted\">TLS inspection was not performed.</p>"
    if not tls.available:
        return (
            f"<p><span class=\"status-pill closed\">Unavailable</span> "
            f"{_esc(tls.host)}:{_esc(tls.port)} &mdash; {_esc(tls.error)}</p>"
        )

    verified_badge = (
        '<span class="status-pill open">Verified</span>'
        if tls.verified
        else '<span class="status-pill missing">Verification Failed</span>'
    )
    san_text = ", ".join(tls.san) if tls.san else "N/A"
    return f"""
    <table>
      <tbody>
        <tr><th>Endpoint</th><td class="mono">{_esc(tls.host)}:{_esc(tls.port)}</td></tr>
        <tr><th>Status</th><td>{verified_badge}</td></tr>
        <tr><th>Protocol / Cipher</th><td class="mono">{_esc(tls.protocol_version)} / {_esc(tls.cipher_name)}</td></tr>
        <tr><th>Subject</th><td class="mono">{_esc(tls.subject)}</td></tr>
        <tr><th>Issuer</th><td class="mono">{_esc(tls.issuer)}</td></tr>
        <tr><th>SAN Entries</th><td class="mono">{_esc(san_text)}</td></tr>
        <tr><th>Valid From</th><td class="mono">{_esc(tls.not_before)}</td></tr>
        <tr><th>Valid Until</th><td class="mono">{_esc(tls.not_after)}</td></tr>
        <tr><th>Days Remaining</th><td>{_esc(tls.days_until_expiry)}</td></tr>
        <tr><th>Error / Note</th><td>{_esc(tls.error or 'None')}</td></tr>
      </tbody>
    </table>
    """


def _render_versions_html(result: ScanResult) -> str:
    if not result.version_observations:
        return "<p class=\"muted\">No server or software version headers were disclosed.</p>"

    rows = []
    for obs in result.version_observations:
        rows.append(
            f"<tr><td>{_esc(obs.source_header)}</td>"
            f"<td class=\"mono\">{_esc(obs.raw_value)}</td>"
            f"<td>{_esc(obs.product)} {_esc(obs.version or '')}</td>"
            f"<td>{_esc(obs.status.replace('_', ' ').title())}</td>"
            f"<td>{_esc(obs.confidence.value)}</td>"
            f"<td>{_esc(obs.note)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Header</th><th>Raw Value</th><th>Detected</th>"
        "<th>Status</th><th>Confidence</th><th>Notes</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_html_report(result: ScanResult) -> str:
    """Render a complete, self-contained HTML/CSS report string."""
    counts = result.severity_summary()
    summary_cards = []
    for sev in Severity:
        fg, bg = _SEVERITY_COLORS[sev.value]
        summary_cards.append(
            f'<div class="stat-card" style="background:{bg}; color:{fg};">'
            f'<div class="stat-value">{counts[sev.value]}</div>'
            f'<div class="stat-label">{_esc(sev.value)}</div></div>'
        )

    web_html = "<p class=\"muted\">Web security scan was skipped.</p>"
    if result.http_scan is not None:
        https_badge = (
            '<span class="status-pill open">Yes</span>'
            if result.http_scan.uses_https
            else '<span class="status-pill missing">No</span>'
        )
        web_html = (
            f"<p><strong>HTTPS in use / available:</strong> {https_badge}</p>"
            f"{_render_probe_section(result.http_scan.https)}"
            f"{_render_probe_section(result.http_scan.http)}"
        )

    notes_html = ""
    if result.notes:
        items = "".join(f"<li>{_esc(n)}</li>" for n in result.notes)
        notes_html = f"<section><h2>Scan Notes</h2><ul>{items}</ul></section>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnRadar Report &mdash; {_esc(result.target.host)}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --text: #0f172a;
      --muted: #64748b;
      --border: #e2e8f0;
      --accent: #0f766e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-width: 1080px;
      margin: 0 auto;
      padding: 28px 20px 48px;
    }}
    header {{
      background: linear-gradient(135deg, #0f172a 0%, #115e59 100%);
      color: #ffffff;
      border-radius: 12px;
      padding: 24px 28px;
      margin-bottom: 24px;
    }}
    header h1 {{
      margin: 0 0 6px;
      font-size: 1.75rem;
      letter-spacing: -0.02em;
    }}
    header p {{
      margin: 4px 0;
      color: #cbd5e1;
      font-size: 0.95rem;
    }}
    .notice {{
      background: #fffbeb;
      border: 1px solid #fde68a;
      color: #92400e;
      padding: 12px 16px;
      border-radius: 8px;
      font-size: 0.9rem;
      margin-bottom: 24px;
    }}
    .stats-grid {{
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 28px;
    }}
    .stat-card {{
      border-radius: 10px;
      padding: 16px;
      text-align: center;
      border: 1px solid rgba(15, 23, 42, 0.06);
    }}
    .stat-value {{
      font-size: 1.85rem;
      font-weight: 700;
      line-height: 1.1;
    }}
    .stat-label {{
      margin-top: 4px;
      font-size: 0.85rem;
      font-weight: 600;
    }}
    section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px 24px;
      margin-bottom: 20px;
    }}
    h2 {{
      margin: 0 0 14px;
      font-size: 1.25rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
    }}
    h3 {{
      font-size: 1rem;
      margin: 16px 0 8px;
    }}
    .finding-card {{
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 14px;
      background: #ffffff;
    }}
    .finding-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      flex-wrap: wrap;
    }}
    .finding-id {{
      font-size: 0.78rem;
      color: var(--muted);
      font-weight: 600;
      letter-spacing: 0.03em;
    }}
    .finding-title {{
      margin: 2px 0 0;
      font-size: 1.05rem;
    }}
    .finding-meta {{
      margin: 6px 0 10px;
      color: var(--muted);
      font-size: 0.85rem;
    }}
    .badges {{
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
    }}
    .conf-confirmed {{
      background: #e2e8f0;
      color: #1e293b;
    }}
    .conf-potential {{
      background: #f3e8ff;
      color: #6b21a8;
    }}
    .detail-box {{
      background: #f8fafc;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 12px;
      margin-top: 8px;
      font-size: 0.9rem;
    }}
    .detail-box.remediation {{
      background: #f0fdfa;
      border-color: #ccfbf1;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }}
    th, td {{
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{
      background: #f8fafc;
      font-weight: 600;
      color: #334155;
    }}
    .status-pill {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
    }}
    .status-pill.open {{ background: #dcfce7; color: #166534; }}
    .status-pill.closed {{ background: #f1f5f9; color: #475569; }}
    .status-pill.filtered {{ background: #fef3c7; color: #92400e; }}
    .status-pill.missing {{ background: #fee2e2; color: #991b1b; }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85em;
      word-break: break-word;
    }}
    .muted {{ color: var(--muted); }}
    footer {{
      text-align: center;
      color: var(--muted);
      font-size: 0.82rem;
      margin-top: 28px;
    }}
    @media (max-width: 720px) {{
      .stats-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>{_esc(result.scanner_name)} &mdash; Security Assessment Report</h1>
      <p>Target: <strong>{_esc(result.target.host)}</strong> (Resolved IP: {_esc(result.target.resolved_ip or 'Unresolved')})</p>
      <p>Started: {_esc(result.started_at)} &middot; Finished: {_esc(result.finished_at)} &middot; Timeout: {_esc(result.timeout)}s</p>
    </header>

    <div class="notice">{_esc(result.authorization_notice)}</div>

    <div class="stats-grid">
      {''.join(summary_cards)}
    </div>

    <section>
      <h2>Findings ({len(result.findings)})</h2>
      {_render_findings_html(result)}
    </section>

    <section>
      <h2>Common TCP Port Scan</h2>
      {_render_ports_html(result)}
    </section>

    <section>
      <h2>Web Security &amp; Header Analysis</h2>
      {web_html}
    </section>

    <section>
      <h2>TLS / SSL Certificate Inspection</h2>
      {_render_tls_html(result)}
    </section>

    <section>
      <h2>Software Version Observations</h2>
      {_render_versions_html(result)}
    </section>

    {notes_html}

    <footer>
      Generated by {_esc(result.scanner_name)} v{_esc(result.scanner_version)} &middot;
      Defensive checks only &mdash; no exploitation or fabricated CVEs.
    </footer>
  </div>
</body>
</html>
"""


def generate_html_report(result: ScanResult, output_path: str | Path) -> Path:
    """Write scan results as a standalone, readable HTML report."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html_report(result), encoding="utf-8")
    return path
