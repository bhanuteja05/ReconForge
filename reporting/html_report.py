import os
from typing import Any, Dict

from core.config import Config


class HTMLReportWriter:
    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def write(self, results: Dict[str, Any]) -> str:
        path = os.path.join(self.config.output_dir, "reconforge_report.html")
        target = results.get("target", "")
        subdomains = results.get("subdomains", [])
        live_hosts = results.get("live_hosts", [])
        technologies = results.get("technologies", {})
        vulns = results.get("vulnerabilities", [])
        api_endpoints = results.get("api_endpoints", {})
        risk_scores = results.get("risk_scores", {})
        critical_assets = results.get("critical_assets", [])

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>ReconForge Security Report - {target}</title>
  <style>
    body {{ font-family: Arial, sans-serif; background: #0b1020; color: #e2e8f0; margin: 0; }}
    header {{ background: #1a2848; padding: 20px 40px; border-bottom: 1px solid #2d3748; }}
    h1 {{ margin: 0; font-size: 26px; }}
    h2 {{ border-bottom: 1px solid #2d3748; padding-bottom: 5px; margin-top: 30px; }}
    .container {{ padding: 20px 40px 40px; }}
    .card {{ background: #111827; border-radius: 8px; padding: 16px 20px; margin-bottom: 16px; box-shadow: 0 0 0 1px #1f2937; }}
    .tag {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; margin-right: 4px; }}
    .tag-high {{ background: #991b1b; color: #fee2e2; }}
    .tag-medium {{ background: #92400e; color: #ffedd5; }}
    .tag-low {{ background: #1d4ed8; color: #dbeafe; }}
    .tag-critical {{ background: #7f1d1d; color: #fee2e2; font-weight: bold; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ padding: 8px 10px; border-bottom: 1px solid #1f2937; text-align: left; }}
    th {{ background: #020617; }}
    a {{ color: #38bdf8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .muted {{ color: #9ca3af; font-size: 13px; }}
  </style>
</head>
<body>
  <header>
    <h1>ReconForge Security Report</h1>
    <p class="muted">Target: {target}</p>
  </header>
  <div class="container">
    <section>
      <h2>Executive Summary</h2>
      <div class="card">
        <p><strong>Subdomains discovered:</strong> {len(subdomains)}</p>
        <p><strong>Live hosts:</strong> {len(live_hosts)}</p>
        <p><strong>Total vulnerabilities (post-filter):</strong> {len(vulns)}</p>
      </div>
    </section>

    <section>
      <h2>Critical Attack Surface</h2>
      <div class="card">
        <table>
          <tr>
            <th>Host</th>
            <th>Risk Score</th>
            <th>Open Ports</th>
            <th>Critical</th>
            <th>High</th>
            <th>Medium</th>
            <th>Low</th>
          </tr>"""

        for asset in critical_assets:
            host = asset.get("host")
            rs = asset.get("risk_score", 0)
            sev = asset.get("severity_counts", {})
            open_ports = ", ".join(asset.get("open_ports", []))
            html += f"""
          <tr>
            <td>{host}</td>
            <td>{rs}</td>
            <td>{open_ports}</td>
            <td>{sev.get("critical", 0)}</td>
            <td>{sev.get("high", 0)}</td>
            <td>{sev.get("medium", 0)}</td>
            <td>{sev.get("low", 0)}</td>
          </tr>"""

        html += """
        </table>
      </div>
    </section>

    <section>
      <h2>Subdomains & Live Hosts</h2>
      <div class="card">
        <ul>"""
        for s in subdomains:
            tag = "LIVE" if s in live_hosts else "DOWN"
            html += f"<li>{s} <span class='muted'>[{tag}]</span></li>"

        html += """
        </ul>
      </div>
    </section>

    <section>
      <h2>Technology Fingerprints</h2>
      <div class="card">
        <table>
          <tr>
            <th>Host</th>
            <th>Server</th>
            <th>Language</th>
            <th>Framework</th>
            <th>CMS</th>
          </tr>"""
        for host, tech in technologies.items():
            html += f"""
          <tr>
            <td>{host}</td>
            <td>{", ".join(tech.get("server", []))}</td>
            <td>{", ".join(tech.get("language", []))}</td>
            <td>{", ".join(tech.get("framework", []))}</td>
            <td>{", ".join(tech.get("cms", []))}</td>
          </tr>"""

        html += """
        </table>
      </div>
    </section>

    <section>
      <h2>API Endpoints</h2>
      <div class="card">
        <table>
          <tr><th>Host</th><th>Endpoints</th></tr>"""
        for host, eps in api_endpoints.items():
            html += f"<tr><td>{host}</td><td>{'<br>'.join(eps)}</td></tr>"

        html += """
        </table>
      </div>
    </section>

    <section>
      <h2>Vulnerabilities</h2>
      <div class="card">
        <table>
          <tr>
            <th>Host</th>
            <th>Severity</th>
            <th>Title</th>
            <th>Template</th>
          </tr>"""
        for v in vulns:
            info = v.get("info", {})
            sev = (info.get("severity") or "").lower()
            name = info.get("name") or ""
            template = v.get("template-id") or ""
            host = v.get("host") or v.get("matched-at") or ""
            cls = "tag-low"
            if sev == "high":
                cls = "tag-high"
            elif sev == "critical":
                cls = "tag-critical"
            elif sev == "medium":
                cls = "tag-medium"
            html += f"""
          <tr>
            <td>{host}</td>
            <td><span class="tag {cls}">{sev.upper()}</span></td>
            <td>{name}</td>
            <td>{template}</td>
          </tr>"""

        html += """
        </table>
      </div>
    </section>
  </div>
</body>
</html>
"""
        os.makedirs(self.config.output_dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        self.logger.info(f"[INFO] HTML report written to {path}")
        return path

