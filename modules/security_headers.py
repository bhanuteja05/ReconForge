from typing import Any, Dict, List
import requests

from core.config import Config
from core.logger import color_text

REQUIRED_SECURITY_HEADERS = {
    "strict-transport-security": (
        "medium",
        "Missing HSTS Header (Strict-Transport-Security)",
        "Enforce HTTPS transport with max-age>=31536000; includeSubDomains.",
    ),
    "content-security-policy": (
        "medium",
        "Missing Content-Security-Policy (CSP)",
        "Define a strict Content-Security-Policy to mitigate XSS and data injection.",
    ),
    "x-content-type-options": (
        "low",
        "Missing X-Content-Type-Options: nosniff",
        "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    ),
    "x-frame-options": (
        "low",
        "Missing X-Frame-Options Clickjacking Defense",
        "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors).",
    ),
}


def evaluate_response_headers(host: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """Audit an HTTP response header dictionary for missing security headers & risky CORS."""
    lowered = {k.lower(): v for k, v in headers.items()}
    findings: List[Dict[str, Any]] = []

    for header_key, (severity, title, remediation) in REQUIRED_SECURITY_HEADERS.items():
        if header_key not in lowered:
            findings.append(
                {
                    "template-id": f"header-missing-{header_key}",
                    "host": host,
                    "info": {
                        "name": title,
                        "severity": severity,
                        "description": f"{title} on {host}. {remediation}",
                    },
                }
            )

    acao = lowered.get("access-control-allow-origin", "").strip()
    acac = lowered.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            {
                "template-id": "cors-wildcard-with-credentials",
                "host": host,
                "info": {
                    "name": "Insecure CORS Policy (Wildcard Origin with Credentials)",
                    "severity": "high",
                    "description": f"{host} reflects Access-Control-Allow-Origin: * alongside Allow-Credentials: true.",
                },
            }
        )
    return findings


class SecurityHeaderAuditor:
    """Audits live HTTP hosts for missing security headers and misconfigured CORS."""

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def audit(self, live_hosts: List[str]) -> List[Dict[str, Any]]:
        all_findings: List[Dict[str, Any]] = []
        for host in live_hosts:
            try:
                resp = requests.head(host, timeout=self.config.http_timeout, allow_redirects=True)
                all_findings.extend(evaluate_response_headers(host, dict(resp.headers)))
            except Exception as exc:  # noqa: BLE001
                self.logger.warning(color_text("WARN", f"[WARN] Header check failed for {host}: {exc}"))
        self.logger.info(
            color_text("INFO", f"[INFO] Security header audit produced {len(all_findings)} findings")
        )
        return all_findings
