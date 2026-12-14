import json
import os
from typing import Any, Dict, List

from core.config import Config

_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


class SARIFExporter:
    """Export ReconForge findings in SARIF 2.1.0 format for GitHub Code Scanning & CI."""

    SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def build_sarif(self, results: Dict[str, Any]) -> Dict[str, Any]:
        target = results.get("target", "unknown-target")
        rules: Dict[str, Dict[str, Any]] = {}
        sarif_results: List[Dict[str, Any]] = []

        for vuln in results.get("vulnerabilities", []):
            info = vuln.get("info") or {}
            rule_id = str(vuln.get("template-id") or info.get("name") or "reconforge-finding")
            severity = str(info.get("severity") or "medium").lower()
            level = _SEVERITY_TO_SARIF_LEVEL.get(severity, "warning")
            host = str(vuln.get("host") or vuln.get("matched-at") or target)
            name = str(info.get("name") or rule_id)
            description = str(info.get("description") or f"{name} detected during ReconForge scan.")

            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": name,
                    "shortDescription": {"text": name},
                    "fullDescription": {"text": description},
                    "properties": {"severity": severity},
                }

            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {
                        "text": f"[{severity.upper()}] {name} on {host}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": host},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

        for takeover in results.get("subdomain_takeovers", []):
            rule_id = "subdomain-takeover-risk"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": "Potential Subdomain Takeover",
                    "shortDescription": {"text": "Risky dangling CNAME detected"},
                    "fullDescription": {
                        "text": "Subdomain CNAME points to an unclaimed external service provider."
                    },
                    "properties": {"severity": "high"},
                }
            subdomain = str(takeover.get("host") or takeover.get("subdomain") or target)
            cname = str(takeover.get("cname") or "unknown")
            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {
                        "text": f"[HIGH] Potential subdomain takeover on {subdomain} (CNAME -> {cname})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": subdomain},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

        return {
            "$schema": self.SCHEMA_URI,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ReconForge",
                            "informationUri": "https://github.com/bhanuteja05/ReconForge",
                            "rules": list(rules.values()),
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }

    def export(self, results: Dict[str, Any]) -> str:
        path = os.path.join(self.config.output_dir, "reconforge_results.sarif")
        os.makedirs(self.config.output_dir, exist_ok=True)
        sarif_doc = self.build_sarif(results)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(sarif_doc, f, indent=2)
        self.logger.info(f"[INFO] SARIF 2.1.0 export written to {path}")
        return path
