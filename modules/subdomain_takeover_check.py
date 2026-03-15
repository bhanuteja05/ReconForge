from typing import Dict, List

from core.config import Config
from core.logger import color_text


TAKEOVER_KEYWORDS = [
    "there is no app configured",
    "no such app",
    "herokucdn.com",
    "github.io",
    "unclaimed",
]


class SubdomainTakeoverChecker:
    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def check(self, dns_records: Dict[str, Dict[str, List[str]]]) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        for host, rec in dns_records.items():
            for cname in rec.get("CNAME", []):
                cname_lower = cname.lower()
                if any(keyword in cname_lower for keyword in ["herokuapp.com", "github.io"]):
                    findings.append(
                        {
                            "host": host,
                            "cname": cname,
                            "issue": "Potential subdomain takeover candidate",
                        }
                    )
        self.logger.info(
            color_text("INFO", f"[INFO] Identified {len(findings)} potential takeover candidates")
        )
        return findings

