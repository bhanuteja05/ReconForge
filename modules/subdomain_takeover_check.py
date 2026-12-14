from typing import Dict, List

from core.config import Config
from core.logger import color_text

RISKY_CNAME_PROVIDERS = {
    "herokuapp.com": "Heroku",
    "github.io": "GitHub Pages",
    "s3.amazonaws.com": "AWS S3",
    "azurewebsites.net": "Azure App Service",
    "shopify.com": "Shopify",
    "readme.io": "ReadMe",
    "fastly.net": "Fastly",
    "pantheonsite.io": "Pantheon",
    "netlify.app": "Netlify",
}


class SubdomainTakeoverChecker:
    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def check(self, dns_records: Dict[str, Dict[str, List[str]]]) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        for host, rec in dns_records.items():
            for cname in rec.get("CNAME", []):
                cname_lower = cname.lower()
                for suffix, provider in RISKY_CNAME_PROVIDERS.items():
                    if suffix in cname_lower:
                        findings.append(
                            {
                                "host": host,
                                "subdomain": host,
                                "cname": cname,
                                "provider": provider,
                                "issue": f"Potential {provider} subdomain takeover candidate",
                            }
                        )
                        break
        self.logger.info(
            color_text("INFO", f"[INFO] Identified {len(findings)} potential takeover candidates")
        )
        return findings
