import dns.resolver
from typing import Dict, List

from core.config import Config
from core.logger import color_text


class DNSIntelligence:
    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def _query(self, record_type: str, host: str) -> List[str]:
        try:
            answers = dns.resolver.resolve(host, record_type)
            return [str(rdata).strip() for rdata in answers]
        except Exception:
            return []

    def collect(self, subdomains: List[str]) -> Dict[str, Dict[str, List[str]]]:
        records: Dict[str, Dict[str, List[str]]] = {}
        for sd in subdomains:
            a = self._query("A", sd)
            cname = self._query("CNAME", sd)
            mx = self._query("MX", sd)
            txt = self._query("TXT", sd)

            suspicious = []
            for c in cname:
                if any(keyword in c.lower() for keyword in ["heroku", "github.io", "amazonaws"]):
                    suspicious.append(f"Potential takeover candidate CNAME: {c}")

            records[sd] = {
                "A": a,
                "CNAME": cname,
                "MX": mx,
                "TXT": txt,
                "suspicious": suspicious,
            }

        self.logger.info(
            color_text("INFO", f"[INFO] Collected DNS records for {len(records)} subdomains")
        )
        return records

