from typing import Any, Dict, List

from core.config import Config
from core.logger import color_text


class AttackSurfaceAnalyzer:
    """
    Identifies the most critical assets to focus on based on:
    - risk score
    - exposed services
    - vulnerability count / severity
    """

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def identify_critical_assets(
        self,
        live_hosts: List[str],
        risk_scores: Dict[str, int],
        vulnerabilities: List[Dict[str, Any]],
        ports: Dict[str, Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        vulns_by_host: Dict[str, List[Dict[str, Any]]] = {h: [] for h in live_hosts}
        for v in vulnerabilities:
            host = v.get("host") or v.get("matched-at") or ""
            if not host:
                continue
            vulns_by_host.setdefault(host, []).append(v)

        assets: List[Dict[str, Any]] = []
        for host in live_hosts:
            score = risk_scores.get(host, 0)
            host_ports = ports.get(host, {})
            host_vulns = vulns_by_host.get(host, [])
            sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for v in host_vulns:
                sev = (v.get("info") or {}).get("severity", "").lower()
                if sev in sev_counts:
                    sev_counts[sev] += 1
            assets.append(
                {
                    "host": host,
                    "risk_score": score,
                    "open_ports": list(host_ports.keys()),
                    "severity_counts": sev_counts,
                    "vulnerability_count": len(host_vulns),
                }
            )

        assets.sort(key=lambda a: a["risk_score"], reverse=True)
        top_assets = assets[:10]
        self.logger.info(
            color_text(
                "INFO", f"[INFO] Identified {len(top_assets)} most critical assets for attention"
            )
        )
        return top_assets

