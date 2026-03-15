from typing import Dict, List, Any

from core.config import Config
from core.logger import color_text


class RiskScorer:
    """
    Simple heuristic-based risk scoring.
    Designed to be easily replaced by a more advanced ML model if desired.
    """

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def score_hosts(
        self,
        live_hosts: List[str],
        ports: Dict[str, Dict[str, Any]],
        vulnerabilities: List[Dict[str, Any]],
        technologies: Dict[str, Dict[str, List[str]]],
    ) -> Dict[str, int]:
        scores: Dict[str, int] = {h: 0 for h in live_hosts}

        # Base score from ports and services
        for host, host_ports in ports.items():
            score = 0
            for port, meta in host_ports.items():
                p = int(port)
                if p in (80, 443):
                    score += 1
                elif p in (21, 22, 23, 445):
                    score += 5
                elif p in (3306, 5432, 6379):
                    score += 4
                else:
                    score += 2
            scores[host] = scores.get(host, 0) + score

        # Add score from vulnerabilities
        for v in vulnerabilities:
            host = v.get("host") or v.get("matcher-name") or ""
            severity = (v.get("info") or {}).get("severity", "").lower()
            if not host:
                continue
            inc = 0
            if severity == "critical":
                inc = 20
            elif severity == "high":
                inc = 10
            elif severity == "medium":
                inc = 5
            elif severity == "low":
                inc = 2
            scores[host] = scores.get(host, 0) + inc

        # Technology-based adjustments
        for host, tech in technologies.items():
            boost = 0
            cms = [c.lower() for c in tech.get("cms", [])]
            if any(c in ("wordpress", "drupal", "joomla") for c in cms):
                boost += 5
            frameworks = [f.lower() for f in tech.get("framework", [])]
            if any(f in ("struts", "jboss") for f in frameworks):
                boost += 10
            scores[host] = scores.get(host, 0) + boost

        # Normalize + cap
        for host in scores:
            scores[host] = min(100, scores[host])

        self.logger.info(
            color_text("INFO", f"[INFO] Assigned risk scores to {len(scores)} live hosts")
        )
        return scores

