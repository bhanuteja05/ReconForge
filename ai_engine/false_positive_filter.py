from typing import Any, Dict, List

from core.config import Config
from core.logger import color_text


class FalsePositiveFilter:
    """
    Lightweight heuristic filter to reduce noisy vulnerability findings.
    This is intentionally conservative to avoid dropping real issues.
    """

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def filter(self, vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        filtered: List[Dict[str, Any]] = []
        for v in vulns:
            info = v.get("info", {})
            severity = info.get("severity", "").lower()
            name = (info.get("name") or "").lower()

            # Drop explicitly marked as informational/noise
            if severity in ("info", "unknown"):
                continue
            if any(keyword in name for keyword in ["heartbeat", "debug", "test template"]):
                continue

            filtered.append(v)

        self.logger.info(
            color_text(
                "INFO",
                f"[INFO] False-positive filter reduced findings from {len(vulns)} to {len(filtered)}",
            )
        )
        return filtered

