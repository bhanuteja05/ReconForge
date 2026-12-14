import os
from typing import Any, Dict, List

import requests

from core.config import Config
from core.logger import color_text


class DarkwebBreachChecker:
    """Optional domain breach lookup via HaveIBeenPwned v3 API when HIBP_API_KEY is set."""

    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def check(self, domain: str) -> List[Dict[str, Any]]:
        api_key = os.getenv("HIBP_API_KEY", "").strip()
        if not api_key:
            self.logger.info(
                color_text("INFO", "[INFO] HIBP_API_KEY not configured; skipping external breach feed check")
            )
            return []

        findings: List[Dict[str, Any]] = []
        try:
            resp = requests.get(
                "https://haveibeenpwned.com/api/v3/breaches",
                params={"domain": domain},
                headers={"hibp-api-key": api_key, "user-agent": "ReconForge-SecScanner"},
                timeout=self.config.http_timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list):
                    findings = data
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(color_text("WARN", f"[WARN] Breach lookup failed: {exc}"))

        self.logger.info(
            color_text("INFO", f"[INFO] Breach feed check completed, {len(findings)} records found")
        )
        return findings
