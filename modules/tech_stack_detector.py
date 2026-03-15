from typing import Dict, List

import requests

from core.config import Config
from core.logger import color_text
from core.thread_manager import ThreadManager


class TechStackDetector:
    COMMON_HEADERS = {
        "User-Agent": "ReconForge-TechDetector/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    def __init__(self, config: Config, logger, thread_manager: ThreadManager) -> None:
        self.config = config
        self.logger = logger
        self.tm = thread_manager

    def _detect_one(self, url: str) -> Dict[str, List[str]]:
        tech: Dict[str, List[str]] = {"server": [], "language": [], "framework": [], "cms": []}
        try:
            resp = requests.get(url, headers=self.COMMON_HEADERS, timeout=self.config.http_timeout)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            server = headers.get("server", "")
            powered = headers.get("x-powered-by", "")
            content_type = headers.get("content-type", "")

            if server:
                tech["server"].append(server)
            if "php" in powered.lower():
                tech["language"].append("PHP")
            if "asp.net" in powered.lower():
                tech["language"].append("ASP.NET")
            if "nginx" in server.lower():
                tech["server"].append("nginx")
            if "apache" in server.lower():
                tech["server"].append("Apache")

            body = resp.text.lower()
            if "wp-content" in body or "wordpress" in body:
                tech["cms"].append("WordPress")
            if "drupal.settings" in body:
                tech["cms"].append("Drupal")
            if "content=\"joomla!" in body:
                tech["cms"].append("Joomla")
            if "react" in body and "data-reactroot" in body:
                tech["framework"].append("React")
            if "angular" in body and "ng-version" in body:
                tech["framework"].append("Angular")
            if "vue" in body and "data-v-" in body:
                tech["framework"].append("Vue.js")

        except Exception:
            return tech
        return tech

    def detect(self, live_hosts: List[str]) -> Dict[str, Dict[str, List[str]]]:
        if not live_hosts:
            return {}

        def worker(url: str):
            return url, self._detect_one(url)

        results = self.tm.run(worker, live_hosts, desc="Tech detection")
        mapping = {url: data for url, data in results}
        self.logger.info(
            color_text("INFO", f"[INFO] Collected technology fingerprints for {len(mapping)} hosts")
        )
        return mapping

