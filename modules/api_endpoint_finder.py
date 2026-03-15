import re
from typing import Dict, List, Set

import requests

from core.config import Config
from core.logger import color_text
from core.thread_manager import ThreadManager


JS_REGEX = re.compile(r'src=["\\\']([^"\\\']+\\.js)["\\\']', re.IGNORECASE)
API_REGEX = re.compile(r'["\\\'](\\/api[^"\\\']*)["\\\']', re.IGNORECASE)


class APIEndpointFinder:
    def __init__(self, config: Config, logger, thread_manager: ThreadManager) -> None:
        self.config = config
        self.logger = logger
        self.tm = thread_manager

    def _fetch(self, url: str) -> str:
        try:
            resp = requests.get(url, timeout=self.config.http_timeout)
            return resp.text
        except Exception:
            return ""

    def _scan_host(self, base_url: str) -> List[str]:
        endpoints: Set[str] = set()
        html = self._fetch(base_url)
        if not html:
            return []
        js_files = JS_REGEX.findall(html)
        for js in js_files:
            if js.startswith("//"):
                js_url = "http:" + js
            elif js.startswith("http"):
                js_url = js
            else:
                js_url = base_url.rstrip("/") + "/" + js.lstrip("/")
            js_body = self._fetch(js_url)
            if not js_body:
                continue
            for match in API_REGEX.findall(js_body):
                endpoints.add(match)
        return sorted(endpoints)

    def find(self, live_hosts: List[str]) -> Dict[str, List[str]]:
        if not live_hosts:
            return {}

        def worker(url: str):
            return url, self._scan_host(url)

        results = self.tm.run(worker, live_hosts, desc="API endpoint discovery")
        mapping = {url: eps for url, eps in results}
        self.logger.info(
            color_text("INFO", f"[INFO] API endpoint discovery completed for {len(mapping)} hosts")
        )
        return mapping

