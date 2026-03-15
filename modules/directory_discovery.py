import os
import subprocess
from typing import Dict, List

from core.config import Config
from core.logger import color_text
from core.thread_manager import ThreadManager


class DirectoryDiscovery:
    def __init__(self, config: Config, logger, thread_manager: ThreadManager) -> None:
        self.config = config
        self.logger = logger
        self.tm = thread_manager

    def _discover_one(self, url: str) -> List[str]:
        wordlist = os.path.join(self.config.base_dir, "wordlists", "common.txt")
        if not os.path.exists(wordlist):
            return []
        try:
            cmd = [
                self.config.tools.ffuf,
                "-u",
                f"{url}/FUZZ",
                "-w",
                wordlist,
                "-mc",
                "200,204,301,302,307,403",
                "-of",
                "json",
                "-o",
                "-",
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.subprocess_timeout,
                check=False,
            )
            lines = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
            return lines
        except FileNotFoundError:
            self.logger.warning(color_text("WARN", "[WARN] ffuf not found in PATH"))
        except Exception:
            return []
        return []

    def discover(self, live_hosts: List[str]) -> Dict[str, List[str]]:
        if not live_hosts:
            return {}

        def worker(url: str):
            return url, self._discover_one(url)

        results = self.tm.run(worker, live_hosts, desc="Directory discovery")
        mapping = {url: paths for url, paths in results}
        self.logger.info(
            color_text("INFO", f"[INFO] Directory discovery completed for {len(mapping)} hosts")
        )
        return mapping

