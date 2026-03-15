import subprocess
from typing import List

from core.config import Config
from core.logger import color_text
from core.thread_manager import ThreadManager


class LiveHostDetector:
    def __init__(self, config: Config, logger, thread_manager: ThreadManager) -> None:
        self.config = config
        self.logger = logger
        self.tm = thread_manager

    def _probe(self, host: str) -> str:
        try:
            cmd = [
                self.config.tools.httpx,
                "-silent",
                "-timeout",
                str(self.config.http_timeout),
                "-no-color",
                "-status-code",
                "-title",
                "-ports",
                "80,443,8080,8443",
                "-u",
                host,
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.subprocess_timeout,
                check=False,
            )
            if proc.returncode != 0:
                return ""
            line = proc.stdout.strip().splitlines()
            return line[0] if line else ""
        except FileNotFoundError:
            self.logger.warning(color_text("WARN", "[WARN] httpx not found in PATH"))
        except Exception:
            return ""
        return ""

    def detect(self, subdomains: List[str]) -> List[str]:
        if not subdomains:
            return []
        raw = self.tm.run(self._probe, subdomains, desc="Live host detection")
        live = sorted({line.split()[0] for line in raw if line})
        self.logger.info(color_text("SUCCESS", f"[INFO] Detected {len(live)} live hosts"))
        return live

