import os
import subprocess
from typing import Dict, List

from core.config import Config
from core.logger import color_text
from core.thread_manager import ThreadManager


class ScreenshotCapture:
    def __init__(self, config: Config, logger, thread_manager: ThreadManager) -> None:
        self.config = config
        self.logger = logger
        self.tm = thread_manager

    def _capture_one(self, url: str) -> str:
        out_dir = os.path.join(self.config.output_dir, "screenshots")
        os.makedirs(out_dir, exist_ok=True)
        try:
            cmd = [
                self.config.tools.gowitness,
                "single",
                "-u",
                url,
                "--destination",
                out_dir,
            ]
            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.subprocess_timeout,
                check=False,
            )
            return out_dir
        except FileNotFoundError:
            self.logger.warning(color_text("WARN", "[WARN] gowitness not found in PATH"))
        except Exception:
            return ""
        return ""

    def capture(self, live_hosts: List[str]) -> Dict[str, str]:
        if not live_hosts:
            return {}
        self.tm.run(self._capture_one, live_hosts, desc="Screenshot capture")
        # Mapping from host to screenshot folder (individual filenames depend on gowitness)
        mapping = {host: os.path.join(self.config.output_dir, "screenshots") for host in live_hosts}
        self.logger.info(
            color_text("INFO", f"[INFO] Screenshot capture attempted for {len(mapping)} hosts")
        )
        return mapping

