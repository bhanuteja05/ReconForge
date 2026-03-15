import json
import subprocess
from typing import Dict, List

from core.config import Config
from core.logger import color_text
from core.thread_manager import ThreadManager


class PortScanner:
    def __init__(self, config: Config, logger, thread_manager: ThreadManager) -> None:
        self.config = config
        self.logger = logger
        self.tm = thread_manager

    def _scan_one(self, host: str) -> Dict[str, Dict[str, str]]:
        ports: Dict[str, Dict[str, str]] = {}
        try:
            cmd = [
                self.config.tools.nmap,
                "-sV",
                "-T4",
                "-Pn",
                "-oJ",
                "-",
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
                return ports
            data = json.loads(proc.stdout or "[]")
            for entry in data:
                for p in entry.get("ports", []):
                    portid = str(p.get("portid"))
                    ports[portid] = {
                        "state": p.get("state", {}).get("state", ""),
                        "service": p.get("service", {}).get("name", ""),
                    }
        except FileNotFoundError:
            self.logger.warning(color_text("WARN", "[WARN] nmap not found in PATH"))
        except Exception:
            return ports
        return ports

    def scan(self, live_hosts: List[str]) -> Dict[str, Dict[str, Dict[str, str]]]:
        if not live_hosts:
            return {}

        def worker(host: str):
            return host, self._scan_one(host)

        results = self.tm.run(worker, live_hosts, desc="Port scanning")
        mapping = {host: data for host, data in results}
        self.logger.info(
            color_text("INFO", f"[INFO] Port scan completed for {len(mapping)} hosts")
        )
        return mapping

