import subprocess
from typing import List, Set

from core.config import Config
from core.logger import color_text


class SubdomainEnumerator:
    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def _run_tool(self, cmd: List[str], tool_name: str) -> Set[str]:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.subprocess_timeout,
                check=False,
            )
            if proc.returncode != 0:
                self.logger.warning(
                    color_text("WARN", f"[WARN] {tool_name} exited with code {proc.returncode}")
                )
            lines = {l.strip() for l in proc.stdout.splitlines() if l.strip()}
            return {l for l in lines if l.endswith(self.config.target)}
        except FileNotFoundError:
            self.logger.warning(color_text("WARN", f"[WARN] {tool_name} not found in PATH"))
        except Exception as exc:  # pragma: no cover - defensive
            self.logger.error(color_text("ERROR", f"[ERROR] {tool_name} failed: {exc}"))
        return set()

    def enumerate(self) -> List[str]:
        target = self.config.target
        subdomains: Set[str] = set()

        # subfinder
        subdomains |= self._run_tool(
            [self.config.tools.subfinder, "-silent", "-d", target], "subfinder"
        )

        # amass
        subdomains |= self._run_tool(
            [self.config.tools.amass, "enum", "-passive", "-d", target], "amass"
        )

        # assetfinder
        subdomains |= self._run_tool(
            [self.config.tools.assetfinder, "--subs-only", target], "assetfinder"
        )

        subs = sorted(subdomains)
        self.logger.info(color_text("SUCCESS", f"[INFO] Found {len(subs)} unique subdomains"))
        return subs

