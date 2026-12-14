import os
from dataclasses import dataclass


import re

def sanitize_domain(domain: str) -> str:
    domain = domain.strip().lower()
    domain = domain.replace("http://", "").replace("https://", "")
    # Stop at path, query, port, whitespace, or shell delimiters before character filtering
    domain = re.split(r"[\s/?#:;&|`$]", domain, maxsplit=1)[0]
    return "".join(c for c in domain if c.isalnum() or c in {".", "-", "_"})


@dataclass
class ToolPaths:
    subfinder: str = "subfinder"
    amass: str = "amass"
    assetfinder: str = "assetfinder"
    httpx: str = "httpx"
    gowitness: str = "gowitness"
    nmap: str = "nmap"
    nuclei: str = "nuclei"
    ffuf: str = "ffuf"


class Config:
    def __init__(self, target_domain: str) -> None:
        self.raw_target = target_domain
        self.target = sanitize_domain(target_domain)

        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.base_dir = base_dir

        self.results_dir = os.path.join(base_dir, "results")
        self.log_dir = os.path.join(self.results_dir, "logs")
        self.output_dir = os.path.join(self.results_dir, self.target)

        os.makedirs(self.results_dir, exist_ok=True)
        os.makedirs(self.log_dir, exist_ok=True)
        os.makedirs(self.output_dir, exist_ok=True)

        self.max_workers: int = 10
        self.http_timeout: int = 15
        self.subprocess_timeout: int = 600

        self.tools = ToolPaths()

