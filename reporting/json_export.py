import json
import os
from typing import Any, Dict

from core.config import Config


class JSONExporter:
    def __init__(self, config: Config, logger) -> None:
        self.config = config
        self.logger = logger

    def export(self, results: Dict[str, Any]) -> str:
        path = os.path.join(self.config.output_dir, "reconforge_results.json")
        os.makedirs(self.config.output_dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        self.logger.info(f"[INFO] JSON export written to {path}")
        return path

