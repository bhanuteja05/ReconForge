import logging
import os
import sys
from typing import Optional

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(autoreset=True)
except ImportError:  # pragma: no cover - optional
    class DummyColor:
        RESET_ALL = ""

    class DummyFore(DummyColor):
        RED = GREEN = CYAN = YELLOW = MAGENTA = ""

    class DummyStyle(DummyColor):
        BRIGHT = ""

    Fore = DummyFore()
    Style = DummyStyle()


def get_logger(config) -> logging.Logger:
    logger = logging.getLogger("ReconForge")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    os.makedirs(config.log_dir, exist_ok=True)
    file_handler = logging.FileHandler(os.path.join(config.log_dir, f"{config.target}.log"))
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger


def color_text(level: str, message: str) -> str:
    level = level.upper()
    if level == "INFO":
        return f"{Fore.CYAN}{message}{Style.RESET_ALL}"
    if level == "SUCCESS":
        return f"{Fore.GREEN}{message}{Style.RESET_ALL}"
    if level == "WARN":
        return f"{Fore.YELLOW}{message}{Style.RESET_ALL}"
    if level == "ERROR":
        return f"{Fore.RED}{message}{Style.RESET_ALL}"
    return message


def banner(text: str, logger: Optional[logging.Logger] = None) -> None:
    line = "=" * len(text)
    msg = f"\n{line}\n{text}\n{line}"
    if logger:
        logger.info(color_text("INFO", msg))
    else:
        print(msg)

