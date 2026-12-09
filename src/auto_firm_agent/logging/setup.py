import logging
from pathlib import Path

from rich.logging import RichHandler


def configure_logging(logs_dir: Path, level: str, console: bool = True) -> logging.Logger:
    logs_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("auto_firm_agent")
    logger.handlers.clear()
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")

    file_handler = logging.FileHandler(logs_dir / "run.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    if console:
        logger.addHandler(RichHandler(show_time=False, show_path=False))
    return logger
