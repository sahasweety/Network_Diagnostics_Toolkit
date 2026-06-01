import logging
import os
from logging.handlers import RotatingFileHandler
from typing import Optional
from rich.logging import RichHandler

# Global logger instance reference
_logger: Optional[logging.Logger] = None

def get_logger(name: str = "network_toolkit") -> logging.Logger:
    """Retrieves or creates a configured logger instance.
    
    Uses standard library RotatingFileHandler for persistence, and RichHandler
    for elegant console-based logging when running CLI tools.
    """
    global _logger
    if _logger is not None:
        return _logger

    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Prevent duplicate handlers if initialized multiple times
    if logger.handlers:
        return logger

    # Ensure logs directory exists
    log_dir = "logs"
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "toolkit.log")

    # File handler (Debug level)
    file_formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(filename)s:%(lineno)d - %(message)s"
    )
    file_handler = RotatingFileHandler(
        log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    # Rich Console Handler (Info level by default to not spam output)
    console_handler = RichHandler(
        level=logging.INFO,
        show_time=False,
        show_path=False,
        markup=True
    )
    console_handler.setLevel(logging.INFO)
    logger.addHandler(console_handler)

    _logger = logger
    return _logger
