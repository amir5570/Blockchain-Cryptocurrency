"""Structured logging configuration for bfac-tool.

Provides consistent, structured logging with:
- Worker ID tracking
- Target URL context
- Execution time measurement
- Configurable log levels
"""

import logging
import sys
import time
from typing import Optional


LOG_FORMAT = (
    "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
)

LOG_FORMAT_DEBUG = (
    "%(asctime)s | %(levelname)-8s | %(name)s | "
    "%(filename)s:%(lineno)d | %(message)s"
)


def setup_logging(debug: bool = False) -> None:
    """Configure logging for the entire application.

    Args:
        debug: If True, enable DEBUG level and verbose format.
    """
    level = logging.DEBUG if debug else logging.INFO
    fmt = LOG_FORMAT_DEBUG if debug else LOG_FORMAT

    root_logger = logging.getLogger("bfac_tool")
    root_logger.setLevel(level)

    if root_logger.handlers:
        root_logger.handlers.clear()

    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(fmt, datefmt="%Y-%m-%d %H:%M:%S"))
    root_logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Get a logger under the bfac_tool namespace.

    Args:
        name: Module name (e.g., 'engine', 'parser').

    Returns:
        Configured logger instance.
    """
    return logging.getLogger(f"bfac_tool.{name}")


class WorkerLogger:
    """Logger wrapper that includes worker context in all messages.

    Args:
        worker_id: Identifier for the worker.
        target_url: URL being processed (optional).
    """

    def __init__(
        self, worker_id: str, target_url: Optional[str] = None
    ) -> None:
        self._logger = get_logger("worker")
        self._worker_id = worker_id
        self._target_url = target_url

    def _format(self, msg: str) -> str:
        parts = [f"[worker={self._worker_id}]"]
        if self._target_url:
            parts.append(f"[target={self._target_url}]")
        parts.append(msg)
        return " ".join(parts)

    def set_target(self, url: str) -> None:
        """Update the current target URL for logging context."""
        self._target_url = url

    def info(self, msg: str) -> None:
        self._logger.info(self._format(msg))

    def warning(self, msg: str) -> None:
        self._logger.warning(self._format(msg))

    def error(self, msg: str) -> None:
        self._logger.error(self._format(msg))

    def debug(self, msg: str) -> None:
        self._logger.debug(self._format(msg))


class ExecutionTimer:
    """Context manager to measure and log execution time.

    Usage:
        with ExecutionTimer(logger, "scan target"):
            do_work()
    """

    def __init__(self, logger: WorkerLogger, operation: str) -> None:
        self._logger = logger
        self._operation = operation
        self._start: float = 0.0

    def __enter__(self) -> "ExecutionTimer":
        self._start = time.monotonic()
        self._logger.info(f"Starting: {self._operation}")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:  # type: ignore[no-untyped-def]
        elapsed = time.monotonic() - self._start
        if exc_type:
            self._logger.error(
                f"Failed: {self._operation} after {elapsed:.2f}s - {exc_val}"
            )
        else:
            self._logger.info(
                f"Completed: {self._operation} in {elapsed:.2f}s"
            )
