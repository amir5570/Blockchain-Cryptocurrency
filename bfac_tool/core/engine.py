"""Execution engine for running BFAC scans.

Handles subprocess execution of BFAC against individual targets:
- Secure subprocess usage (no shell=True)
- Independent worker execution
- Retry logic (max 2 retries)
- Failure isolation per target
- Rate limiter integration
"""

import subprocess
import shutil
from typing import Optional, Union

from bfac_tool.utils.logging_config import WorkerLogger, ExecutionTimer
from bfac_tool.utils.rate_limiter import TokenBucketRateLimiter, NoOpRateLimiter
from bfac_tool.utils.sanitizer import sanitize
from bfac_tool.utils.parser import parse_bfac_output


DEFAULT_BFAC_CMD = "bfac"
MAX_RETRIES = 2


class ScanResult:
    """Result of a single BFAC scan execution.

    Attributes:
        target_url: The URL that was scanned.
        findings: List of parsed backup artifact findings.
        raw_output: Sanitized output from BFAC.
        success: Whether the scan completed successfully.
        error: Error message if scan failed.
        retries: Number of retries performed.
        worker_id: ID of the worker that ran this scan.
    """

    def __init__(
        self,
        target_url: str,
        findings: Optional[list[dict]] = None,
        raw_output: str = "",
        success: bool = True,
        error: Optional[str] = None,
        retries: int = 0,
        worker_id: str = "",
    ) -> None:
        self.target_url = target_url
        self.findings = findings or []
        self.raw_output = raw_output
        self.success = success
        self.error = error
        self.retries = retries
        self.worker_id = worker_id


def _resolve_bfac_path(custom_path: Optional[str] = None) -> str:
    """Resolve the BFAC executable path.

    Args:
        custom_path: User-specified path to BFAC binary.

    Returns:
        Resolved path to BFAC executable.

    Raises:
        FileNotFoundError: If BFAC is not found.
    """
    if custom_path:
        return custom_path

    resolved = shutil.which(DEFAULT_BFAC_CMD)
    if resolved:
        return resolved

    raise FileNotFoundError(
        f"BFAC executable not found. Install BFAC or specify path with -p/--path. "
        f"Searched for '{DEFAULT_BFAC_CMD}' in PATH."
    )


def _build_bfac_command(
    bfac_path: str,
    target_url: str,
    level: int = 3,
    timeout: int = 120,
) -> list[str]:
    """Build the BFAC subprocess command arguments.

    Args:
        bfac_path: Path to BFAC executable.
        target_url: Target URL to scan.
        level: Scan depth level.
        timeout: Request timeout in seconds.

    Returns:
        List of command arguments for subprocess.
    """
    cmd = [
        bfac_path,
        "--url", target_url,
        "--level", str(level),
        "--timeout", str(timeout),
        "--no-text",
    ]
    return cmd


def execute_scan(
    target_url: str,
    worker_id: str,
    bfac_path: Optional[str] = None,
    level: int = 3,
    timeout: int = 120,
    rate_limiter: Optional[Union[TokenBucketRateLimiter, NoOpRateLimiter]] = None,
) -> ScanResult:
    """Execute a BFAC scan against a single target.

    Runs BFAC as a subprocess with retry logic. Output is sanitized
    and parsed to extract valid backup artifacts.

    Args:
        target_url: URL to scan for backup files.
        worker_id: Identifier for the executing worker.
        bfac_path: Custom path to BFAC binary.
        level: Scan depth level (1-4).
        timeout: Request timeout in seconds.
        rate_limiter: Rate limiter instance for throttling.

    Returns:
        ScanResult with parsed findings or error information.
    """
    logger = WorkerLogger(worker_id=worker_id, target_url=target_url)

    try:
        resolved_path = _resolve_bfac_path(bfac_path)
    except FileNotFoundError as e:
        logger.error(str(e))
        return ScanResult(
            target_url=target_url,
            success=False,
            error=str(e),
            worker_id=worker_id,
        )

    cmd = _build_bfac_command(resolved_path, target_url, level, timeout)
    last_error: Optional[str] = None

    for attempt in range(MAX_RETRIES + 1):
        if rate_limiter:
            if not rate_limiter.acquire(timeout=30.0):
                logger.warning("Rate limiter timeout, proceeding anyway")

        try:
            with ExecutionTimer(logger, f"BFAC scan (attempt {attempt + 1})"):
                process = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout + 30,
                )

                combined_output = process.stdout + "\n" + process.stderr
                sanitized = sanitize(combined_output)

                if process.returncode != 0 and not sanitized.strip():
                    last_error = (
                        f"BFAC exited with code {process.returncode}: "
                        f"{sanitize(process.stderr[:500])}"
                    )
                    logger.warning(
                        f"Attempt {attempt + 1} failed: {last_error}"
                    )
                    continue

                findings = parse_bfac_output(sanitized)

                logger.info(
                    f"Found {len(findings)} artifact(s)"
                )

                return ScanResult(
                    target_url=target_url,
                    findings=findings,
                    raw_output=sanitized,
                    success=True,
                    retries=attempt,
                    worker_id=worker_id,
                )

        except subprocess.TimeoutExpired:
            last_error = f"BFAC timed out after {timeout + 30}s"
            logger.warning(f"Attempt {attempt + 1}: {last_error}")
            continue

        except OSError as e:
            last_error = f"Failed to execute BFAC: {e}"
            logger.error(last_error)
            return ScanResult(
                target_url=target_url,
                success=False,
                error=last_error,
                retries=attempt,
                worker_id=worker_id,
            )

        except Exception as e:
            last_error = f"Unexpected error: {e}"
            logger.error(last_error)
            continue

    logger.error(f"All {MAX_RETRIES + 1} attempts failed for {target_url}")
    return ScanResult(
        target_url=target_url,
        success=False,
        error=last_error or "All retries exhausted",
        retries=MAX_RETRIES,
        worker_id=worker_id,
    )
