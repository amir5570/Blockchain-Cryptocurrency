"""Storage manager for persisting scan results.

Handles structured JSON output:
- Per-domain result directories
- Deduplication of findings
- Incremental safe writes (atomic via temp file)
- Structured JSON output format
"""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from bfac_tool.utils.logging_config import get_logger


logger = get_logger("storage")


def _extract_domain(url: str) -> str:
    """Extract domain from URL, sanitizing for filesystem use.

    Args:
        url: Target URL.

    Returns:
        Filesystem-safe domain string.
    """
    try:
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
    except Exception:
        domain = url

    domain = domain.split(":")[0]
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in domain)
    return safe.strip("._") or "unknown"


def _format_finding(
    finding: dict,
    worker_id: str = "",
    timestamp: Optional[str] = None,
) -> dict:
    """Format a finding into the standard output schema.

    Args:
        finding: Raw finding dict from parser.
        worker_id: Worker that produced the finding.
        timestamp: ISO timestamp. Auto-generated if not provided.

    Returns:
        Formatted finding dict.
    """
    return {
        "url": finding.get("url", ""),
        "status": finding.get("status"),
        "size": finding.get("size"),
        "tool": "BFAC",
        "worker_id": worker_id,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
    }


def _deduplicate(findings: list[dict]) -> list[dict]:
    """Remove duplicate findings based on URL.

    Args:
        findings: List of finding dicts.

    Returns:
        Deduplicated list preserving first occurrence.
    """
    seen: set[str] = set()
    unique: list[dict] = []

    for finding in findings:
        url = finding.get("url", "")
        if url and url not in seen:
            seen.add(url)
            unique.append(finding)

    return unique


def _safe_write_json(filepath: Path, data: object) -> None:
    """Atomically write JSON data to a file.

    Uses a temporary file + rename for crash safety.

    Args:
        filepath: Destination file path.
        data: JSON-serializable data.
    """
    filepath.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(
        dir=str(filepath.parent),
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2, default=str)
            f.write("\n")
        os.replace(tmp_path, str(filepath))
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _load_existing(filepath: Path) -> list[dict]:
    """Load existing findings from a JSON file.

    Args:
        filepath: Path to existing results file.

    Returns:
        List of existing findings, or empty list if file doesn't exist.
    """
    if not filepath.exists():
        return []

    try:
        with open(filepath) as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and "findings" in data:
            return data["findings"]
    except (json.JSONDecodeError, OSError) as e:
        logger.warning(f"Could not load existing results: {e}")

    return []


class StorageManager:
    """Manages persistence of scan results to the filesystem.

    Args:
        base_dir: Base directory for results. Defaults to './results'.
    """

    def __init__(self, base_dir: str = "results") -> None:
        self._base_dir = Path(base_dir)
        self._base_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Storage initialized at: {self._base_dir.resolve()}")

    def save_findings(
        self,
        target_url: str,
        findings: list[dict],
        worker_id: str = "",
    ) -> Path:
        """Save findings for a target URL.

        Merges with existing findings if present, deduplicates,
        and writes atomically.

        Args:
            target_url: The scanned URL.
            findings: List of raw finding dicts from parser.
            worker_id: Worker that produced the findings.

        Returns:
            Path to the saved results file.
        """
        domain = _extract_domain(target_url)
        domain_dir = self._base_dir / domain
        filepath = domain_dir / "backup_artifacts.json"

        timestamp = datetime.now(timezone.utc).isoformat()
        formatted = [
            _format_finding(f, worker_id=worker_id, timestamp=timestamp)
            for f in findings
        ]

        existing = _load_existing(filepath)
        merged = existing + formatted
        deduplicated = _deduplicate(merged)

        _safe_write_json(filepath, deduplicated)

        logger.info(
            f"Saved {len(formatted)} finding(s) for {domain} "
            f"({len(deduplicated)} total after dedup)"
        )

        return filepath

    def save_scan_summary(
        self,
        results: list,
        scan_metadata: Optional[dict] = None,
    ) -> Path:
        """Save a summary of the entire scan session.

        Args:
            results: List of ScanResult objects.
            scan_metadata: Additional metadata about the scan.

        Returns:
            Path to the summary file.
        """
        summary = {
            "scan_metadata": scan_metadata or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_targets": len(results),
            "successful": sum(1 for r in results if r.success),
            "failed": sum(1 for r in results if not r.success),
            "total_findings": sum(len(r.findings) for r in results),
            "targets": [],
        }

        for result in results:
            target_info = {
                "url": result.target_url,
                "success": result.success,
                "findings_count": len(result.findings),
                "retries": result.retries,
                "worker_id": result.worker_id,
            }
            if result.error:
                target_info["error"] = result.error
            summary["targets"].append(target_info)

        filepath = self._base_dir / "scan_summary.json"
        _safe_write_json(filepath, summary)

        logger.info(f"Scan summary saved to {filepath}")
        return filepath

    @property
    def base_dir(self) -> Path:
        """Get the base results directory path."""
        return self._base_dir
