"""CLI interface for bfac-tool.

Provides the main command-line interface using argparse with subcommands.
Supports the 'scan' subcommand for running BFAC scans against targets.

Usage:
    bfac-tool scan -u https://example.com https://example2.com
    bfac-tool scan -u https://example.com -l 4 -t 180 --workers 10
    bfac-tool scan -u https://example.com --rate-limit 5.0 --debug
"""

import argparse
import sys
import time
from datetime import datetime, timezone

from bfac_tool import __version__
from bfac_tool.core.queue_manager import ScanQueue
from bfac_tool.core.storage import StorageManager
from bfac_tool.plugins.base import PluginManager
from bfac_tool.utils.logging_config import setup_logging, get_logger


logger = get_logger("cli")


def _build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with all subcommands and options."""
    parser = argparse.ArgumentParser(
        prog="bfac-tool",
        description=(
            "Production-grade Security Recon CLI for Backup File Artifact Discovery. "
            "Uses BFAC as the underlying scanning engine."
        ),
        epilog=(
            "Examples:\n"
            "  bfac-tool scan -u https://example.com\n"
            "  bfac-tool scan -u https://example.com https://example2.com --workers 10\n"
            "  bfac-tool scan -u https://example.com -l 4 -t 180 --rate-limit 5.0\n"
            "  bfac-tool scan -u https://example.com --plugin bfac_tool.plugins.examples.json_export\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run BFAC backup file discovery scan",
        description="Scan one or more URLs for backup file artifacts using BFAC.",
    )

    scan_parser.add_argument(
        "-u", "--urls",
        nargs="+",
        required=True,
        metavar="URL",
        help="Target URL(s) to scan (one or more)",
    )

    scan_parser.add_argument(
        "-l", "--level",
        type=int,
        default=3,
        choices=[1, 2, 3, 4],
        help="Scan depth level (1-4, default: 3)",
    )

    scan_parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=120,
        help="Per-target timeout in seconds (default: 120)",
    )

    scan_parser.add_argument(
        "-p", "--path",
        type=str,
        default=None,
        metavar="BFAC_PATH",
        help="Custom path to BFAC executable",
    )

    scan_parser.add_argument(
        "--workers",
        type=int,
        default=5,
        help="Number of parallel worker processes (default: 5)",
    )

    scan_parser.add_argument(
        "--rate-limit",
        type=float,
        default=0,
        metavar="RPS",
        help="Rate limit in requests per second (0 = unlimited, default: 0)",
    )

    scan_parser.add_argument(
        "--output-dir",
        type=str,
        default="results",
        metavar="DIR",
        help="Output directory for results (default: results)",
    )

    scan_parser.add_argument(
        "--plugin",
        action="append",
        default=[],
        metavar="MODULE",
        help="Plugin module path to load (can be specified multiple times)",
    )

    scan_parser.add_argument(
        "--plugin-dir",
        type=str,
        default=None,
        metavar="DIR",
        help="Directory to load plugins from",
    )

    scan_parser.add_argument(
        "--debug",
        action="store_true",
        default=False,
        help="Enable debug logging",
    )

    return parser


def _run_scan(args: argparse.Namespace) -> int:
    """Execute the scan command.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code (0 = success, 1 = partial failure, 2 = total failure).
    """
    setup_logging(debug=args.debug)

    logger.info(f"bfac-tool v{__version__} starting scan")
    logger.info(f"Targets: {len(args.urls)} URL(s)")
    logger.info(f"Workers: {args.workers}, Level: {args.level}, Timeout: {args.timeout}s")

    if args.rate_limit > 0:
        logger.info(f"Rate limit: {args.rate_limit} req/s")

    plugin_manager = PluginManager()
    for plugin_module in args.plugin:
        plugin_manager.load_from_module(plugin_module)
    if args.plugin_dir:
        plugin_manager.load_from_directory(args.plugin_dir)

    if plugin_manager.plugins:
        logger.info(f"Loaded {len(plugin_manager.plugins)} plugin(s)")

    storage = StorageManager(base_dir=args.output_dir)

    queue = ScanQueue(
        num_workers=args.workers,
        rate_limit=args.rate_limit,
    )

    start_time = time.monotonic()

    try:
        results = queue.run_scan(
            urls=args.urls,
            level=args.level,
            timeout=args.timeout,
            bfac_path=args.path,
        )
    except KeyboardInterrupt:
        logger.warning("Scan interrupted by user")
        queue.shutdown()
        return 130
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        return 2

    elapsed = time.monotonic() - start_time

    successful = [r for r in results if r.success]
    failed = [r for r in results if not r.success]
    total_findings = 0

    for result in successful:
        if result.findings:
            findings_data = [
                {
                    "url": f.get("url", ""),
                    "status": f.get("status"),
                    "size": f.get("size"),
                }
                for f in result.findings
            ]

            if plugin_manager.plugins:
                findings_data = plugin_manager.run_all(findings_data)

            storage.save_findings(
                target_url=result.target_url,
                findings=findings_data,
                worker_id=result.worker_id,
            )
            total_findings += len(findings_data)

    scan_metadata = {
        "version": __version__,
        "level": args.level,
        "timeout": args.timeout,
        "workers": args.workers,
        "rate_limit": args.rate_limit,
        "elapsed_seconds": round(elapsed, 2),
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    storage.save_scan_summary(results, scan_metadata)

    logger.info("=" * 60)
    logger.info("SCAN COMPLETE")
    logger.info(f"  Targets scanned: {len(results)}")
    logger.info(f"  Successful: {len(successful)}")
    logger.info(f"  Failed: {len(failed)}")
    logger.info(f"  Total findings: {total_findings}")
    logger.info(f"  Duration: {elapsed:.2f}s")
    logger.info(f"  Results saved to: {storage.base_dir.resolve()}")
    logger.info("=" * 60)

    if failed:
        for r in failed:
            logger.warning(f"  FAILED: {r.target_url} - {r.error}")

    if failed and not successful:
        return 2
    if failed:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point.

    Args:
        argv: Command-line arguments. Defaults to sys.argv[1:].

    Returns:
        Exit code.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "scan":
        return _run_scan(args)

    parser.print_help()
    return 0


def cli_entry() -> None:
    """Entry point for console_scripts (pyproject.toml)."""
    sys.exit(main())


if __name__ == "__main__":
    cli_entry()
