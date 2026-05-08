# bfac-tool

**Production-grade Security Recon CLI for Backup File Artifact Discovery**

A modular, scalable CLI tool that leverages [BFAC](https://github.com/mazen160/bfac) to discover backup file artifacts across multiple targets with parallel execution, structured output, and plugin support.

---

## Architecture

```
bfac_tool/
├── __init__.py              # Package metadata
├── __main__.py              # python -m bfac_tool entry point
├── cli.py                   # CLI layer (argparse with subcommands)
├── core/
│   ├── __init__.py
│   ├── engine.py            # Execution engine (subprocess, retry logic)
│   ├── queue_manager.py     # Queue-based job distribution (multiprocessing)
│   └── storage.py           # Storage manager (per-domain JSON output)
├── plugins/
│   ├── __init__.py
│   ├── base.py              # Plugin base class and plugin manager
│   └── examples/
│       ├── __init__.py
│       ├── json_export.py   # Example: backup file classification
│       └── status_filter.py # Example: HTTP status filtering
└── utils/
    ├── __init__.py
    ├── logging_config.py    # Structured logging with worker context
    ├── parser.py            # Strict parsing engine (regex-based)
    ├── rate_limiter.py      # Token bucket rate limiter
    └── sanitizer.py         # Output sanitization pipeline
```

### Module Responsibilities

| Module | Purpose |
|--------|---------|
| `cli.py` | Argument parsing, subcommand routing, orchestration |
| `core/engine.py` | Subprocess execution of BFAC, retry logic, failure isolation |
| `core/queue_manager.py` | Multiprocessing queue, worker lifecycle, backpressure |
| `core/storage.py` | Per-domain JSON output, deduplication, atomic writes |
| `plugins/base.py` | Plugin interface, dynamic loading, plugin pipeline |
| `utils/sanitizer.py` | ANSI removal, control char cleanup, whitespace normalization |
| `utils/parser.py` | Strict URL extraction, extension validation, artifact rejection |
| `utils/rate_limiter.py` | Token bucket algorithm, thread-safe, configurable rate |
| `utils/logging_config.py` | Structured logging with worker ID and execution timing |

---

## Installation

```bash
# From the project root
pip install -e .

# Or run directly
python -m bfac_tool
```

**Prerequisite:** [BFAC](https://github.com/mazen160/bfac) must be installed and accessible in your PATH, or specify its path with `-p`.

---

## CLI Usage

### Basic Scan

```bash
# Single target
bfac-tool scan -u https://example.com

# Multiple targets
bfac-tool scan -u https://example.com https://example2.com https://example3.com
```

### Advanced Options

```bash
# Custom workers, level, and timeout
bfac-tool scan -u https://example.com -l 4 -t 180 --workers 10

# With rate limiting (5 requests per second)
bfac-tool scan -u https://example.com --rate-limit 5.0

# Custom BFAC path
bfac-tool scan -u https://example.com -p /opt/bfac/bfac

# Custom output directory
bfac-tool scan -u https://example.com --output-dir /tmp/scan_results

# Debug mode
bfac-tool scan -u https://example.com --debug
```

### With Plugins

```bash
# Load a built-in plugin
bfac-tool scan -u https://example.com --plugin bfac_tool.plugins.examples.json_export

# Load multiple plugins
bfac-tool scan -u https://example.com \
    --plugin bfac_tool.plugins.examples.json_export \
    --plugin bfac_tool.plugins.examples.status_filter

# Load plugins from a directory
bfac-tool scan -u https://example.com --plugin-dir /path/to/my/plugins
```

### Large-Scale Scanning

```bash
# 500 targets with 20 workers and rate limiting
bfac-tool scan \
    -u $(cat targets.txt) \
    --workers 20 \
    --rate-limit 10.0 \
    -l 3 \
    -t 120
```

---

## Output Format

Results are saved per-domain in `results/<domain>/backup_artifacts.json`:

```json
[
  {
    "url": "https://example.com/config.bak",
    "status": 200,
    "size": 1234,
    "tool": "BFAC",
    "worker_id": "worker-003",
    "timestamp": "2024-01-15T10:30:00.000000+00:00"
  }
]
```

A scan summary is saved to `results/scan_summary.json`:

```json
{
  "scan_metadata": {
    "version": "1.0.0",
    "level": 3,
    "workers": 5,
    "rate_limit": 5.0,
    "elapsed_seconds": 45.32
  },
  "total_targets": 10,
  "successful": 9,
  "failed": 1,
  "total_findings": 23
}
```

---

## Writing Plugins

Create a class that inherits from `Plugin` and implements the `process()` method:

```python
from bfac_tool.plugins.base import Plugin


class MyCustomPlugin(Plugin):
    name = "MyPlugin"
    description = "Custom post-processing plugin"
    version = "1.0.0"

    def process(self, results: list[dict]) -> list[dict]:
        # Filter, enrich, transform, or export results
        return [r for r in results if r.get("status") == 200]
```

Load it with:
```bash
bfac-tool scan -u https://example.com --plugin my_module.MyCustomPlugin
```

Or place `.py` files in a directory and use `--plugin-dir`.

---

## All CLI Options

```
usage: bfac-tool scan [-h] -u URL [URL ...] [-l {1,2,3,4}] [-t TIMEOUT]
                      [-p BFAC_PATH] [--workers WORKERS] [--rate-limit RPS]
                      [--output-dir DIR] [--plugin MODULE] [--plugin-dir DIR]
                      [--debug]

Options:
  -u, --urls URL [URL ...]   Target URL(s) to scan (required)
  -l, --level {1,2,3,4}      Scan depth level (default: 3)
  -t, --timeout TIMEOUT       Per-target timeout in seconds (default: 120)
  -p, --path BFAC_PATH       Custom path to BFAC executable
  --workers WORKERS           Parallel worker processes (default: 5)
  --rate-limit RPS            Requests per second limit (default: unlimited)
  --output-dir DIR            Output directory (default: results)
  --plugin MODULE             Plugin module to load (repeatable)
  --plugin-dir DIR            Plugin directory to scan
  --debug                     Enable debug logging
```

---

## Design Decisions

- **Subprocess isolation**: Each BFAC invocation runs in its own subprocess with no `shell=True`, preventing injection attacks.
- **Output sanitization**: A multi-stage pipeline strips ANSI escapes, control characters, progress bars, and other terminal artifacts before any parsing occurs.
- **Strict parsing**: Only URLs with known backup file extensions are accepted. Encoded payloads (`%00`, `%23`) and fuzzing artifacts are explicitly rejected.
- **Token bucket rate limiting**: Thread-safe rate limiter shared across all workers to prevent target flooding.
- **Atomic writes**: Results are written via temp-file + rename to prevent corruption from crashes or interrupts.
- **Plugin pipeline**: Plugins process results sequentially, each receiving the output of the previous plugin, enabling composable transformations.
