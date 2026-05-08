"""Strict parsing engine for BFAC output.

Extracts ONLY valid backup file artifact URLs from sanitized BFAC output.
Uses strict regex matching - no fuzzy matching allowed.

VALID artifacts:
- http/https URLs with backup extensions
- Extensions: .bak, .old, .zip, .tar, .gz, .7z, .rar, .sql, .xz, .swp, .tmp, ~

REJECTED:
- %00, %23 encoded payloads
- Fuzzing artifacts
- Partial URLs
- Progress output
- Corrupted terminal strings
"""

import re
from typing import Optional
from urllib.parse import urlparse


# Valid backup file extensions
BACKUP_EXTENSIONS = frozenset({
    ".bak", ".old", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".sql", ".xz", ".swp", ".tmp",
})

# Compound extensions (e.g., .tar.gz, .tar.xz)
COMPOUND_EXTENSIONS = frozenset({
    ".tar.gz", ".tar.xz", ".tar.bz2",
})

# Strict URL extraction pattern
_URL_RE = re.compile(
    r"(https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]+)"
)

# Encoded payload patterns to reject
_ENCODED_PAYLOAD_RE = re.compile(
    r"%00|%23|%0[aAdD]|%2[eE]%2[eE]|%252[eE]"
)

# Fuzzing artifact patterns to reject
_FUZZ_ARTIFACT_RE = re.compile(
    r"FUZZ|fuzz|\{.*\}|<.*>|\.\./|\.\.\\|;|&&|\|"
)

# HTTP status code pattern in BFAC output
_STATUS_RE = re.compile(
    r"(?:status[_ ]?code|HTTP)[:\s]*(\d{3})", re.IGNORECASE
)

# Content length / size pattern in BFAC output
_SIZE_RE = re.compile(
    r"(?:content[_-]?length|size|length)[:\s]*(\d+)", re.IGNORECASE
)


def _has_backup_extension(url: str) -> bool:
    """Check if URL ends with a valid backup file extension."""
    parsed = urlparse(url)
    path = parsed.path.rstrip("/").lower()

    if path.endswith("~"):
        return True

    for ext in COMPOUND_EXTENSIONS:
        if path.endswith(ext):
            return True

    for ext in BACKUP_EXTENSIONS:
        if path.endswith(ext):
            return True

    return False


def _is_valid_url(url: str) -> bool:
    """Validate that a URL is well-formed and not a fuzzing artifact."""
    if not url or len(url) < 10:
        return False

    try:
        parsed = urlparse(url)
    except Exception:
        return False

    if parsed.scheme not in ("http", "https"):
        return False

    if not parsed.netloc or "." not in parsed.netloc:
        return False

    if _ENCODED_PAYLOAD_RE.search(url):
        return False

    if _FUZZ_ARTIFACT_RE.search(url):
        return False

    if len(url) > 2048:
        return False

    return True


def extract_urls(sanitized_text: str) -> list[str]:
    """Extract all valid URLs from sanitized text.

    Args:
        sanitized_text: Clean text output from the sanitizer.

    Returns:
        List of valid, deduplicated URLs.
    """
    if not sanitized_text:
        return []

    raw_urls = _URL_RE.findall(sanitized_text)
    valid_urls: list[str] = []
    seen: set[str] = set()

    for url in raw_urls:
        url = url.rstrip(".,;:)'\"")

        if url in seen:
            continue

        if not _is_valid_url(url):
            continue

        if not _has_backup_extension(url):
            continue

        seen.add(url)
        valid_urls.append(url)

    return valid_urls


def extract_status_code(line: str) -> Optional[int]:
    """Extract HTTP status code from a BFAC output line."""
    match = _STATUS_RE.search(line)
    if match:
        try:
            code = int(match.group(1))
            if 100 <= code <= 599:
                return code
        except (ValueError, IndexError):
            pass
    return None


def extract_size(line: str) -> Optional[int]:
    """Extract content size from a BFAC output line."""
    match = _SIZE_RE.search(line)
    if match:
        try:
            return int(match.group(1))
        except (ValueError, IndexError):
            pass
    return None


def parse_bfac_output(sanitized_text: str) -> list[dict]:
    """Parse sanitized BFAC output into structured findings.

    Processes each line of BFAC output to extract valid backup artifact
    URLs along with their status codes and sizes if available.

    Args:
        sanitized_text: Clean text from the sanitizer module.

    Returns:
        List of finding dicts with keys: url, status, size.
    """
    if not sanitized_text:
        return []

    findings: list[dict] = []
    seen_urls: set[str] = set()
    lines = sanitized_text.split("\n")

    for line in lines:
        urls = extract_urls(line)
        status = extract_status_code(line)
        size = extract_size(line)

        for url in urls:
            if url in seen_urls:
                continue

            seen_urls.add(url)
            finding: dict = {
                "url": url,
                "status": status,
                "size": size,
            }
            findings.append(finding)

    return findings
