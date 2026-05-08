"""Output sanitizer module.

Cleans all BFAC terminal output before parsing:
- Removes ANSI escape sequences
- Removes backspace characters
- Removes terminal overwrite artifacts
- Removes progress indicators
- Normalizes whitespace
- Removes binary/control characters
"""

import re


# ANSI escape sequence pattern (covers CSI, OSC, and other sequences)
_ANSI_ESCAPE_RE = re.compile(
    r"(\x1b\[[0-9;]*[a-zA-Z]"  # CSI sequences
    r"|\x1b\][^\x07]*\x07"      # OSC sequences
    r"|\x1b[()][AB012]"         # Character set selection
    r"|\x1b[>=<]"               # Keypad mode
    r"|\x1b\[?\d*[hl]"         # Mode set/reset
    r"|\x1b.)"                  # Any other 2-char escape
)

# Backspace characters and overwrite artifacts
_BACKSPACE_RE = re.compile(r"[^\x08]\x08|\x08")

# Carriage return followed by content (terminal line overwrite)
_CR_OVERWRITE_RE = re.compile(r"\r[^\n]")

# Progress indicators: percentages, loading bars, spinners
_PROGRESS_RE = re.compile(
    r"\d+%"                     # Percentage
    r"|(?<!\w)[|/\\-]{3,}(?!\w)"  # Spinner characters (3+ to avoid URL paths)
    r"|\[[-=#\s]*\]"           # Progress bars [====  ]
    r"|\.{4,}"                 # Ellipsis patterns (4+ dots)
    r"|\u2588+"                # Block characters
    r"|\u2591+"                # Light shade
    r"|\u2592+"                # Medium shade
    r"|\u2593+"                # Dark shade
)

# Control characters (except newline, tab, carriage return)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Multiple whitespace normalization (preserving newlines)
_MULTI_SPACE_RE = re.compile(r"[^\S\n]+")

# Multiple blank lines
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")


def remove_ansi_escapes(text: str) -> str:
    """Remove all ANSI escape sequences from text."""
    return _ANSI_ESCAPE_RE.sub("", text)


def remove_backspaces(text: str) -> str:
    """Remove backspace characters and the characters they erase."""
    result = text
    while "\x08" in result:
        prev = result
        result = _BACKSPACE_RE.sub("", result)
        if result == prev:
            result = result.replace("\x08", "")
            break
    return result


def remove_cr_overwrites(text: str) -> str:
    """Remove carriage return line overwrites (terminal progress updates)."""
    lines = text.split("\n")
    cleaned = []
    for line in lines:
        if "\r" in line:
            parts = line.split("\r")
            line = parts[-1]
        cleaned.append(line)
    return "\n".join(cleaned)


def remove_progress_indicators(text: str) -> str:
    """Remove progress indicators, loading bars, and spinners."""
    return _PROGRESS_RE.sub("", text)


def remove_control_characters(text: str) -> str:
    """Remove binary and control characters (preserving newlines and tabs)."""
    return _CONTROL_CHARS_RE.sub("", text)


def normalize_whitespace(text: str) -> str:
    """Normalize multiple spaces to single space, collapse blank lines."""
    text = _MULTI_SPACE_RE.sub(" ", text)
    text = _MULTI_NEWLINE_RE.sub("\n\n", text)
    return text.strip()


def sanitize(raw_output: str) -> str:
    """Full sanitization pipeline for BFAC output.

    Applies all cleaning steps in the correct order to produce
    clean, parseable text output.

    Args:
        raw_output: Raw terminal output from BFAC subprocess.

    Returns:
        Clean text with all terminal artifacts removed.
    """
    if not raw_output:
        return ""

    text = raw_output
    text = remove_ansi_escapes(text)
    text = remove_backspaces(text)
    text = remove_cr_overwrites(text)
    text = remove_progress_indicators(text)
    text = remove_control_characters(text)
    text = normalize_whitespace(text)

    return text
