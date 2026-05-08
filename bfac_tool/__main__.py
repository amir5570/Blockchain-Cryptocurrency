"""Allow running bfac-tool as a module: python -m bfac_tool"""

from bfac_tool.cli import cli_entry

if __name__ == "__main__":
    cli_entry()
