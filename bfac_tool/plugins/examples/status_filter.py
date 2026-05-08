"""Example plugin: Filter findings by HTTP status code.

Demonstrates a filtering plugin that removes findings
with non-successful HTTP status codes.
"""

from bfac_tool.plugins.base import Plugin


class StatusFilterPlugin(Plugin):
    """Filters findings to only include successful HTTP responses.

    Keeps findings with status codes 200-299 (successful responses)
    and findings where status is unknown (None).
    """

    name = "StatusFilterPlugin"
    description = "Filters findings to only include HTTP 2xx responses"
    version = "1.0.0"

    def process(self, results: list[dict]) -> list[dict]:
        """Filter findings by HTTP status code.

        Args:
            results: List of finding dicts.

        Returns:
            Filtered list containing only successful responses.
        """
        filtered = []
        for finding in results:
            status = finding.get("status")
            if status is None or (200 <= status < 300):
                filtered.append(finding)
        return filtered
