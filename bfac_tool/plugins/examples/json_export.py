"""Example plugin: JSON export with additional metadata.

Demonstrates the plugin interface by enriching findings
with extra classification metadata.
"""

from bfac_tool.plugins.base import Plugin


class JsonExportPlugin(Plugin):
    """Enriches findings with backup file classification.

    Adds a 'category' field based on the backup file extension,
    classifying findings into groups like 'archive', 'database',
    'editor_swap', etc.
    """

    name = "JsonExportPlugin"
    description = "Enriches findings with backup file classification metadata"
    version = "1.0.0"

    EXTENSION_CATEGORIES = {
        ".bak": "backup",
        ".old": "backup",
        ".zip": "archive",
        ".tar": "archive",
        ".gz": "archive",
        ".7z": "archive",
        ".rar": "archive",
        ".xz": "archive",
        ".sql": "database",
        ".swp": "editor_swap",
        ".tmp": "temporary",
    }

    def process(self, results: list[dict]) -> list[dict]:
        """Add category classification to each finding.

        Args:
            results: List of finding dicts.

        Returns:
            Enriched findings with 'category' field.
        """
        enriched = []
        for finding in results:
            url = finding.get("url", "")
            category = self._classify(url)
            enriched_finding = {**finding, "category": category}
            enriched.append(enriched_finding)
        return enriched

    def _classify(self, url: str) -> str:
        """Classify a URL by its backup file extension.

        Args:
            url: The artifact URL.

        Returns:
            Category string.
        """
        url_lower = url.lower().rstrip("/")

        if url_lower.endswith("~"):
            return "editor_backup"

        for ext, category in self.EXTENSION_CATEGORIES.items():
            if url_lower.endswith(ext):
                return category

        return "unknown"
