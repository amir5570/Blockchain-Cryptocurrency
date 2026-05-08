"""Plugin system for bfac-tool.

Provides a base plugin interface and dynamic loading support for:
- Post-processing of scan results
- Enrichment of findings
- Export extensions
- Custom filtering
"""

import importlib
import importlib.util
import os
from abc import ABC, abstractmethod
from pathlib import Path

from bfac_tool.utils.logging_config import get_logger


logger = get_logger("plugins")


class Plugin(ABC):
    """Base class for all bfac-tool plugins.

    All plugins must inherit from this class and implement
    the process() method.

    Attributes:
        name: Human-readable plugin name.
        description: Brief description of plugin functionality.
        version: Plugin version string.
    """

    name: str = "BasePlugin"
    description: str = ""
    version: str = "1.0.0"

    @abstractmethod
    def process(self, results: list[dict]) -> list[dict]:
        """Process scan results.

        This is the main plugin entry point. Receives the full list
        of findings and must return a (possibly modified) list.

        Args:
            results: List of finding dicts with standard schema.

        Returns:
            Processed list of finding dicts.
        """
        ...

    def initialize(self) -> None:
        """Optional initialization hook called before processing."""

    def cleanup(self) -> None:
        """Optional cleanup hook called after processing."""

    def __repr__(self) -> str:
        return f"<Plugin: {self.name} v{self.version}>"


class PluginManager:
    """Manages plugin discovery, loading, and execution.

    Supports loading plugins from:
    - Python module paths (dotted notation)
    - File paths (.py files)
    - Plugin directories
    """

    def __init__(self) -> None:
        self._plugins: list[Plugin] = []

    @property
    def plugins(self) -> list[Plugin]:
        """List of currently loaded plugins."""
        return list(self._plugins)

    def register(self, plugin: Plugin) -> None:
        """Register a plugin instance.

        Args:
            plugin: Plugin instance to register.

        Raises:
            TypeError: If plugin doesn't inherit from Plugin.
        """
        if not isinstance(plugin, Plugin):
            raise TypeError(
                f"Expected Plugin instance, got {type(plugin).__name__}"
            )

        self._plugins.append(plugin)
        logger.info(f"Registered plugin: {plugin}")

    def load_from_module(self, module_path: str) -> None:
        """Load a plugin from a Python module path.

        The module must contain a class that inherits from Plugin.

        Args:
            module_path: Dotted module path (e.g., 'bfac_tool.plugins.examples.json_export').
        """
        try:
            module = importlib.import_module(module_path)
        except ImportError as e:
            logger.error(f"Failed to import plugin module '{module_path}': {e}")
            return

        self._discover_plugins_in_module(module, module_path)

    def load_from_file(self, filepath: str) -> None:
        """Load a plugin from a Python file.

        Args:
            filepath: Path to the .py file containing a Plugin subclass.
        """
        path = Path(filepath)
        if not path.exists() or not path.suffix == ".py":
            logger.error(f"Invalid plugin file: {filepath}")
            return

        module_name = f"bfac_plugin_{path.stem}"
        spec = importlib.util.spec_from_file_location(module_name, str(path))
        if spec is None or spec.loader is None:
            logger.error(f"Could not create module spec for: {filepath}")
            return

        try:
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            logger.error(f"Failed to load plugin from '{filepath}': {e}")
            return

        self._discover_plugins_in_module(module, filepath)

    def load_from_directory(self, directory: str) -> None:
        """Load all plugins from a directory.

        Scans for .py files and loads any Plugin subclasses found.

        Args:
            directory: Path to plugin directory.
        """
        dir_path = Path(directory)
        if not dir_path.is_dir():
            logger.error(f"Plugin directory not found: {directory}")
            return

        for py_file in sorted(dir_path.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            self.load_from_file(str(py_file))

    def _discover_plugins_in_module(self, module: object, source: str) -> None:
        """Discover and register Plugin subclasses in a module.

        Args:
            module: Loaded Python module.
            source: Source path/name for logging.
        """
        found = False
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if (
                isinstance(attr, type)
                and issubclass(attr, Plugin)
                and attr is not Plugin
            ):
                try:
                    instance = attr()
                    self.register(instance)
                    found = True
                except Exception as e:
                    logger.error(
                        f"Failed to instantiate plugin {attr_name} "
                        f"from {source}: {e}"
                    )

        if not found:
            logger.warning(f"No plugins found in: {source}")

    def run_all(self, results: list[dict]) -> list[dict]:
        """Run all registered plugins sequentially.

        Each plugin receives the output of the previous plugin.

        Args:
            results: Initial list of finding dicts.

        Returns:
            Processed results after all plugins have run.
        """
        current = results

        for plugin in self._plugins:
            try:
                logger.info(f"Running plugin: {plugin.name}")
                plugin.initialize()
                current = plugin.process(current)
                plugin.cleanup()
                logger.info(
                    f"Plugin {plugin.name} completed: "
                    f"{len(current)} result(s)"
                )
            except Exception as e:
                logger.error(
                    f"Plugin {plugin.name} failed: {e}. "
                    f"Continuing with previous results."
                )

        return current
