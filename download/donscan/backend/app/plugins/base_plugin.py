"""Plugin base — DonScan"""
from abc import ABC, abstractmethod
from typing import Any, Optional


class BasePlugin(ABC):
    """
    Abstract base class for DonScan plugins.
    All scanner, fingerprint, and report plugins must inherit from this.
    """

    name: str = "unnamed_plugin"
    version: str = "1.0.0"
    description: str = ""
    author: str = "Cysec Don"
    email: str = "cysecdon@gmail.com"

    @abstractmethod
    async def execute(self, target: str, options: Optional[dict] = None) -> Any:
        """Execute the plugin logic."""
        ...

    async def register(self) -> dict[str, Any]:
        """Register the plugin and return its metadata."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
        }

    async def cleanup(self) -> None:
        """Cleanup resources after plugin execution."""
        pass


class PluginRegistry:
    """Registry for managing DonScan plugins."""

    _plugins: dict[str, BasePlugin] = {}

    @classmethod
    def register_plugin(cls, plugin: BasePlugin) -> None:
        """Register a plugin instance."""
        cls._plugins[plugin.name] = plugin

    @classmethod
    def get_plugin(cls, name: str) -> Optional[BasePlugin]:
        """Get a registered plugin by name."""
        return cls._plugins.get(name)

    @classmethod
    def list_plugins(cls) -> list[dict]:
        """List all registered plugins with their metadata."""
        return [
            {"name": p.name, "version": p.version, "description": p.description}
            for p in cls._plugins.values()
        ]

    @classmethod
    def unregister_plugin(cls, name: str) -> None:
        """Unregister a plugin by name."""
        cls._plugins.pop(name, None)

    @classmethod
    def clear(cls) -> None:
        """Clear all registered plugins (useful for testing)."""
        cls._plugins.clear()
