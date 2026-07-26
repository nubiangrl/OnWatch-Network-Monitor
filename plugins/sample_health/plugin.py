"""
Sample Health Plugin
Phase 31.9 - Plugin SDK & Sample Plugins

Reference implementation for creating an On Watch Network Monitor plugin
using the existing Phase 31 BasePlugin and PluginMetadata classes.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping

from plugins.base_plugin import BasePlugin, PluginContext
from plugins.plugin_metadata import PluginMetadata


PLUGIN_METADATA = {
    "plugin_id": "sample_health",
    "name": "Sample Health Plugin",
    "version": "1.0.0",
    "author": "On Watch Network Monitor",
    "description": "Reference plugin demonstrating the Phase 31.9 Plugin SDK.",
    "category": "Monitoring",
    "minimum_core_version": "1.0.0",
    "capabilities": [
        "health.reporting",
        "sample.demonstration",
    ],
    "required_plugins": [],
    "optional_plugins": [],
}

DEFAULT_CONFIG = {
    "enabled": True,
    "message": "Sample plugin is operational.",
}


class SampleHealthPlugin(BasePlugin):
    """Safe reference plugin for Phase 31.9 development."""

    api_methods = (
        "get_status",
        "echo",
    )

    def __init__(
        self,
        config: Mapping[str, Any] | None = None,
    ) -> None:
        merged_config = dict(DEFAULT_CONFIG)

        if config:
            merged_config.update(dict(config))

        metadata = PluginMetadata(
            plugin_id=PLUGIN_METADATA["plugin_id"],
            name=PLUGIN_METADATA["name"],
            version=PLUGIN_METADATA["version"],
            description=PLUGIN_METADATA["description"],
            author=PLUGIN_METADATA["author"],
            dependencies=tuple(
                PLUGIN_METADATA.get("required_plugins", [])
            ),
            optional_dependencies=tuple(
                PLUGIN_METADATA.get("optional_plugins", [])
            ),
            tags=tuple(
                PLUGIN_METADATA.get("capabilities", [])
            ),
            minimum_app_version=PLUGIN_METADATA.get(
                "minimum_core_version"
            ),
        )

        super().__init__(
            metadata=metadata,
            config=merged_config,
        )

    def on_load(
        self,
        context: PluginContext,
    ) -> None:
        """Allocate plugin resources."""

        self.logger.info(
            "Loaded sample plugin %s.",
            self.plugin_id,
        )

    def on_start(self) -> None:
        """Start plugin activity."""

        self.logger.info(
            "Started sample plugin %s.",
            self.plugin_id,
        )

    def on_stop(self) -> None:
        """Stop plugin activity."""

        self.logger.info(
            "Stopped sample plugin %s.",
            self.plugin_id,
        )

    def on_unload(self) -> None:
        """Release plugin resources."""

        self.logger.info(
            "Unloaded sample plugin %s.",
            self.plugin_id,
        )

    def on_health_check(self) -> Dict[str, Any]:
        """Return the current plugin health payload."""

        return {
            "status": "healthy",
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "running": self.is_running,
            "state": self.state.value,
            "message": self.config.get(
                "message",
                DEFAULT_CONFIG["message"],
            ),
        }

    def get_status(self) -> Dict[str, Any]:
        """Public Plugin API method returning plugin status."""

        return self.on_health_check()

    def echo(self, value: Any) -> Dict[str, Any]:
        """Public Plugin API method returning the supplied value."""

        return {
            "plugin_id": self.plugin_id,
            "echo": value,
        }


def create_plugin(
    config: Mapping[str, Any] | None = None,
) -> SampleHealthPlugin:
    """Factory entry point used by the Phase 31 Plugin Loader."""

    return SampleHealthPlugin(config=config)
