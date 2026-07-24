"""
Plugin framework package for On Watch Network Monitor.

This package provides the shared interfaces and metadata structures used by
the Phase 31 plugin architecture.
"""

from plugins.base_plugin import BasePlugin, PluginContext, PluginLifecycleError
from plugins.plugin_metadata import PluginMetadata, PluginVersion

__all__ = [
    "BasePlugin",
    "PluginContext",
    "PluginLifecycleError",
    "PluginMetadata",
    "PluginVersion",
]
