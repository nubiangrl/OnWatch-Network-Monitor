"""
Sample Health Plugin
Phase 31.9 - Plugin SDK & Sample Plugins

This package provides the reference implementation for developing
On Watch Network Monitor plugins.
"""

from .plugin import (
    PLUGIN_METADATA,
    DEFAULT_CONFIG,
    SampleHealthPlugin,
    create_plugin,
)

__all__ = [
    "PLUGIN_METADATA",
    "DEFAULT_CONFIG",
    "SampleHealthPlugin",
    "create_plugin",
]
