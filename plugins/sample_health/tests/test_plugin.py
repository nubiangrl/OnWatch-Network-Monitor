"""
Unit tests for the Sample Health Plugin.
Phase 31.9 – Plugin SDK & Sample Plugins
"""

from __future__ import annotations

import unittest

from plugins.sample_health.plugin import (
    SampleHealthPlugin,
    create_plugin,
)


class SampleHealthPluginTests(unittest.TestCase):

    def test_factory_returns_plugin(self):
        plugin = create_plugin()

        self.assertIsInstance(
            plugin,
            SampleHealthPlugin,
        )

    def test_plugin_id(self):
        plugin = create_plugin()

        self.assertEqual(
            plugin.plugin_id,
            "sample_health",
        )

    def test_health_check(self):
        plugin = create_plugin()

        health = plugin.on_health_check()

        self.assertEqual(
            health["status"],
            "healthy",
        )

        self.assertEqual(
            health["plugin_id"],
            "sample_health",
        )

    def test_echo(self):
        plugin = create_plugin()

        response = plugin.echo("On Watch")

        self.assertEqual(
            response["echo"],
            "On Watch",
        )


if __name__ == "__main__":
    unittest.main()
