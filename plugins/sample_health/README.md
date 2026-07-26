# Sample Health Plugin

Phase 31.9 reference plugin for the On Watch Network Monitor plugin framework.

## Plugin Information

- Plugin ID: `sample_health`
- Name: `Sample Health Plugin`
- Version: `1.0.0`
- Category: `Monitoring`
- Author: `On Watch Network Monitor`

## Purpose

This plugin is a working example for developers building plugins with the
On Watch Phase 31 Plugin SDK.

It demonstrates:

- Plugin metadata
- Plugin configuration
- Plugin lifecycle hooks
- Health reporting
- Public Plugin API methods
- Plugin loader factory creation
- Package structure
- Basic unit testing

## Package Structure

```text
plugins/sample_health/
├── __init__.py
├── plugin.py
├── plugin.json
├── README.md
└── tests/
    ├── __init__.py
    └── test_plugin.py
