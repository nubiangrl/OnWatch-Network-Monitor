"""
Plugin metadata models for On Watch Network Monitor.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional, Tuple


@dataclass(frozen=True, order=True)
class PluginVersion:
    """Simple semantic version representation."""

    major: int
    minor: int = 0
    patch: int = 0
    label: str = ""

    @classmethod
    def parse(cls, value: str | "PluginVersion") -> "PluginVersion":
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            raise TypeError("Version must be a string or PluginVersion.")
        text = value.strip()
        if not text:
            raise ValueError("Version cannot be empty.")
        if "-" in text:
            version_text, label = text.split("-", 1)
        else:
            version_text, label = text, ""
        parts = version_text.split(".")
        if len(parts) > 3:
            raise ValueError("Version must contain at most three numeric parts.")
        nums = [int(p) for p in parts]
        while len(nums) < 3:
            nums.append(0)
        return cls(nums[0], nums[1], nums[2], label)

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        return f"{base}-{self.label}" if self.label else base


@dataclass(frozen=True)
class PluginMetadata:
    """Immutable metadata describing a plugin."""

    plugin_id: str
    name: str
    version: PluginVersion
    description: str = ""
    author: str = ""
    dependencies: Tuple[str, ...] = field(default_factory=tuple)
    optional_dependencies: Tuple[str, ...] = field(default_factory=tuple)
    tags: Tuple[str, ...] = field(default_factory=tuple)
    minimum_app_version: Optional[str] = None
    maximum_app_version: Optional[str] = None
    homepage: Optional[str] = None
    license: Optional[str] = None

    def __post_init__(self):
        pid = self.plugin_id.strip().lower().replace(" ", "_")
        if not pid:
            raise ValueError("plugin_id cannot be empty.")
        object.__setattr__(self, "plugin_id", pid)
        if not self.name.strip():
            raise ValueError("Plugin name cannot be empty.")
        object.__setattr__(self, "version", PluginVersion.parse(self.version))
        object.__setattr__(self, "dependencies", tuple(dict.fromkeys(self.dependencies)))
        object.__setattr__(self, "optional_dependencies", tuple(dict.fromkeys(self.optional_dependencies)))
        object.__setattr__(self, "tags", tuple(sorted({t.strip().lower() for t in self.tags if t.strip()})))

    def to_dict(self) -> Mapping[str, object]:
        return {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": str(self.version),
            "description": self.description,
            "author": self.author,
            "dependencies": self.dependencies,
            "optional_dependencies": self.optional_dependencies,
            "tags": self.tags,
            "minimum_app_version": self.minimum_app_version,
            "maximum_app_version": self.maximum_app_version,
            "homepage": self.homepage,
            "license": self.license,
        }
