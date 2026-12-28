"""The Claude Code plugin is only two files, so nothing else would notice when they fall behind the package."""

import json
from pathlib import Path

from dishdoctor import __version__

ROOT = Path(__file__).parent.parent


def test_the_plugin_matches_the_package():
    plugin = json.loads((ROOT / ".claude-plugin/plugin.json").read_text())
    [listed] = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())["plugins"]
    assert plugin["version"] == __version__  # Claude Code only updates a plugin when this changes
    assert plugin["name"] == listed["name"] == "dishdoctor" and plugin["description"] == listed["description"]
    assert plugin["mcpServers"]["dishdoctor"]["args"][-2:] == ["dishdoctor", "mcp"]
    assert (ROOT / "skills/dishdoctor/SKILL.md").exists()
