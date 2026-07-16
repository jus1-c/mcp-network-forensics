from __future__ import annotations

import hashlib
import json
from pathlib import Path

from mcp_network_forensics.plugins.runner import PluginRunner


def test_plugin_manifest_and_jsonl_execution(tmp_path: Path):
    plugin_dir = tmp_path / "echo"
    plugin_dir.mkdir()
    entrypoint = plugin_dir / "run.py"
    entrypoint.write_text(
        "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({'ok': json.loads(sys.stdin.readline())['ok']}))\n",
        encoding="utf-8",
    )
    entrypoint.chmod(0o755)
    digest = hashlib.sha256(entrypoint.read_bytes()).hexdigest()
    (plugin_dir / "manifest.json").write_text(
        json.dumps(
            {
                "plugin_id": "echo",
                "version": "1",
                "entrypoint": "run.py",
                "sha256": digest,
            }
        ),
        encoding="utf-8",
    )
    result = PluginRunner(tmp_path).run("echo", {"ok": True})
    assert result == {"ok": True}
