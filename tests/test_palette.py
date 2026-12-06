import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(sys.platform == "darwin", "macOS Rex app layout")
class PaletteStart(unittest.TestCase):
    def test_detached_share_finds_rex_without_shell_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            rex = home / (
                "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/"
                "Rex Server.app/Contents/MacOS/rex"
            )
            rex.parent.mkdir(parents=True)
            rex.write_text("#!/bin/sh\nprintf '%s\\n' '{\"host_id\":\"wrong-id\"}'\n")
            rex.chmod(0o700)
            config = home / "config.toml"
            config.write_text('[device.demo]\nhost="devbox"\nssh="devbox"\nhost_id="pinned-id"\n')
            result = subprocess.run(
                [sys.executable, "-m", "rex_hardware.cli", "start", "demo", "session:0000"],
                env={
                    **os.environ,
                    "PATH": "/usr/bin:/bin",
                    "HOME": tmp,
                    "REX_HARDWARE_CONFIG": str(config),
                },
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            # Getting to the identity check proves the detached worker ran the CLI.
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("differs from pinned host_id", result.stderr)
