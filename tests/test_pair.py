import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rex_hardware.core import rules
from rex_hardware.pair import candidates, pair

PROFILE = """# keep my comments
[device.first]
vid = 1
pid = 2
serial = "one"
host = "devbox"
host_id = "trusted"
ssh = "dev@devbox"
auto_client = "mac"
reset = "esp-uart-en"
"""
BOARD = {"vid": 1, "pid": 2, "serial": "two", "path": "/dev/cu.original", "product": "USB board"}


class Pairing(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.config = Path(folder) / "config.toml"
        self.config.write_text(PROFILE)
        self.enterContext(patch.dict(os.environ, REX_HARDWARE_CONFIG=str(self.config)))
        self.inventory = self.enterContext(patch("rex_hardware.pair.devices", return_value=[BOARD]))
        self.ask = self.enterContext(patch("rex_hardware.pair.ask"))

    def choose(self, name):
        self.ask.side_effect = lambda script, *args: (
            args[1] if "choose from list" in script else name
        )

    def test_pair_uses_stable_identity_and_only_inherits_host_route(self):
        self.choose("second")
        self.inventory.side_effect = [[BOARD], [dict(BOARD, path="/dev/cu.new")]]
        self.assertEqual(pair("trusted"), {"alias": "second"})
        self.assertEqual(
            rules()["second"],
            {
                "vid": 1,
                "pid": 2,
                "serial": "two",
                "host": "devbox",
                "host_id": "trusted",
                "ssh": "dev@devbox",
            },
        )
        self.assertTrue(self.config.read_text().startswith(PROFILE))
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)

    def test_denied_host_does_not_even_show_picker(self):
        with self.assertRaisesRegex(ValueError, "trusted"):
            pair("other")
        self.ask.assert_not_called()

    def test_skip_known_weak_and_ambiguous(self):
        rows = [dict(BOARD, serial="one"), dict(BOARD, serial=None), BOARD, BOARD.copy()]
        self.assertEqual(candidates(rules(), "trusted", rows), {})

    def test_cancel_in_either_dialog(self):
        self.ask.return_value = ""
        self.assertEqual(pair("trusted"), {})
        self.choose("")
        self.assertEqual(pair("trusted"), {})
        self.assertEqual(self.config.read_text(), PROFILE)

    def test_replacement_at_same_path_not_enrolled(self):
        self.choose("second")
        self.inventory.side_effect = [[BOARD], [dict(BOARD, serial="different-board")]]
        with self.assertRaisesRegex(ValueError, "absent"):
            pair("trusted")
        self.assertEqual(self.config.read_text(), PROFILE)

    def test_name_collision_preserves_config(self):
        self.choose("first")
        with self.assertRaisesRegex(ValueError, "already registered"):
            pair("trusted")
        self.assertEqual(self.config.read_text(), PROFILE)
