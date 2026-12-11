"""Tests de sécurité des chemins du serveur de déploiement."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import deploy_server


class TestDeployPathBoundary(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        base = Path(self.tempdir.name)
        self.root = base / "assistant"
        self.sibling = base / "assistant-evil"
        self.root.mkdir()
        self.sibling.mkdir()
        self.patch_root = patch.object(deploy_server, "ASSISTANT_DIR", str(self.root))
        self.patch_root.start()

    def tearDown(self) -> None:
        self.patch_root.stop()
        self.tempdir.cleanup()

    def test_accepts_path_inside_root(self) -> None:
        self.assertEqual(
            deploy_server._resolve_path("config.json.example"),
            str(self.root / "config.json.example"),
        )

    def test_rejects_sibling_with_same_prefix(self) -> None:
        outside = self.sibling / "secret.txt"
        outside.write_text("not for assistant", encoding="utf-8")
        self.assertIsNone(deploy_server._resolve_path(str(outside)))

    def test_rejects_symlink_escape(self) -> None:
        outside = self.sibling / "secret.txt"
        outside.write_text("not for assistant", encoding="utf-8")
        link = self.root / "outside"
        try:
            os.symlink(self.sibling, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Création de symlink non disponible sur cette plateforme")
        self.assertIsNone(deploy_server._resolve_path("outside/secret.txt"))

    def test_list_files_rejects_sibling_prefix(self) -> None:
        result = deploy_server.action_list_files("../assistant-evil")
        self.assertEqual(result["status"], "error")

    def test_read_rejects_config_secrets(self) -> None:
        config = self.root / "config.json"
        config.write_text('{"ha_token": "must-not-be-readable"}', encoding="utf-8")
        result = deploy_server.action_read(str(config))
        self.assertEqual(result["status"], "error")
        self.assertNotIn("must-not-be-readable", str(result))

    def test_delete_rejects_symlink_escape(self) -> None:
        outside = self.sibling / "secret.txt"
        outside.write_text("keep", encoding="utf-8")
        link = self.root / "outside"
        try:
            os.symlink(self.sibling, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Création de symlink non disponible sur cette plateforme")
        result = deploy_server.action_delete_file({"path": "outside/secret.txt"})
        self.assertEqual(result["status"], "error")
        self.assertTrue(outside.exists())


if __name__ == "__main__":
    unittest.main()
