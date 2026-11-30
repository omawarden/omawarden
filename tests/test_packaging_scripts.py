#!/usr/bin/env python3
"""Contract tests for engine packaging scripts and workspace configuration."""

import stat
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPackagingScripts(unittest.TestCase):
    def test_scripts_are_executable_and_build_from_root(self):
        for name in ("package-dev.sh", "package-git.sh"):
            script = REPO_ROOT / "scripts" / name
            self.assertTrue(script.exists(), f"{script} does not exist")
            self.assertTrue(script.stat().st_mode & stat.S_IXUSR, f"{name} is not executable")
            content = script.read_text(encoding="utf-8")
            with self.subTest(script=name):
                self.assertNotIn("${ROOT_DIR}/omawarden/Cargo.toml", content)
                self.assertIn("github.com/omawarden/omawarden", content)
                self.assertNotIn("github.com/icyleaf/omarchy-bitwarden", content)
        dev = (REPO_ROOT / "scripts" / "package-dev.sh").read_text(encoding="utf-8")
        self.assertIn("${ROOT_DIR}/Cargo.toml", dev)
        git = (REPO_ROOT / "scripts" / "package-git.sh").read_text(encoding="utf-8")
        self.assertIn("grep '^version = ' Cargo.toml", git)
        self.assertNotIn("omawarden/Cargo.toml", git)

    def test_git_package_seed_and_source_name(self):
        content = (REPO_ROOT / "scripts" / "package-git.sh").read_text(encoding="utf-8")
        self.assertIn("pkgver=0.12.2", content)
        self.assertIn("omawarden::git+", content)
        self.assertNotIn("omarchy-bitwarden::git+", content)

    def test_mise_tasks_have_no_plugin_workflow(self):
        content = (REPO_ROOT / ".mise.toml").read_text(encoding="utf-8")
        for marker in (
            "dev-update-omarchy-plugin",
            "dev-restart-omarchy",
            "dev-deploy-full",
            "dev-deploy-plugin",
            "manifest.json",
            "cd omawarden",
        ):
            self.assertNotIn(marker, content, f"plugin task remains in engine mise config: {marker}")
        for task in ("build", "build-release", "dev-cli", "pkg-dev", "pkg-git", "bump-dev"):
            self.assertIn(f"[tasks.{task}]", content)

    def test_changelog_and_home_pointers(self):
        cliff = (REPO_ROOT / "cliff.toml").read_text(encoding="utf-8")
        self.assertIn("github.com/omawarden/omawarden/commit/", cliff)
        self.assertIn('tag_pattern = "^omawarden-v?[0-9].*"', cliff)
        agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("omawarden/home", agents)


if __name__ == "__main__":
    unittest.main()
