#!/usr/bin/env python3
"""Contract tests for the engine repository's workflow pins and triggers."""

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWorkflowActionPinning(unittest.TestCase):
    def test_release_omawarden_actions_pinned(self):
        workflow = REPO_ROOT / ".github" / "workflows" / "release-omawarden.yml"
        self.assertTrue(workflow.exists(), f"{workflow} does not exist")
        content = workflow.read_text(encoding="utf-8")

        for action in re.findall(r'uses:\s+([^#\n\s]+)', content):
            with self.subTest(action=action):
                self.assertIn('@', action, f"Action missing version ref: {action}")
                _, ref = action.split('@', 1)
                self.assertRegex(
                    ref, r'^[a-f0-9]{40}$',
                    f"Action {action} in release-omawarden.yml must be pinned to a 40-char commit SHA",
                )

        cross_match = re.search(r'cargo install cross\s+([^\n]+)', content)
        self.assertIsNotNone(cross_match, "cargo install cross command not found")
        self.assertRegex(cross_match.group(1), r'--rev\s+[a-f0-9]{40}')

    def test_all_workflows_pinned_to_sha(self):
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        for wf in workflows_dir.glob("*.yml"):
            content = wf.read_text(encoding="utf-8")
            for action in re.findall(r'uses:\s+([^#\n\s]+)', content):
                with self.subTest(workflow=wf.name, action=action):
                    self.assertIn('@', action, f"Action {action} in {wf.name} missing '@'")
                    _, ref = action.split('@', 1)
                    self.assertRegex(ref, r'^[a-f0-9]{40}$')

    def test_publish_workflows_use_root_paths_without_self_trigger(self):
        for name in ("release-dev-omawarden.yml", "release-aur-git.yml"):
            workflow = REPO_ROOT / ".github" / "workflows" / name
            content = workflow.read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn('"Cargo.toml"', content)
                self.assertIn('"omawarden-engine/**"', content)
                self.assertIn('"omawarden-cli/**"', content)
                self.assertNotIn("omawarden/**", content)
                self.assertNotIn(f".github/workflows/{name}", content)

    def test_auto_release_pr_filters_dev_bumps(self):
        workflow = REPO_ROOT / ".github" / "workflows" / "auto-release-pr.yml"
        content = workflow.read_text(encoding="utf-8")
        self.assertIn("grep -Eq '(-dev|\\.dev)'", content)

        def is_release_bump(msg: str) -> bool:
            return bool(re.search(r"^bump:", msg)) and not bool(re.search(r"(-dev|\.dev)", msg))

        self.assertTrue(is_release_bump("bump: omawarden 0.12.3"))
        self.assertFalse(is_release_bump("bump(dev): omawarden 0.12.3-dev"))
        self.assertFalse(is_release_bump("bump: omawarden 0.12.3.dev"))
        self.assertFalse(is_release_bump("feat(cli): add something"))

    def test_ci_includes_blocking_macos_job_and_no_frontend(self):
        content = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("backend:", content)
        self.assertIn("backend-macos:", content)
        self.assertIn("runs-on: macos-latest", content)
        self.assertNotIn("  frontend:", content)
        self.assertNotIn("continue-on-error: true", content)

    def test_release_workflows_include_macos_targets_and_safe_aur_matching(self):
        for name in ("release-omawarden.yml", "release-dev-omawarden.yml"):
            content = (REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("target: aarch64-apple-darwin", content)
                self.assertIn("target: x86_64-apple-darwin", content)
                self.assertIn("os: macos-latest", content)
                self.assertIn("shasum -a 256", content)
                self.assertIn("*-linux-*", content)

        release_content = (REPO_ROOT / ".github" / "workflows" / "release-omawarden.yml").read_text(encoding="utf-8")
        self.assertIn("*x86_64-unknown-linux-gnu.tar.gz", release_content)
        self.assertIn("*aarch64-unknown-linux-gnu.tar.gz", release_content)
        self.assertNotIn('"*x86_64*.tar.gz"', release_content)
        self.assertNotIn('"*aarch64*.tar.gz"', release_content)


if __name__ == "__main__":
    unittest.main()
