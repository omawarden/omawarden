#!/usr/bin/env python3
"""Contract tests for the engine repository's workflow pins and triggers."""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


def load_workflow(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def find_step_by_name(name, step_name):
    for job in load_workflow(name)["jobs"].values():
        for step in job.get("steps", []):
            if step.get("name") == step_name:
                return step
    raise AssertionError(f"step named {step_name!r} not found in {name}")


def run_script(script, workdir, env_extra=None):
    path = Path(workdir) / "step.sh"
    path.write_text(script, encoding="utf-8")
    env = dict(os.environ, **(env_extra or {}))
    return subprocess.run(
        ["bash", str(path)], cwd=workdir, env=env, capture_output=True, text=True
    )


def git(cwd, *args):
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env=dict(
            os.environ,
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@example.com",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.com",
        ),
    )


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


class TestReleaseMergeShape(unittest.TestCase):
    """`auto-tag.yml` tags the `bump:` commit that lands on `main`, so the tag's
    shape is the release PR's shape: a merge commit, or a squashed copy of one.

    A changelog-based guard cannot catch the defect this exists for. When
    omawarden-0.20.0 was squash-merged, its tag's own history legitimately held
    2 entries, so "the changelog is not empty" passed. The merge method is what
    has to be asserted instead."""

    STEP_NAME = "Verify the release was produced by a merge, not a squash"

    def guard_script(self, tag_name):
        script = find_step_by_name("release-omawarden.yml", self.STEP_NAME)["run"]
        return script.replace("${{ inputs.tag || github.ref_name }}", tag_name)

    def test_step_exists_and_runs_before_publishing(self):
        steps = [
            step.get("name")
            for job in load_workflow("release-omawarden.yml")["jobs"].values()
            for step in job.get("steps", [])
        ]
        guard = steps.index(self.STEP_NAME)
        self.assertLess(guard, steps.index("Create Release"))
        # It must run before the artifacts are even fetched, so a bad merge
        # method fails fast instead of after the changelog is generated.
        self.assertLess(guard, steps.index("Download all build artifacts"))

    def merge_released_repo(self, tmp):
        """A repo shaped like the 0.12.2 release: develop is merged into main
        with --no-ff and the tag lands on the two-parent merge commit."""
        root = Path(tmp) / "repo"
        git(tmp, "init", "-q", "--bare", str(Path(tmp) / "origin.git"))
        git(tmp, "clone", "-q", str(Path(tmp) / "origin.git"), str(root))
        git(root, "checkout", "-q", "-b", "develop")
        (root / "work.txt").write_text("develop\n", encoding="utf-8")
        git(root, "add", "work.txt")
        git(root, "commit", "-q", "-m", "feat: develop work")
        git(root, "push", "-q", "origin", "develop")
        git(root, "push", "-q", "origin", "develop:main")

        # develop moves ahead of main, so the merge below is a real one.
        (root / "develop-only.txt").write_text("more develop\n", encoding="utf-8")
        git(root, "add", "develop-only.txt")
        git(root, "commit", "-q", "-m", "fix: develop-only change")
        git(root, "push", "-q", "origin", "develop")

        git(root, "checkout", "-q", "main")
        git(root, "commit", "-q", "--allow-empty", "-m", "chore: main side")
        git(
            root,
            "merge",
            "--no-ff",
            "develop",
            "-m",
            "Merge pull request #1 from omawarden/develop",
        )
        git(root, "tag", "-a", "omawarden-9.9.0", "-m", "Release omawarden-9.9.0")
        git(root, "push", "-q", "origin", "main", "omawarden-9.9.0")
        return root

    def squash_released_repo(self, tmp):
        """A repo shaped like the 0.20.0 release: the release PR's changes are
        squashed onto main, so the tagged commit has exactly one parent."""
        root = Path(tmp) / "repo"
        git(tmp, "init", "-q", "--bare", str(Path(tmp) / "origin.git"))
        git(tmp, "clone", "-q", str(Path(tmp) / "origin.git"), str(root))
        git(root, "checkout", "-q", "-b", "develop")
        (root / "work.txt").write_text("develop base\n", encoding="utf-8")
        git(root, "add", "work.txt")
        git(root, "commit", "-q", "-m", "feat: develop work")
        git(root, "push", "-q", "origin", "develop")
        git(root, "push", "-q", "origin", "develop:main")

        # The squashed copy of develop's change, committed on main alone.
        git(root, "checkout", "-q", "main")
        (root / "work.txt").write_text("develop released\n", encoding="utf-8")
        git(root, "add", "work.txt")
        git(root, "commit", "-q", "-m", "bump: omawarden 9.9.0 (#1)")
        git(root, "tag", "-a", "omawarden-9.9.0", "-m", "Release omawarden-9.9.0")
        git(root, "push", "-q", "origin", "main", "omawarden-9.9.0")
        return root

    def test_merge_release_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.merge_released_repo(tmp)
            result = run_script(self.guard_script("omawarden-9.9.0"), root)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("merge of develop into main", result.stdout)

    def test_squash_release_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.squash_released_repo(tmp)
            result = run_script(self.guard_script("omawarden-9.9.0"), root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("::error::", result.stdout)
            self.assertIn("squash", result.stdout.lower())
            self.assertIn("Merge commit", result.stdout)

    def test_merge_release_still_passes_after_develop_moves_on(self):
        """`develop` gains commits after the tag, which is the normal state by
        the time a release is published. The guard must not treat that as
        divergence, because it never compares against the live develop tip."""
        with tempfile.TemporaryDirectory() as tmp:
            root = self.merge_released_repo(tmp)
            git(root, "checkout", "-q", "develop")
            git(root, "commit", "-q", "--allow-empty", "-m", "fix: post-release work")
            git(root, "commit", "-q", "--allow-empty", "-m", "fix: more post-release work")
            git(root, "push", "-q", "origin", "develop")
            result = run_script(self.guard_script("omawarden-9.9.0"), root)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)

    def test_two_parent_merge_not_rooted_in_develop_fails(self):
        """Two parents alone is not enough: an unrelated branch merged into
        main also yields a two-parent commit, and must not be accepted."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            git(tmp, "init", "-q", "--bare", str(Path(tmp) / "origin.git"))
            git(tmp, "clone", "-q", str(Path(tmp) / "origin.git"), str(root))
            git(root, "checkout", "-q", "-b", "develop")
            git(root, "commit", "-q", "--allow-empty", "-m", "feat: develop work")
            git(root, "push", "-q", "origin", "develop")
            git(root, "checkout", "-q", "-b", "main")
            git(root, "commit", "-q", "--allow-empty", "-m", "chore: main work")
            git(root, "checkout", "-q", "-b", "feature")
            git(root, "commit", "-q", "--allow-empty", "-m", "feat: unrelated")
            git(root, "checkout", "-q", "main")
            git(
                root,
                "merge",
                "--no-ff",
                "feature",
                "-m",
                "Merge pull request #9 from omawarden/feature",
            )
            git(root, "tag", "-a", "omawarden-9.9.0", "-m", "Release omawarden-9.9.0")
            git(root, "push", "-q", "origin", "main", "omawarden-9.9.0")
            result = run_script(self.guard_script("omawarden-9.9.0"), root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("::error::", result.stdout)
            self.assertIn("not produced by merging develop", result.stdout)


if __name__ == "__main__":
    unittest.main()
