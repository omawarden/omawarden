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


def find_step(name, step_id):
    for job in load_workflow(name)["jobs"].values():
        for step in job.get("steps", []):
            if step.get("id") == step_id:
                return step
    raise AssertionError(f"step with id {step_id!r} not found in {name}")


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


def init_repo(path, tags, head_message="feat: latest work"):
    """A throwaway repo whose tags all point at successive commits."""
    git(path, "init", "-q")
    for tag in tags:
        git(path, "commit", "-q", "--allow-empty", "-m", f"feat: work for {tag}")
        git(path, "tag", "-a", tag, "-m", tag)
    git(path, "commit", "-q", "--allow-empty", "-m", head_message)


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


class TestReleaseChangelogRange(unittest.TestCase):
    """`--latest` walks back from the release tag, but auto-tag.yml creates that
    tag on HEAD before dispatching the release, so the walk returns an empty
    range and the release body loses every entry. The range must be explicit.

    Note this fixes a wrong range, not the omawarden-0.20.0 defect: that tag's
    own history genuinely held 2 entries, so an explicit range alone still
    produces a 2-entry body. The merge-shape guard below is what catches the
    squash merge that caused it.
    """

    def test_git_cliff_invocation_does_not_use_latest(self):
        step = find_step_by_name("release-omawarden.yml", "Generate Changelog with git-cliff")
        args = step["with"]["args"]
        self.assertNotIn("--latest", args)
        self.assertIn("--strip header", args)
        self.assertIn('--tag-pattern "^omawarden-v?[0-9].*"', args)
        self.assertIn("${{ steps.range.outputs.range }}", args)

    def test_previous_tag_is_computed_explicitly(self):
        step = find_step("release-omawarden.yml", "range")
        script = step["run"]
        self.assertIn('TAG_PATTERN=\'^omawarden-v?[0-9].*\'', script)
        self.assertIn("--sort=-v:refname", script)
        # The current tag must be excluded, otherwise the range collapses to
        # `<tag>..<tag>` and produces the same empty body.
        self.assertIn('if [ "${candidate}" = "${TAG_NAME}" ]', script)
        self.assertIn('echo "range=${PREV_TAG}..${TAG_NAME}"', script)

    def test_previous_tag_resolution_picks_the_newest_ancestor(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp, ["omawarden-0.12.1", "omawarden-0.12.2", "omawarden-0.20.0"])
            script = find_step("release-omawarden.yml", "range")["run"]
            script = script.replace(
                "${{ inputs.tag || github.ref_name }}", "omawarden-0.20.0"
            )
            output = Path(tmp) / "output"
            output.touch()
            result = run_script(script, tmp, {"GITHUB_OUTPUT": str(output)})
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertIn(
                "range=omawarden-0.12.2..omawarden-0.20.0",
                output.read_text(encoding="utf-8"),
            )

    def test_first_release_falls_back_to_full_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp, ["omawarden-0.1.0"])
            script = find_step("release-omawarden.yml", "range")["run"]
            script = script.replace(
                "${{ inputs.tag || github.ref_name }}", "omawarden-0.1.0"
            )
            output = Path(tmp) / "output"
            output.touch()
            result = run_script(script, tmp, {"GITHUB_OUTPUT": str(output)})
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertIn("range=\n", output.read_text(encoding="utf-8") + "\n")


class TestReleaseChangelogGuard(unittest.TestCase):
    """An empty or wrong range has to break the run instead of publishing a
    two-line body that a human then fixes by hand."""

    def guard_script(self, tmp, contents):
        script = find_step_by_name(
            "release-omawarden.yml", "Verify changelog is not empty"
        )["run"]
        script = script.replace(
            "${{ steps.range.outputs.range }}", "omawarden-0.12.2..omawarden-0.20.0"
        ).replace("${{ inputs.tag || github.ref_name }}", "omawarden-0.20.0")
        (Path(tmp) / "CHANGELOG.md").write_text(contents, encoding="utf-8")
        return run_script(script, tmp)

    def test_guard_fails_when_no_entries_were_generated(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.guard_script(tmp, "### Features\n\n")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("::error::", result.stdout)
            self.assertIn("omawarden-0.12.2..omawarden-0.20.0", result.stdout)
            self.assertIn("refusing to publish", result.stdout)

    def test_guard_passes_when_entries_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.guard_script(tmp, "### Bug Fixes\n\n- Fix a thing (abc1234)\n")
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)

    def test_guard_is_wired_between_generation_and_publishing(self):
        steps = [
            step.get("name")
            for job in load_workflow("release-omawarden.yml")["jobs"].values()
            for step in job.get("steps", [])
        ]
        generated = steps.index("Generate Changelog with git-cliff")
        guard = steps.index("Verify changelog is not empty")
        published = steps.index("Create Release")
        self.assertLess(generated, guard)
        self.assertLess(guard, published)


class TestAutoTagMainToDevelopSync(unittest.TestCase):
    """Tagging on main leaves develop behind; a squash-merged release PR also
    leaves the two branches carrying different versions of the same changes.
    The sync must merge visibly and fail loudly."""

    def test_sync_uses_a_visible_no_ff_merge(self):
        step = find_step_by_name("auto-tag.yml", "Sync main back to develop")
        script = step["run"]
        self.assertIn(
            'git merge --no-ff origin/main -m "chore: sync main back to develop"', script
        )
        self.assertIn("git push origin develop", script)
        self.assertNotIn("--strategy=ours", script)
        self.assertNotIn("-X theirs", script)
        merge_lines = [line for line in script.splitlines() if "git merge" in line]
        self.assertTrue(merge_lines)
        for line in merge_lines:
            self.assertNotIn("|| true", line, msg=f"merge may not swallow failure: {line}")

    def test_sync_skips_when_develop_already_contains_main(self):
        script = find_step_by_name("auto-tag.yml", "Sync main back to develop")["run"]
        self.assertIn("git merge-base --is-ancestor origin/main origin/develop", script)

    def test_sync_aborts_and_reports_divergence(self):
        script = find_step_by_name("auto-tag.yml", "Sync main back to develop")["run"]
        self.assertIn("git merge --abort", script)
        self.assertIn("::error::", script)
        self.assertIn("squash-merged", script)
        self.assertIn("diverged", script)

    def test_sync_runs_in_the_same_job_as_the_release_gate(self):
        jobs = load_workflow("auto-tag.yml")["jobs"]
        gate_job = next(
            name
            for name, job in jobs.items()
            if any(step.get("id") == "release" for step in job.get("steps", []))
        )
        sync_step = next(
            step
            for job in jobs.values()
            for step in job.get("steps", [])
            if step.get("name") == "Sync main back to develop"
        )
        self.assertIn(sync_step, jobs[gate_job]["steps"])
        self.assertEqual(sync_step["if"], "steps.release.outputs.release == 'true'")

    def test_conflicting_sync_fails_and_leaves_no_merge_in_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / "origin.git"
            work = Path(tmp) / "work"
            other = Path(tmp) / "other"
            git(tmp, "init", "-q", "--bare", str(origin))
            git(tmp, "clone", "-q", str(origin), str(work))
            git(work, "checkout", "-q", "-b", "develop")
            (work / "shared.txt").write_text("base\n", encoding="utf-8")
            git(work, "add", "shared.txt")
            git(work, "commit", "-q", "-m", "feat: base")
            git(work, "push", "-q", "origin", "develop")
            git(work, "push", "-q", "origin", "develop:main")

            # develop moves in one direction, main moves the other, same line.
            (work / "shared.txt").write_text("develop side\n", encoding="utf-8")
            git(work, "commit", "-q", "-am", "feat: develop change")
            git(work, "push", "-q", "origin", "develop")

            git(tmp, "clone", "-q", str(origin), str(other))
            git(other, "fetch", "-q", "origin")
            git(other, "checkout", "-q", "-B", "main", "origin/main")
            (other / "shared.txt").write_text("main side\n", encoding="utf-8")
            git(other, "commit", "-q", "-am", "fix: main change")
            git(other, "push", "-q", "origin", "main")

            script = find_step_by_name("auto-tag.yml", "Sync main back to develop")["run"]
            result = run_script(script, work)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("::error::", result.stdout)
            self.assertIn("diverged", result.stdout)
            merge_head = subprocess.run(
                ["git", "rev-parse", "-q", "--verify", "MERGE_HEAD"],
                cwd=work,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(merge_head.returncode, 0, "merge was not aborted")

    def test_clean_sync_creates_a_merge_commit_and_pushes(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / "origin.git"
            work = Path(tmp) / "work"
            other = Path(tmp) / "other"
            git(tmp, "init", "-q", "--bare", str(origin))
            git(tmp, "clone", "-q", str(origin), str(work))
            git(work, "checkout", "-q", "-b", "develop")
            (work / "base.txt").write_text("base\n", encoding="utf-8")
            git(work, "add", "base.txt")
            git(work, "commit", "-q", "-m", "feat: base")
            git(work, "push", "-q", "origin", "develop")
            git(work, "push", "-q", "origin", "develop:main")

            git(tmp, "clone", "-q", str(origin), str(other))
            git(other, "checkout", "-q", "main")
            (other / "main-only.txt").write_text("only on main\n", encoding="utf-8")
            git(other, "add", "main-only.txt")
            git(other, "commit", "-q", "-m", "fix: main only")
            git(other, "push", "-q", "origin", "main")

            script = find_step_by_name("auto-tag.yml", "Sync main back to develop")["run"]
            result = run_script(script, work)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)

            parents = subprocess.run(
                ["git", "rev-list", "--parents", "-n", "1", "HEAD"],
                cwd=work,
                capture_output=True,
                text=True,
            ).stdout.split()
            self.assertEqual(len(parents), 3, "sync did not create a two-parent merge")

            # Second run is a no-op instead of a duplicate merge.
            again = run_script(script, work)
            self.assertEqual(again.returncode, 0, msg=again.stdout + again.stderr)
            self.assertIn("already contains main", again.stdout)


class TestReleaseMergeShape(unittest.TestCase):
    """The empty-changelog guard catches a wrong *range*. It would not have
    caught omawarden-0.20.0, whose own history legitimately held 2 entries, so
    that guard would have passed it. What was actually wrong there is the merge
    method, so the workflow asserts the release's shape instead."""

    STEP_NAME = "Verify the release was produced by a merge, not a squash"

    def guard_script(self, tag_name):
        script = find_step_by_name("release-omawarden.yml", self.STEP_NAME)["run"]
        return script.replace(
            "${{ inputs.tag || github.ref_name }}", tag_name
        ).replace("${TAG_NAME#refs/tags/}", "${TAG_NAME#refs/tags/}")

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
        self.assertLess(guard, steps.index("Resolve changelog range"))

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
