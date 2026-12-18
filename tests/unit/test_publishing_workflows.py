"""Contract tests for the two one-button workflows a maintainer dispatches.

A maintainer runs promote-stage.yml and release.yml, both from development with no required
input and an optional dry_run. Neither may rebuild an image, every write step must be skipped by
dry_run, and release.yml must never deploy or touch development.
Neither workflow, nor a script it calls, may move a branch: a maintainer fast-forwards stage
after a Stage run and merges stage into main before release.yml, because the Actions token may
not move a branch to a commit that changes workflow files. The tests read the workflow files as
YAML and as text, so a typed input, a lost dry_run condition, a build step or a branch write fails
the checks.
"""

import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
BUTTONS = ("promote-stage.yml", "release.yml")
REBUILD_PATTERNS = (
    r"docker\s+(buildx\s+)?build\b",
    r"docker\s+push\b",
    r"docker\s+tag\b",
    r"docker\s+commit\b",
)
# A step that runs one of these writes something, so dry_run must skip it.
WRITE_PATTERNS = (
    r"git push",
    r"git tag -a",
    r"imagetools create",
    r"dokploy_release\.py deploy",
    r"gh release create",
    r"--method (PATCH|POST|PUT|DELETE)",
)
# Anything that can write a branch (refs/heads/stage, refs/heads/main or another one) from a
# workflow step or from a script the workflow calls. Tags are pushed with git push to
# refs/tags/ only, so every git push must name a tag ref.
BRANCH_WRITE_PATTERNS = (
    r"\bgit\s+merge(?!-base)\b",
    r"\bgit\s+update-ref\b",
    r"\bgit\s+branch\s+(-f|--force|-m|-M)\b",
    r"\bgh\s+pr\s+merge\b",
    r"\bgh\s+api\b[^\n]*\bbranches/",
    r"\bgit/refs?\b",
    r"\bgit/commits\b",
    r"/merges\b",
    r"[\"'](merge|update-ref|push)[\"']",
)
TAG_PUSH = re.compile(r"\bgit\s+push\s+origin\s+\"refs/tags/\$\{[A-Z_]+\}\"\s*$")
CALLED_SCRIPT = re.compile(r"(?:\.github/)?scripts/[A-Za-z0-9_-]+\.(?:py|sh)")


def read_text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def load(name: str) -> dict[Any, Any]:
    document = yaml.safe_load(read_text(name))
    assert isinstance(document, dict)
    return document


def steps_of(name: str) -> list[dict[str, Any]]:
    return [step for job in load(name)["jobs"].values() for step in job["steps"]]


def scripts_of(name: str) -> str:
    return "\n".join(step.get("run", "") for step in steps_of(name))


def branch_writes(text: str) -> list[str]:
    """The lines of a step script or a called script that could write a branch."""
    found = []
    for line in text.replace("\\\n", " ").splitlines():
        command = line.strip()
        if any(re.search(pattern, command) for pattern in BRANCH_WRITE_PATTERNS):
            found.append(command)
        elif re.search(r"\bgit\s+push\b", command) and not TAG_PUSH.fullmatch(command):
            found.append(command)
    return found


def called_scripts(name: str) -> set[Path]:
    return {REPO_ROOT / match for match in CALLED_SCRIPT.findall(read_text(name))}


def test_the_retired_typed_input_workflows_are_gone() -> None:
    names = sorted(path.name for path in WORKFLOWS.glob("*.yml"))
    assert names == ["ci.yml", "promote-production.yml", "promote-stage.yml", "release.yml"]


def test_each_button_has_only_an_optional_dry_run() -> None:
    for name in BUTTONS:
        document = load(name)
        triggers = document["on"] if "on" in document else document[True]
        assert list(triggers) == ["workflow_dispatch"], name
        inputs = triggers["workflow_dispatch"]["inputs"]
        assert inputs == {
            "dry_run": {
                "description": "Check everything and change nothing",
                "required": False,
                "default": False,
                "type": "boolean",
            }
        }, name


def test_each_button_runs_only_from_development() -> None:
    for name in BUTTONS:
        assert 'refs/heads/development" ]] || fail' in scripts_of(name), name


def test_buttons_share_the_pipeline_group_and_never_cancel() -> None:
    for name in BUTTONS:
        concurrency = load(name)["concurrency"]
        assert concurrency == {"group": "driftsniff-ce-pipeline", "cancel-in-progress": False}, name


def test_no_step_rebuilds_an_image() -> None:
    for name in BUTTONS:
        scripts = scripts_of(name)
        for pattern in REBUILD_PATTERNS:
            assert re.search(pattern, scripts) is None, (name, pattern)
        for step in steps_of(name):
            assert "build-push-action" not in step.get("uses", ""), name
        assert ":latest" not in read_text(name), name


def test_dry_run_skips_every_write_step() -> None:
    for name in BUTTONS:
        writes = 0
        for step in steps_of(name):
            script = step.get("run", "")
            if any(re.search(pattern, script) for pattern in WRITE_PATTERNS):
                writes += 1
                assert str(step.get("if", "")).startswith("${{ !inputs.dry_run"), step["name"]
        assert writes >= 3, name


def test_every_image_alias_is_a_carbon_copy_of_the_approved_digest() -> None:
    """Without --prefer-index=false, buildx wraps a single-platform image in a new index, so the
    alias gets another digest and the check after it refuses the run (Stage, 15 November 2026)."""
    for name in ("promote-stage.yml", "promote-production.yml", "release.yml"):
        creates = re.findall(r"docker buildx imagetools create[^\n]*", read_text(name))
        assert creates, name
        for line in creates:
            assert "--prefer-index=false" in line, (name, line)


def test_promote_computes_the_candidate_and_tests_the_candidate_commit() -> None:
    jobs = load("promote-stage.yml")["jobs"]
    assert list(jobs) == ["guard", "resolve", "tests", "promote"]
    scripts = scripts_of("promote-stage.yml")
    assert "https://${DEVELOPMENT_HOST}/healthz" in scripts
    assert "scripts/release_version.py candidate" in scripts
    assert "actions/workflows/ci.yml/runs?branch=development&event=push&status=success" in scripts
    assert jobs["tests"]["steps"][0]["with"]["ref"] == "${{ needs.resolve.outputs.release_commit }}"
    assert "pytest" in scripts
    assert "dokploy_release.py assert-image" in scripts
    assert jobs["promote"]["environment"] == "stage"


def test_promote_deploys_the_same_digest_to_the_existing_stage_application() -> None:
    text = read_text("promote-stage.yml")
    scripts = scripts_of("promote-stage.yml")
    assert "DOKPLOY_STAGE_APPLICATION_ID: ${{ secrets.DOKPLOY_STAGE_APPLICATION_ID }}" in text
    assert '--image "${IMAGE_REF}"' in scripts
    assert '--expected-commit "${SOURCE_COMMIT}"' in scripts
    assert "--noop-ok" in scripts
    assert "--force" not in scripts


def test_promote_takes_a_documentation_only_head_with_the_image_development_runs() -> None:
    """A documentation-only push never redeploys Development, so the candidate may sit on a
    documentation-only descendant of the commit Development runs; the image, its digest and the
    commit Stage /healthz must report stay those of the commit Development runs."""
    steps = {step["name"]: step for step in load("promote-stage.yml")["jobs"]["resolve"]["steps"]}
    take = steps["Take the head of development when only documentation changed since"]["run"]
    assert 'python3 scripts/classify_changes.py --base "${COMMIT}" --head "${head}"' in take
    assert 'head="${GITHUB_SHA}"' in take
    ci = steps["Find the successful CI push run of that commit"]["run"]
    assert "head_sha=${RELEASE_COMMIT}" in ci
    candidate = steps["Compute the release candidate"]
    assert candidate["env"]["COMMIT"] == "${{ steps.release.outputs.commit }}"
    image = steps["Resolve the image published for the commit"]
    assert image["env"]["COMMIT"] == "${{ steps.commit.outputs.commit }}"
    promote = load("promote-stage.yml")["jobs"]["promote"]
    assert promote["env"]["SOURCE_COMMIT"] == "${{ needs.resolve.outputs.commit }}"
    assert promote["env"]["RELEASE_COMMIT"] == "${{ needs.resolve.outputs.release_commit }}"
    scripts = scripts_of("promote-stage.yml")
    recheck = (
        'python3 scripts/classify_changes.py --base "${SOURCE_COMMIT}" --head "${RELEASE_COMMIT}"'
    )
    assert recheck in scripts
    assert 'git tag -a "${RC_TAG}" "${RELEASE_COMMIT}"' in scripts
    assert '"imageCommit": os.environ["SOURCE_COMMIT"]' in scripts
    assert '--expected-commit "${SOURCE_COMMIT}"' in scripts


def test_release_accepts_a_stage_head_only_documentation_ahead_of_the_image() -> None:
    """Stage /healthz reports the commit the image was built from; the stage branch head must be
    that commit or a documentation-only descendant, and the image must be the one published for
    the commit Stage reports."""
    scripts = scripts_of("release.yml")
    check = 'python3 scripts/classify_changes.py --base "${image_commit}" --head "${STAGE_SHA}"'
    assert check in scripts
    assert '--expected-commit "${image_commit}"' in scripts
    assert '--expected-commit "${STAGE_SHA}"' not in scripts
    assert '"${IMAGE}:sha-${IMAGE_COMMIT::12}"' in scripts
    assert "sha-${STAGE_SHA" not in scripts
    assert ".imageCommit // empty" in scripts
    assert 'scripts/release_version.py release "${STAGE_SHA}"' in scripts


def test_release_needs_an_old_candidate_without_image_commit_to_sit_on_the_image_commit() -> None:
    """A candidate tag without imageCommit predates documentation-only candidates and sits on its
    image commit, so the release refuses it unless Stage runs the stage branch head itself; the
    release body names the image commit (scripts/release_notes.py adds a line when it differs)."""
    steps = {step["name"]: step for step in steps_of("release.yml")}
    compute = steps["Compute the stable version from the candidate at the commit"]["run"]
    assert 'if [[ -z "${recorded}" ]]; then' in compute
    assert '[[ "${IMAGE_COMMIT}" == "${STAGE_SHA}" ]] || fail "${rc} records no image commit' in (
        compute
    )
    assert '[[ -z "${recorded}" || "${recorded}" == "${IMAGE_COMMIT}" ]]' not in compute
    assert '[[ "${recorded}" == "${IMAGE_COMMIT}" ]] || fail' in compute
    check = steps["Check what already exists"]["run"]
    assert '--image-commit "${IMAGE_COMMIT}"' in check


def test_the_stage_branch_position_never_stops_a_promotion() -> None:
    """A maintainer moves stage after the run, so where stage is now (behind, ahead or
    diverged) is reported and never checked."""
    scripts = scripts_of("promote-stage.yml")
    assert "ADVANCE" not in read_text("promote-stage.yml")
    assert "diverged" not in scripts
    for line in scripts.splitlines():
        if "stage_sha" in line:
            assert "fail" not in line and "exit" not in line, line
    report = 'stage_sha="$(git ls-remote origin refs/heads/stage | cut -f1)" || stage_sha=""'
    assert report in scripts


def test_release_reads_stage_and_never_deploys() -> None:
    jobs = load("release.yml")["jobs"]
    assert list(jobs) == ["release"]
    scripts = scripts_of("release.yml")
    assert "refs/remotes/origin/stage" in scripts
    assert "dokploy_release.py show-image" in scripts
    assert "scripts/release_version.py release" in scripts
    assert "scripts/release_notes.py" in scripts
    assert "dokploy_release.py deploy" not in scripts
    assert "promote-production" not in scripts
    assert "PRODUCTION" not in read_text("release.yml")


def test_release_reconciles_before_writing() -> None:
    scripts = scripts_of("release.yml")
    for phrase in ("ls-remote", "gh release view", "release not found", "imagetools inspect"):
        assert phrase in scripts, phrase
    assert "gh release create" in scripts and "--verify-tag" in scripts
    assert "--draft" not in scripts and "--prerelease" not in scripts
    for state in ("TAG_STATE", "IMAGE_STATE", "RELEASE_STATE"):
        assert f"env.{state} == 'create'" in read_text("release.yml"), state


def test_the_release_body_is_the_customer_notes_built_before_any_write() -> None:
    """The body comes from docs/release-notes/<version>.md at the commit, never from pull
    request titles, and is built in the check step that a dry run also runs, so missing notes or
    an undated CHANGELOG.md entry fail a dry run too."""
    steps = {step["name"]: step for step in steps_of("release.yml")}
    check = steps["Check what already exists"]
    assert "if" not in check
    build = (
        'if ! python3 scripts/release_notes.py "${STABLE_TAG}" "${STAGE_SHA}" "${IMAGE_REF}" '
        '"${GITHUB_REPOSITORY}"'
    )
    assert build in check["run"]
    assert (
        'fail "no release body from docs/release-notes/${STABLE_TAG}.md and CHANGELOG.md'
        in (check["run"])
    )
    create = steps["Create the GitHub Release"]["run"]
    assert '--notes-file "${RUNNER_TEMP}/release-notes.md"' in create
    assert "echo" not in create
    text = read_text("release.yml")
    for gone in ("pull requests in the notes", "Released from candidate", "(#"):
        assert gone not in text, gone


APP_VERSION_STEPS = {
    "promote-stage.yml": (
        "Check the application version of the image is the candidate's version",
        "Compute the release candidate",
        '"${IMAGE}@${DIGEST}"',
        '"${CANDIDATE}" "${config}" "${IMAGE_COMMIT}"',
    ),
    "release.yml": (
        "Check the application version of the image is the stable version",
        "Compute the stable version from the candidate at the commit",
        '"${IMAGE_REF}"',
        '"${STABLE_TAG}" "${config}" "${IMAGE_COMMIT}"',
    ),
}


def test_both_buttons_refuse_an_image_of_another_application_version() -> None:
    """The application version of the image (its label, and src/driftsniff/__init__.py at the
    commit it was built from) must be the version of the tag made for it, checked by the shared
    helper right after the version is computed and in a dry run too. This refuses a candidate
    like v27.1.0-rc.1 on a commit whose application said 27.0.0."""
    for name, (title, after, image, tag) in APP_VERSION_STEPS.items():
        steps = [step for job in load(name)["jobs"].values() for step in job["steps"]]
        names = [step.get("name") for step in steps]
        assert title in names, name
        check = steps[names.index(title)]
        assert names.index(title) == names.index(after) + 1, name
        assert "if" not in check, name
        script = check["run"]
        inspect = f"docker buildx imagetools inspect {image} --format '{{{{json .Image}}}}'"
        assert inspect in script, name
        assert f"python3 scripts/release_version.py app-version {tag}" in script, name
        assert "::error::" in script and "exit 1" in script, name
    promote = {step.get("name"): step for step in steps_of("promote-stage.yml")}
    check = promote["Check the application version of the image is the candidate's version"]
    # The image commit (the one Development runs), not the candidate commit, which may be a
    # documentation-only descendant of it.
    assert check["env"]["IMAGE_COMMIT"] == "${{ steps.commit.outputs.commit }}"


def test_release_neither_reads_nor_checks_main() -> None:
    """main is merged by a maintainer before the run; whether it is merged or protected is
    not this workflow's business, so nothing about main may stop a release."""
    text = read_text("release.yml")
    assert "MAIN_STATE" not in text
    assert "origin/main" not in text
    assert "heads/main" not in text
    assert "protected" not in text


def test_neither_button_nor_a_script_it_calls_writes_a_branch() -> None:
    for name in BUTTONS:
        assert branch_writes(scripts_of(name)) == [], name
        scripts = called_scripts(name)
        assert scripts, name
        for script in sorted(scripts):
            assert script.is_file(), script
            assert branch_writes(script.read_text(encoding="utf-8")) == [], script


def test_the_buttons_call_the_scripts_the_branch_check_covers() -> None:
    covered = {
        path.relative_to(REPO_ROOT).as_posix() for name in BUTTONS for path in called_scripts(name)
    }
    assert covered == {
        ".github/scripts/dokploy_release.py",
        "scripts/classify_changes.py",
        "scripts/guard_enabled.py",
        "scripts/release_notes.py",
        "scripts/release_version.py",
    }


def test_the_branch_check_catches_every_way_to_move_a_branch() -> None:
    """The steps removed on 17 November 2026 and other ways to move a branch must be caught;
    the reads and tag pushes the buttons keep must not."""
    moves = (
        'gh api --method PATCH "repos/${GITHUB_REPOSITORY}/git/refs/heads/stage" \\\n'
        '  -f sha="${SOURCE_COMMIT}" -F force=false > /dev/null',
        'merge="$(gh api --method POST "repos/${GITHUB_REPOSITORY}/git/commits" -f tree=x)"',
        'gh api --method POST "repos/${GITHUB_REPOSITORY}/merges" -f base=main -f head=stage',
        'gh api -X PUT "repos/${GITHUB_REPOSITORY}/branches/main/protection"',
        'git push origin "${SOURCE_COMMIT}:refs/heads/stage"',
        "git push origin HEAD:main",
        'git push --force origin "refs/tags/${RC_TAG}"',
        'git push origin "refs/tags/${RC_TAG}" "${STAGE_SHA}:refs/heads/main"',
        "git push",
        "git merge --no-ff refs/remotes/origin/stage",
        "git update-ref refs/heads/main HEAD",
        "git branch -f stage HEAD",
        "gh pr merge 12 --merge",
        'subprocess.run(["git", "push", "origin", "stage"], check=True)',
        '_git("merge", "stage")',
    )
    for move in moves:
        assert branch_writes(move), move
    kept = (
        'git push origin "refs/tags/${RC_TAG}"',
        'git merge-base --is-ancestor "${stage_sha}" refs/remotes/origin/development',
        "git fetch --force --tags origin +refs/heads/stage:refs/remotes/origin/stage",
        'stage_sha="$(git ls-remote origin refs/heads/stage | cut -f1)" || stage_sha=""',
        'gh release create "${STABLE_TAG}" --verify-tag --notes-file "${notes}"',
    )
    for read in kept:
        assert branch_writes(read) == [], read


def test_the_buttons_have_only_the_permissions_they_use() -> None:
    allowed = {"actions": {"read"}, "contents": {"read", "write"}, "packages": {"read", "write"}}
    for name in BUTTONS:
        document = load(name)
        assert document["permissions"] == {"contents": "read"}, name
        for job_name, job in document["jobs"].items():
            for scope, level in job["permissions"].items():
                assert level in allowed.get(scope, set()), (name, job_name, scope, level)
            writes_tags = "git push" in "\n".join(step.get("run", "") for step in job["steps"])
            assert (job["permissions"].get("contents") == "write") == writes_tags, (name, job_name)


def test_release_never_merges_main_into_development() -> None:
    scripts = scripts_of("release.yml")
    reads = (
        "+refs/heads/development:refs/remotes/origin/development",
        '[[ "${GITHUB_REF}" == "refs/heads/development" ]]',
        "git merge-base",
    )
    for read in reads:
        scripts = scripts.replace(read, "")
    assert "refs/heads/development" not in scripts
    assert "git merge" not in scripts


DEPLOYMENT_TARGETS = (
    "DOKPLOY_DEVELOPMENT_APPLICATION_ID",
    "DOKPLOY_STAGE_APPLICATION_ID",
    "DOKPLOY_PRODUCTION_APPLICATION_ID",
    "DEVELOPMENT_HOST",
    "STAGE_HOST",
    "PRODUCTION_HOST",
)


def test_deployment_targets_come_from_secrets_on_the_steps_that_use_them() -> None:
    """The Dokploy application ids and the site host names are GitHub secrets, never literals
    or variables in a public workflow file: GitHub prints every step's env in the public run log
    and masks only secrets. Each is set on exactly the steps whose script reads it, never on a job
    or the workflow, so unrelated steps do not list it, and every job that uses one fails when it
    is missing."""
    seen: set[str] = set()
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = read_text(path.name)
        document = load(path.name)
        assert not set(DEPLOYMENT_TARGETS) & set(document.get("env") or {}), path.name
        for name in DEPLOYMENT_TARGETS:
            assert f"vars.{name}" not in text, (path.name, name)
        for job_name, job in document["jobs"].items():
            assert not set(DEPLOYMENT_TARGETS) & set(job.get("env") or {}), (path.name, job_name)
            for step in job["steps"]:
                env = step.get("env") or {}
                script = step.get("run", "")
                for name in DEPLOYMENT_TARGETS:
                    # Read directly, or by name in a "for required in ..." loop of presence checks.
                    in_loop = "${!required}" in script and re.search(rf"\b{name}\b", script)
                    where = (path.name, step["name"], name)
                    if "${" + name + "}" in script or in_loop:
                        assert env.get(name) == f"${{{{ secrets.{name} }}}}", where
                        seen.add(name)
                    else:
                        assert name not in env, where
    assert seen == set(DEPLOYMENT_TARGETS)
    expected = {
        "ci.yml": ("DOKPLOY_DEVELOPMENT_APPLICATION_ID", "DEVELOPMENT_HOST"),
        "promote-stage.yml": (
            "DOKPLOY_DEVELOPMENT_APPLICATION_ID",
            "DOKPLOY_STAGE_APPLICATION_ID",
            "STAGE_HOST",
        ),
        "release.yml": ("DOKPLOY_STAGE_APPLICATION_ID", "STAGE_HOST"),
        "promote-production.yml": (
            "DOKPLOY_STAGE_APPLICATION_ID",
            "STAGE_HOST",
            "DOKPLOY_PRODUCTION_APPLICATION_ID",
            "PRODUCTION_HOST",
        ),
    }
    for name, names in expected.items():
        checked = (
            " ".join(line for line in scripts_of(name).splitlines() if "for required in" in line)
            .replace(";", " ")
            .split()
        )
        for variable in names:
            assert variable in checked, (name, variable)
    assert '[[ -n "${DEVELOPMENT_HOST}" ]] || fail' in scripts_of("promote-stage.yml")
