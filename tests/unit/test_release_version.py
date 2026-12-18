"""Tests for scripts/release_version.py (one-button release path)."""

import json
import subprocess
from pathlib import Path

import pytest

import release_version
from release_version import (
    app_version_in,
    app_version_problems,
    candidate,
    check_app_version,
    image_labels,
    line,
    plain_version,
    release,
)

# The release candidates of the first release, before 27.0.0 is tagged.
CURRENT = ["v27.0.0-rc.5", "v27.0.0-rc.6"]
RELEASED = [*CURRENT, "v27.0.0"]


def test_current_tags_give_the_next_candidate_of_27_0_0() -> None:
    assert candidate(CURRENT, []) == ("v27.0.0-rc.7", True)


def test_no_tags_give_the_first_candidate() -> None:
    assert candidate([], []) == ("v27.0.0-rc.1", True)


def test_after_27_0_0_the_next_feature_line_starts() -> None:
    assert line(RELEASED) == (27, 1, 0)
    assert candidate(RELEASED, []) == ("v27.1.0-rc.1", True)


def test_after_27_0_0_a_patch_candidate_opens_the_patch_line() -> None:
    tags = [*RELEASED, "v27.0.1-rc.1"]
    assert line(tags) == (27, 0, 1)
    assert candidate(tags, []) == ("v27.0.1-rc.2", True)
    assert release(tags, ["v27.0.1-rc.1"]) == ("v27.0.1", "v27.0.1-rc.1")


def test_a_candidate_above_the_newest_release_is_the_open_line() -> None:
    tags = ["v27.0.0", "v27.1.0", "v27.1.1-rc.1", "v27.2.0-rc.3"]
    assert candidate(tags, []) == ("v27.1.1-rc.2", True)


def test_any_other_line_is_ignored_until_27_0_0_is_released() -> None:
    tags = ["v27.0.0-rc.2", "v27.1.0-rc.9", "v27.0.1-rc.4"]
    assert line(tags) == (27, 0, 0)
    assert candidate(tags, []) == ("v27.0.0-rc.3", True)


@pytest.mark.parametrize(
    "tag",
    ["v28.0.0", "v26.9.9-rc.1", "v27.0.0-rc.0", "v27.01.0", "27.0.0", "v27.0.0-beta.1", "latest"],
)
def test_tags_outside_the_format_are_ignored(tag: str) -> None:
    assert release_version.parse(tag) is None
    assert candidate([*CURRENT, tag], []) == ("v27.0.0-rc.7", True)


def test_a_commit_that_already_has_a_candidate_keeps_it() -> None:
    assert candidate(CURRENT, ["v27.0.0-rc.6"]) == ("v27.0.0-rc.6", False)
    # A candidate of another line on the commit is not reused.
    assert candidate(CURRENT, ["v27.1.0-rc.1"]) == ("v27.0.0-rc.7", True)


def test_release_of_a_candidate_of_the_line() -> None:
    assert release(CURRENT, ["v27.0.0-rc.6"]) == ("v27.0.0", "v27.0.0-rc.6")
    assert release(CURRENT, ["v27.0.0-rc.5", "v27.0.0-rc.6"]) == ("v27.0.0", "v27.0.0-rc.6")


def test_release_rerun_after_the_stable_tag_reports_the_same_version() -> None:
    assert release(RELEASED, ["v27.0.0-rc.6", "v27.0.0"]) == ("v27.0.0", "v27.0.0-rc.6")


def test_release_refuses_a_commit_without_a_candidate_of_the_line() -> None:
    with pytest.raises(ValueError, match="no release candidate of v27.0.0"):
        release(CURRENT, [])
    # A candidate numbered above the unreleased line is not a candidate of the line.
    with pytest.raises(ValueError, match="no release candidate of v27.0.0"):
        release(CURRENT, ["v27.1.0-rc.1"])
    with pytest.raises(ValueError, match="no release candidate of v27.1.0"):
        release(RELEASED, ["v27.0.0-rc.5"])
    with pytest.raises(ValueError, match="no release candidate of it is"):
        release(RELEASED, ["v27.0.0"])
    with pytest.raises(ValueError, match="no release candidate of it is"):
        release(RELEASED, ["v27.0.0", "v27.1.0-rc.1"])


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(cwd: Path, message: str) -> str:
    git(cwd, "commit", "--allow-empty", "-q", "-m", message)
    return git(cwd, "rev-parse", "HEAD")


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "ci@example.invalid")
    git(tmp_path, "config", "user.name", "ci")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_command_line_on_a_real_repository(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = commit(repository, "First (#1)")
    git(repository, "tag", "-a", "v27.0.0-rc.5", "-m", "{}")
    second = commit(repository, "Second (#2)")
    git(repository, "tag", "-a", "v27.0.0-rc.6", "-m", "{}")
    head = commit(repository, "Third (#3)")

    assert release_version.main(["candidate", head]) == 0
    assert capsys.readouterr().out == "v27.0.0-rc.7 new\n"
    assert release_version.main(["candidate", first]) == 0
    assert capsys.readouterr().out == "v27.0.0-rc.5 existing\n"
    assert release_version.main(["release", second]) == 0
    assert capsys.readouterr().out == "v27.0.0 v27.0.0-rc.6\n"
    assert release_version.main(["release", head]) == 1
    assert "no release candidate" in capsys.readouterr().err
    assert release_version.main(["release", "HEAD"]) == 2
    assert release_version.main(["other", head]) == 2


def image_config(version: str, revision: str) -> str:
    """The JSON that `docker buildx imagetools inspect REF --format '{{json .Image}}'` prints for
    a single image, with the labels the Dockerfile sets."""
    labels = {
        "org.opencontainers.image.title": "driftsniff",
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.version": version,
    }
    return json.dumps({"architecture": "amd64", "os": "linux", "config": {"Labels": labels}})


def test_the_plain_version_of_a_candidate_and_a_stable_tag() -> None:
    assert plain_version("v27.1.0-rc.2") == "27.1.0"
    assert plain_version("v27.1.0") == "27.1.0"
    with pytest.raises(ValueError, match="not a version tag"):
        plain_version("27.1.0")


def test_the_app_version_matches_the_tag() -> None:
    assert app_version_problems("v27.1.0-rc.2", "27.1.0", "27.1.0") == []
    assert app_version_problems("v27.1.0", "27.1.0", "27.1.0") == []


def test_an_app_version_that_differs_from_the_tag_is_refused() -> None:
    """The case of v27.1.0-rc.1 on a commit whose application still said 27.0.0."""
    problems = app_version_problems("v27.1.0-rc.1", "27.0.0", "27.0.0")
    assert problems == [
        "the image label org.opencontainers.image.version is '27.0.0', not '27.1.0'",
        "__version__ in src/driftsniff/__init__.py at the image commit is '27.0.0', not '27.1.0'",
    ]
    assert len(app_version_problems("v27.1.0", "27.1.0", "27.0.0")) == 1
    assert len(app_version_problems("v27.1.0", "unknown", "27.1.0")) == 1
    assert len(app_version_problems("v27.1.0", None, None)) == 2


def test_the_version_in_the_package_source() -> None:
    assert app_version_in('"""Doc."""\n\n__version__ = "27.1.0"\n') == "27.1.0"
    assert app_version_in("") is None


def test_the_labels_of_a_single_image_and_of_an_index() -> None:
    single = image_config("27.1.0", "a" * 40)
    assert image_labels(single)["org.opencontainers.image.version"] == "27.1.0"
    platforms = {"linux/amd64": json.loads(single), "linux/arm64": json.loads(single)}
    assert image_labels(json.dumps(platforms))["org.opencontainers.image.version"] == "27.1.0"
    other = json.loads(image_config("27.0.0", "a" * 40))
    with pytest.raises(ValueError, match="disagree"):
        image_labels(json.dumps({"linux/amd64": json.loads(single), "linux/arm64": other}))
    with pytest.raises(ValueError):
        image_labels("[]")


def test_the_app_version_is_read_at_the_commit_the_image_was_built_from(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A docs-only commit reuses the image of an earlier commit; the version is read there."""
    package = repository / "src" / "driftsniff"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text('__version__ = "27.1.0"\n', encoding="utf-8")
    git(repository, "add", "-A")
    built = commit(repository, "Set the version to 27.1.0")
    (package / "__init__.py").write_text('__version__ = "27.2.0"\n', encoding="utf-8")
    git(repository, "commit", "-q", "-am", "A later version bump")

    config = image_config("27.1.0", built)
    assert check_app_version("v27.1.0-rc.2", config, built) == ("27.1.0", built)
    with pytest.raises(ValueError, match="'27.1.0', not '27.2.0'"):
        check_app_version("v27.2.0-rc.1", config, built)
    with pytest.raises(ValueError, match=f"built from {built}, not from {'c' * 40}"):
        check_app_version("v27.1.0", config, "c" * 40)
    with pytest.raises(ValueError, match="not a commit"):
        check_app_version("v27.1.0", image_config("27.1.0", "unknown"), built)
    with pytest.raises(ValueError, match="at the image commit is None"):
        check_app_version("v27.1.0", image_config("27.1.0", "b" * 40), "b" * 40)

    path = repository / "image-config.json"
    path.write_text(image_config("27.1.0", built), encoding="utf-8")
    assert release_version.main(["app-version", "v27.1.0", str(path), built]) == 0
    assert capsys.readouterr().out == f"27.1.0 {built}\n"
    path.write_text(image_config("27.0.0", built), encoding="utf-8")
    assert release_version.main(["app-version", "v27.1.0-rc.1", str(path), built]) == 1
    assert "is '27.0.0', not '27.1.0'" in capsys.readouterr().err
    missing = str(repository / "missing")
    assert release_version.main(["app-version", "v27.1.0", missing, built]) == 1
    assert release_version.main(["app-version", "v27.1.0", str(path)]) == 2
