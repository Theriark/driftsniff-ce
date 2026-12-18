"""Tests for scripts/release_notes.py: the public body of a GitHub Release.

The body is the customer release notes docs/release-notes/<version>.md plus the source commit and
image lines. It must never carry pull request titles, tracker keys, task codes or internal
process wording, so the checks below run on the real notes of every released version.
"""

import re
import subprocess
from pathlib import Path

import pytest

import release_notes
from release_notes import absolute_links, forbidden, notes_path, render, undated

REPO_ROOT = Path(__file__).resolve().parents[2]
NOTES = sorted((REPO_ROOT / "docs" / "release-notes").glob("v*.md"))
COMMIT = "555a9a28f9c14b01f4b768eee6365bca30dbed8e"
IMAGE_REF = "ghcr.io/theriark/driftsniff-ce@sha256:" + "ab" * 32
REPOSITORY = "Theriark/driftsniff-ce"
# Written out here, independent of release_notes.FORBIDDEN, so that weakening the builder's own
# list does not weaken this test.
NEVER = (
    re.compile(
        r"\b(?!(?:CVE|CWE|GHSA|RFC|ISO|IEC|IEEE|ECMA|PEP|SHA|AES|UTF|TLS|HTTP|GPL|LGPL|AGPL)-)"
        r"[A-Z]{2,}-[0-9]+\b"
    ),
    re.compile(r"\bP[0-9]+-T[0-9]+\b"),
    re.compile(r"\b(?:on|to|in|from|at)\s+(?:the\s+)?Stage\b"),
    re.compile(r"\bStage\s+(?:URL|QA|environment|host|site)|\bStage,?\s+(?:then|and)\s+main\b"),
    re.compile(r"\bSTAGE(?:\b|_)"),
    re.compile(r"theriark\.dev\b", re.IGNORECASE),
    re.compile(r"\bsynthetic\b|\bdemo admin\b|\btest[ _-]account", re.IGNORECASE),
    re.compile(r"dokploy", re.IGNORECASE),
    re.compile(r"gate script", re.IGNORECASE),
    re.compile(r"\(#[0-9]+\)"),
    re.compile(r"pull requests? merged", re.IGNORECASE),
)


def pull_request_titles() -> set[str]:
    """Titles of the pull requests in the history this checkout has (squash or merge commits)."""
    log = subprocess.run(
        ["git", "log", "--format=%s%x1f%b%x1e"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    ).stdout
    titles = set()
    for record in log.split("\x1e"):
        subject, _, body = record.strip("\n").partition("\x1f")
        if squash := re.fullmatch(r"(.+?)\s*\(#[0-9]+\)", subject.strip()):
            titles.add(squash[1].strip())
        elif re.match(r"Merge pull request #[0-9]+ from ", subject):
            titles.update(row.strip() for row in body.splitlines()[:1] if row.strip())
    return titles


def assert_public(body: str) -> None:
    """The body has no pull request title, tracker key, task code or internal wording."""
    for pattern in NEVER:
        assert not pattern.search(body), pattern.pattern
    lines = {line.strip().removeprefix("- ").strip() for line in body.splitlines()}
    assert not lines & pull_request_titles()


def body_for(notes_file: Path) -> str:
    notes = notes_file.read_text(encoding="utf-8")
    return render(notes_file.stem, notes, COMMIT, IMAGE_REF, REPOSITORY)


def test_there_are_release_notes_to_check() -> None:
    assert REPO_ROOT / "docs" / "release-notes" / "v27.0.0.md" in NOTES


@pytest.mark.parametrize("notes_file", NOTES, ids=lambda path: path.stem)
def test_the_release_body_of_real_notes_is_public_text(notes_file: Path) -> None:
    body = body_for(notes_file)
    assert_public(body)
    assert body.startswith(notes_file.read_text(encoding="utf-8").strip().split("\n", 1)[0])


def test_the_v27_0_0_body_is_the_notes_then_the_commit_and_the_image() -> None:
    body = body_for(REPO_ROOT / "docs" / "release-notes" / "v27.0.0.md")
    assert body.startswith("# driftsniff CE 27.0.0\n")
    assert body.endswith(
        f"\n\n- Source commit: {COMMIT}\n"
        f"- Immutable image: {IMAGE_REF} (also ghcr.io/theriark/driftsniff-ce:27.0.0)\n"
    )
    assert "## Known limits" in body
    assert "Released from candidate" not in body and "-rc." not in body
    assert "](../" not in body
    assert f"](https://github.com/{REPOSITORY}/blob/{COMMIT}/docs/install.md)" in body


def test_the_body_names_the_image_commit_only_when_it_differs_from_the_source_commit() -> None:
    """/healthz and Settings > About show the commit the image was built from; when the released
    commit only adds documentation to it, the body names that commit right after the source one."""
    notes = "# driftsniff CE 27.0.0\n\nThe first release.\n"
    image_commit = "8ec18880" + "0" * 32
    body = render("v27.0.0", notes, COMMIT, IMAGE_REF, REPOSITORY, image_commit)
    assert body.endswith(
        f"\n\n- Source commit: {COMMIT}\n"
        f"- Image built from: {image_commit}\n"
        f"- Immutable image: {IMAGE_REF} (also ghcr.io/theriark/driftsniff-ce:27.0.0)\n"
    )
    same = render("v27.0.0", notes, COMMIT, IMAGE_REF, REPOSITORY, COMMIT)
    assert same == render("v27.0.0", notes, COMMIT, IMAGE_REF, REPOSITORY)
    assert "Image built from" not in same


@pytest.mark.parametrize(
    "leak",
    [
        "- Tag promoted images as exact copies (#183)",
        "## Pull requests merged in the first release",
        "Fixed in DRS-0 and THE-0.",
        "Done in P0-T0.",
        "Found in the Stage QA findings.",
        "Tracked as ABC-0, a key with a prefix no list names.",
        "Runs on the TS-451 and the NET-123.",
        "Tested on an RP-4.",
        "The fix was promoted to Stage first.",
        "Open the Stage URL to check.",
        "It ran on Stage for a week.",
        "Set STAGE_HOST first.",
        "Checked on the Stage site.",
        "Deployed to the Stage first.",
        "Stage, then main.",
        "Stage and main both run it.",
        "Open https://drift.theriark.dev/ to see it.",
        "Ran against synthetic data.",
        "Sign in as the demo admin.",
        "Use the Test Account to log in.",
        "Use the test-account to log in.",
        "Set TEST_ACCOUNT first.",
        "Read the Dokploy manifest.",
        "The gate script passes.",
    ],
)
def test_the_builder_refuses_a_body_with_internal_content(leak: str) -> None:
    with pytest.raises(ValueError, match="the release body contains"):
        render("v27.0.0", f"# driftsniff CE 27.0.0\n\n{leak}\n", COMMIT, IMAGE_REF, REPOSITORY)
    assert forbidden(leak)


def test_ordinary_customer_words_are_not_refused() -> None:
    assert forbidden("Backstage, staged, sha256 digests and TLS 1.3 are fine.") == []
    assert forbidden("CVE-2026-150246, SHA-256, AES-256, UTF-8, RFC-9110, GPL-3") == []
    assert forbidden("Runs on the TS 451, the NET 123 and an RP 4.") == []
    assert forbidden("A multi-stage build. At this stage the build stage is done.") == []
    assert forbidden("At this stage, then, the main stage and the next stage are done.") == []
    assert_public("# Notes\n\nCVE-2026-150246, SHA-256, the TS 451 and a multi-stage build.\n")


def test_the_test_patterns_catch_what_the_card_lists() -> None:
    for leak in (
        "DRS-0",
        "THE-0",
        "ABC-0",
        "TS-451",
        "P0-T0",
        "Stage QA",
        "promoted to Stage",
        "the Stage URL",
        "on the Stage site",
        "Stage, then main",
        "ci.theriark.dev",
        "Synthetic",
        "demo admin",
        "test account",
        "test-account",
        "test_account",
        "STAGE",
        "dokploy",
        "Gate Script",
    ):
        with pytest.raises(AssertionError):
            assert_public(f"# Notes\n\n{leak}\n")


def test_the_released_version_is_dated_in_the_changelog_and_the_notes() -> None:
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    for notes_file in NOTES:
        notes = notes_file.read_text(encoding="utf-8")
        assert undated(notes_file.stem, changelog, notes) == [], notes_file.stem


def test_an_undated_release_is_refused() -> None:
    dated = "# Changelog\n\n## [Unreleased]\n\n## [27.1.0] - 2027-01-04\n"
    notes = "# driftsniff CE 27.1.0\n\nReleased on 4 January 2027.\n"
    assert undated("v27.1.0", dated, notes) == []
    unreleased = dated.replace("2027-01-04", "Unreleased")
    assert undated("v27.1.0", unreleased, notes) == [
        "CHANGELOG.md still dates v27.1.0 as 'Unreleased'"
    ]
    assert undated("v27.2.0", dated, notes) == ["CHANGELOG.md has no entry for v27.2.0"]
    placeholder = "# driftsniff CE 27.1.0\n\nThe release date is set on the day it is\npublished.\n"
    assert undated("v27.1.0", dated, placeholder) == [
        "docs/release-notes/v27.1.0.md still says the release date is set later"
    ]
    assert len(undated("v27.1.0", unreleased, placeholder)) == 2


def test_relative_links_point_at_the_files_at_the_commit() -> None:
    notes = (
        "[guides](../guides), [ops](../operations.md#backup), [web](https://x.example/), [top](#a)"
    )
    assert absolute_links(notes, REPOSITORY, COMMIT) == (
        f"[guides](https://github.com/{REPOSITORY}/blob/{COMMIT}/docs/guides), "
        f"[ops](https://github.com/{REPOSITORY}/blob/{COMMIT}/docs/operations.md#backup), "
        "[web](https://x.example/), [top](#a)"
    )


def test_only_a_stable_version_and_an_image_digest_are_accepted() -> None:
    assert notes_path("v27.1.0") == "docs/release-notes/v27.1.0.md"
    with pytest.raises(ValueError):
        notes_path("v27.1.0-rc.1")
    with pytest.raises(ValueError, match="immutable image digest"):
        render("v27.0.0", "# Notes\n", COMMIT, "ghcr.io/theriark/driftsniff-ce:27.0.0", REPOSITORY)


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "ci@example.invalid")
    git(tmp_path, "config", "user.name", "ci")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_command_line_reads_the_notes_at_the_commit(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    changelog = repository / "CHANGELOG.md"
    changelog.write_text("# Changelog\n\n## [27.0.0] - 2026-12-17\n", encoding="utf-8")
    git(repository, "add", ".")
    git(repository, "commit", "-q", "-m", "Add the first-run check (#1)")
    without = git(repository, "rev-parse", "HEAD")
    notes = repository / "docs" / "release-notes" / "v27.0.0.md"
    notes.parent.mkdir(parents=True)
    notes.write_text("# driftsniff CE 27.0.0\n\nThe first release.\n", encoding="utf-8")
    git(repository, "add", ".")
    git(repository, "commit", "-q", "-m", "Write the notes (#2)")
    head = git(repository, "rev-parse", "HEAD")
    args = [IMAGE_REF, REPOSITORY]

    assert release_notes.main(["v27.0.0", head, *args]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# driftsniff CE 27.0.0\n\nThe first release.\n\n- Source commit: ")
    assert "first-run check" not in out and "(#" not in out

    # The notes file is missing at the released commit: no body, and the release step fails.
    assert release_notes.main(["v27.0.0", without, *args]) == 1
    assert "docs/release-notes/v27.0.0.md is missing" in capsys.readouterr().err
    assert release_notes.main(["v27.1.0", head, *args]) == 1

    notes.write_text("# driftsniff CE 27.0.0\n\nFixed in DRS-0.\n", encoding="utf-8")
    git(repository, "commit", "-q", "-am", "Leak")
    assert release_notes.main(["v27.0.0", git(repository, "rev-parse", "HEAD"), *args]) == 1
    assert "tracker key" in capsys.readouterr().err

    # Not dated yet: the release step fails and names the file.
    notes.write_text("# driftsniff CE 27.0.0\n\nThe first release.\n", encoding="utf-8")
    changelog.write_text("# Changelog\n\n## [27.0.0] - Unreleased\n", encoding="utf-8")
    git(repository, "commit", "-q", "-am", "Undated")
    assert release_notes.main(["v27.0.0", git(repository, "rev-parse", "HEAD"), *args]) == 1
    assert "CHANGELOG.md still dates v27.0.0 as 'Unreleased'" in capsys.readouterr().err

    assert release_notes.main(["v27.1.0-rc.1", head, *args]) == 2
    assert release_notes.main(["v27.0.0", "HEAD", *args]) == 2
    assert release_notes.main(["v27.0.0", head, IMAGE_REF]) == 2

    # The image commit: a line of its own when it is another commit, none when it is the same.
    image_commit = without
    assert release_notes.main(["v27.0.0", head, *args, "--image-commit", image_commit]) == 0
    assert f"- Source commit: {head}\n- Image built from: {image_commit}\n" in (
        capsys.readouterr().out
    )
    assert release_notes.main(["v27.0.0", head, *args, "--image-commit", head]) == 0
    assert "Image built from" not in capsys.readouterr().out
    assert release_notes.main(["v27.0.0", head, *args, "--image-commit", "HEAD"]) == 2
    assert release_notes.main(["v27.0.0", head, *args, "--image-commit"]) == 2
