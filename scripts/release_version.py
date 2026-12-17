"""Version line, next release candidate and stable version, read from the repository tags.

promote-stage.yml and release.yml call this so neither needs a typed input. The rules
(docs/ci-cd.md, "Versions"):

- One line for every product. The first release is 27.0.0 and its candidates are
  v27.0.0-rc.1, v27.0.0-rc.2, ... Tags are v27.<minor>.<patch>[-rc.<n>]; anything else is
  ignored.
- The line is 27.0.0 until a stable v27.0.0 tag exists. While no stable tag exists, candidates
  of any other version are ignored, so a mis-numbered tag (v27.1.0-rc.1 before v27.0.0) never
  moves the line.
- After a release the line is the lowest version above the newest stable tag that already has
  candidates, else the next feature version 27.<minor + 1>.0.
- The next candidate is rc.<highest n of the line + 1>. A commit that already carries a
  candidate of the line keeps it (a re-run never creates a second tag for the same commit).
- The stable version of a commit is the line; the commit must carry a candidate of the line. A
  commit that already carries a stable tag and a candidate of it keeps that version, so a re-run
  of release.yml finds the same version.
- The application version of the image must be the version of the tag made for it (27.1.0 for
  v27.1.0-rc.2 and v27.1.0): both the image's org.opencontainers.image.version label and
  __version__ in src/driftsniff/__init__.py at the commit the image was built from (its
  org.opencontainers.image.revision label), so a docs-only commit that reuses an image is
  checked at the image's commit.

Usage:
  release_version.py candidate COMMIT   prints "<candidate tag> new|existing"
  release_version.py release COMMIT     prints "<stable tag> <candidate tag>"
  release_version.py app-version TAG IMAGE_CONFIG IMAGE_COMMIT
                                        prints "<version> <image commit>" when the image matches
IMAGE_CONFIG is the JSON file `docker buildx imagetools inspect REF --format '{{json .Image}}'`
wrote; IMAGE_COMMIT is the commit the workflow knows the image by (the one /healthz reports),
which the image's revision label must name.
"""

import json
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence

Version = tuple[int, int, int]

TAG = re.compile(r"^v27\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.([1-9][0-9]*))?$")
FIRST: Version = (27, 0, 0)
VERSION_LABEL = "org.opencontainers.image.version"
REVISION_LABEL = "org.opencontainers.image.revision"
APP_VERSION_FILE = "src/driftsniff/__init__.py"
APP_VERSION = re.compile(r'^__version__ = "(?P<version>[^"]*)"$', re.MULTILINE)


def parse(tag: str) -> tuple[Version, int | None] | None:
    """(version, rc number) of a well-formed tag, rc None for a stable tag; None otherwise."""
    match = TAG.fullmatch(tag.strip())
    if match is None:
        return None
    minor, patch, rc = match.groups()
    return (27, int(minor), int(patch)), (int(rc) if rc else None)


def text(version: Version, rc: int | None = None) -> str:
    base = "v{}.{}.{}".format(*version)
    return base if rc is None else f"{base}-rc.{rc}"


def _parsed(tags: Iterable[str]) -> list[tuple[Version, int | None]]:
    return [found for found in (parse(tag) for tag in tags) if found is not None]


def line(tags: Iterable[str]) -> Version:
    """The version the next candidate and the next release belong to."""
    parsed = _parsed(tags)
    stables = [version for version, rc in parsed if rc is None]
    if not stables:
        return FIRST
    newest = max(stables)
    open_lines = [version for version, rc in parsed if rc is not None and version > newest]
    if open_lines:
        return min(open_lines)
    return (27, newest[1] + 1, 0)


def candidate(tags: Sequence[str], at_commit: Iterable[str]) -> tuple[str, bool]:
    """(candidate tag for the commit, True when it must be created)."""
    current = line(tags)
    here = [rc for version, rc in _parsed(at_commit) if version == current and rc is not None]
    if here:
        return text(current, max(here)), False
    numbers = [rc for version, rc in _parsed(tags) if version == current and rc is not None]
    return text(current, max(numbers, default=0) + 1), True


def release(tags: Sequence[str], at_commit: Iterable[str]) -> tuple[str, str]:
    """(stable tag, candidate tag) for the commit Stage runs; ValueError when there is none."""
    here = _parsed(at_commit)
    stables = sorted(version for version, rc in here if rc is None)
    # Already released: the re-run reports the same version and changes nothing.
    current = stables[-1] if stables else line(tags)
    own = [rc for version, rc in here if rc is not None and version == current]
    if own:
        return text(current), text(current, max(own))
    if stables:
        raise ValueError(f"{text(current)} is on the commit but no release candidate of it is")
    raise ValueError(f"the commit carries no release candidate of {text(current)}")


def image_labels(config_json: str) -> dict[str, str]:
    """The labels of an image config as imagetools prints it: one config for a single image, a
    config per platform for an index (whose platforms must agree on the version labels)."""
    data = json.loads(config_json)
    if not isinstance(data, dict):
        raise ValueError("the image config is not a JSON object")
    if "config" in data:
        configs = [data]
    else:
        configs = [value for value in data.values() if isinstance(value, dict)]
    found = [dict((config.get("config") or {}).get("Labels") or {}) for config in configs]
    if not found:
        raise ValueError("the image config has no labels")
    for label in (VERSION_LABEL, REVISION_LABEL):
        if len({labels.get(label) for labels in found}) > 1:
            raise ValueError(f"the platforms of the image disagree on {label}")
    return found[0]


def plain_version(version_tag: str) -> str:
    """27.1.0 for v27.1.0 and v27.1.0-rc.2; ValueError for anything else."""
    parsed = parse(version_tag)
    if parsed is None:
        raise ValueError(f"{version_tag} is not a version tag")
    return "{}.{}.{}".format(*parsed[0])


def app_version_in(source: str) -> str | None:
    """__version__ of src/driftsniff/__init__.py, None when it is not there."""
    match = APP_VERSION.search(source)
    return match["version"] if match else None


def app_version_problems(
    version_tag: str, label_version: str | None, source_version: str | None
) -> list[str]:
    """Why the image's application version is not the version of the tag; empty when it is."""
    expected = plain_version(version_tag)
    problems = []
    if label_version != expected:
        problems.append(f"the image label {VERSION_LABEL} is {label_version!r}, not {expected!r}")
    if source_version != expected:
        problems.append(
            f"__version__ in {APP_VERSION_FILE} at the image commit is {source_version!r}, "
            f"not {expected!r}"
        )
    return problems


def _show(commit: str, path: str) -> str:
    """The file at commit, or "" when it is not there."""
    shown = subprocess.run(  # noqa: S603
        ["git", "show", f"{commit}:{path}"],  # noqa: S607
        capture_output=True,
        text=True,
    )
    return shown.stdout if shown.returncode == 0 else ""


def check_app_version(version_tag: str, config_json: str, image_commit: str) -> tuple[str, str]:
    """(version, image commit) when the image was built from image_commit and the image and its
    source are the tag's version; ValueError with every problem otherwise."""
    version = plain_version(version_tag)
    labels = image_labels(config_json)
    revision = labels.get(REVISION_LABEL, "")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError(f"the image label {REVISION_LABEL} is {revision!r}, not a commit")
    if revision != image_commit:
        raise ValueError(f"the image was built from {revision}, not from {image_commit}")
    source = app_version_in(_show(revision, APP_VERSION_FILE))
    problems = app_version_problems(version_tag, labels.get(VERSION_LABEL), source)
    if problems:
        raise ValueError("; ".join(problems))
    return version, revision


def _git(*args: str) -> list[str]:
    output = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [row.strip() for row in output.splitlines() if row.strip()]


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 4 and args[0] == "app-version":
        _, version_tag, config_file, image_commit = args
        try:
            with open(config_file, encoding="utf-8") as config:
                version, revision = check_app_version(version_tag, config.read(), image_commit)
        except (OSError, ValueError) as error:
            print(str(error), file=sys.stderr)
            return 1
        print(version, revision)
        return 0
    if len(args) != 2 or args[0] not in ("candidate", "release"):
        print(
            "usage: release_version.py candidate|release COMMIT"
            " | app-version TAG IMAGE_CONFIG IMAGE_COMMIT",
            file=sys.stderr,
        )
        return 2
    command, commit = args
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        print("COMMIT must be a full 40-character commit SHA", file=sys.stderr)
        return 2
    tags = _git("tag", "--list", "v27.*")
    at_commit = _git("tag", "--points-at", commit, "--list", "v27.*")
    if command == "candidate":
        tag, new = candidate(tags, at_commit)
        print(tag, "new" if new else "existing")
        return 0
    try:
        stable, rc = release(tags, at_commit)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(stable, rc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
