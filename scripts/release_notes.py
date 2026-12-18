"""Release notes for release.yml: the body of the GitHub Release.

The body is the customer release notes docs/release-notes/<VERSION_TAG>.md as they are at COMMIT,
followed by the source commit, the commit the image was built from when it is another one (an
ancestor that differs only by documentation) and the immutable image. Relative links in the notes
are made absolute (to the file at COMMIT), since a release body has no folder to resolve them
against.
Nothing else goes in: no pull request titles and no internal wording. A body that would still
contain a pull request reference, a tracker key or internal process wording is refused, and so is
a release that is not dated yet: CHANGELOG.md at COMMIT must have "## [<version>] - YYYY-MM-DD"
and the notes must not still say the release date is set on publication.
Writes Markdown to stdout and changes nothing.

Usage: release_notes.py VERSION_TAG COMMIT IMAGE_REF REPOSITORY [--image-commit IMAGE_COMMIT]
"""

import posixpath
import re
import subprocess
import sys
from collections.abc import Sequence

from release_version import parse

NOTES_DIR = "docs/release-notes"
CHANGELOG = "CHANGELOG.md"
UNDATED_NOTES = re.compile(r"release\s+date\s+is\s+set", re.IGNORECASE)
IMAGE_REF = re.compile(r"(?P<image>[a-z0-9./-]+)@sha256:[0-9a-f]{64}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
RELATIVE_LINK = re.compile(r"\]\((?!https?://|mailto:|#)(?P<target>[^)\s]+)\)")
# What must never reach a public release body: pull request references, tracker keys and task
# codes, and internal environment and process wording. Every LETTERS-number token counts as a
# tracker key, whatever its prefix, except the public identifier families in PUBLIC_IDENTIFIERS
# (CVE-2026-150246, SHA-256, UTF-8). Vendor model names have the same shape and are refused too,
# so notes write "the TS 451". Stage is refused only as the environment name, so
# "multi-stage build" and "at this stage" stay allowed. Internal hosts and the words for test data
# and test logins are refused as a cheap safety net.
PUBLIC_IDENTIFIERS = (
    "CVE CWE GHSA RFC ISO IEC IEEE ECMA PEP SHA AES UTF TLS HTTP GPL LGPL AGPL".split()
)
STAGE_ENVIRONMENT = (
    r"\b(?:on|to|in|from|at)\s+(?:the\s+)?Stage\b"
    r"|\bStage\s+(?:URL|QA|environment|host|site|application|instance|branch|deploy|run|server)"
    r"|\bStage,?\s+(?:then|and)\s+main\b"
    r"|\bSTAGE(?:\b|_)"
)
FORBIDDEN = {
    "pull request reference": re.compile(r"\(#[0-9]+\)|^#+ Pull requests merged", re.MULTILINE),
    "tracker key": re.compile(rf"\b(?!(?:{'|'.join(PUBLIC_IDENTIFIERS)})-)[A-Z]{{2,}}-[0-9]+\b"),
    "task code": re.compile(r"\bP[0-9]+-T[0-9]+\b"),
    "internal wording": re.compile(
        rf"{STAGE_ENVIRONMENT}"
        r"|(?i:dokploy|gate script|\bsynthetic\b|\bdemo admin\b|\btest[ _-]account)"
    ),
    "internal host": re.compile(r"theriark\.dev\b", re.IGNORECASE),
}


def notes_path(version_tag: str) -> str:
    """docs/release-notes/<version_tag>.md for a stable version tag."""
    found = parse(version_tag)
    if found is None or found[1] is not None:
        raise ValueError(f"{version_tag} is not a stable version tag")
    return f"{NOTES_DIR}/{version_tag}.md"


def undated(version_tag: str, changelog: str, notes: str) -> list[str]:
    """Why the release is not dated yet in CHANGELOG.md or its notes; empty when it is."""
    version = re.escape(version_tag.removeprefix("v"))
    problems = []
    heading = re.search(rf"^## \[{version}\] - (?P<date>.+)$", changelog, re.MULTILINE)
    if heading is None:
        problems.append(f"{CHANGELOG} has no entry for {version_tag}")
    elif not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", heading["date"].strip()):
        problems.append(f"{CHANGELOG} still dates {version_tag} as {heading['date'].strip()!r}")
    if UNDATED_NOTES.search(notes):
        problems.append(f"{notes_path(version_tag)} still says the release date is set later")
    return problems


def forbidden(text: str) -> list[str]:
    """Each kind of forbidden content in text, with what matched."""
    return [
        f"{kind}: {match.group(0)!r}"
        for kind, pattern in FORBIDDEN.items()
        if (match := pattern.search(text))
    ]


def absolute_links(notes: str, repository: str, commit: str) -> str:
    """Relative links in the notes, made absolute to the files at commit."""

    def resolve(match: re.Match[str]) -> str:
        path = posixpath.normpath(posixpath.join(NOTES_DIR, match["target"]))
        return f"](https://github.com/{repository}/blob/{commit}/{path})"

    return RELATIVE_LINK.sub(resolve, notes)


def render(
    version_tag: str,
    notes: str,
    commit: str,
    image_ref: str,
    repository: str,
    image_commit: str | None = None,
) -> str:
    """The release body: the notes, then the source commit, the commit the image was built from
    when it is another one (what /healthz and Settings > About show) and the immutable image."""
    image = IMAGE_REF.fullmatch(image_ref)
    if image is None:
        raise ValueError(f"{image_ref} is not an immutable image digest")
    rows = [
        absolute_links(notes.strip(), repository, commit),
        "",
        f"- Source commit: {commit}",
    ]
    if image_commit is not None and image_commit != commit:
        rows.append(f"- Image built from: {image_commit}")
    rows += [
        f"- Immutable image: {image_ref} (also {image['image']}:{version_tag.removeprefix('v')})",
    ]
    body = "\n".join(rows) + "\n"
    found = forbidden(body)
    if found:
        raise ValueError("the release body contains " + "; ".join(found))
    return body


def _show(commit: str, path: str) -> str:
    """The file at commit, or "" when it is not there."""
    shown = subprocess.run(  # noqa: S603
        ["git", "show", f"{commit}:{path}"],  # noqa: S607
        capture_output=True,
        text=True,
    )
    return shown.stdout if shown.returncode == 0 else ""


USAGE = "usage: release_notes.py VERSION_TAG COMMIT IMAGE_REF REPOSITORY [--image-commit SHA]"


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    image_commit = None
    if len(args) == 6 and args[4] == "--image-commit":
        image_commit = args.pop(5)
        args.pop(4)
    if (
        len(args) != 4
        or not re.fullmatch(r"[0-9a-f]{40}", args[1])
        or not REPOSITORY.fullmatch(args[3])
        or (image_commit is not None and not re.fullmatch(r"[0-9a-f]{40}", image_commit))
    ):
        print(USAGE, file=sys.stderr)
        return 2
    version_tag, commit, image_ref, repository = args
    try:
        path = notes_path(version_tag)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    notes, changelog = (_show(commit, path), _show(commit, CHANGELOG))
    if not notes.strip():
        print(f"{path} is missing or empty at {commit}", file=sys.stderr)
        return 1
    problems = undated(version_tag, changelog, notes)
    if problems:
        print("; ".join(problems), file=sys.stderr)
        return 1
    try:
        body = render(version_tag, notes, commit, image_ref, repository, image_commit)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(body, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
