# CI and releases

How the checks run on a pull request, how a release is built and published, and how to verify a
released image. The workflows live in `.github/workflows/`.

## Checks on a pull request

Open pull requests against `development`, from a branch named `feat/<short-description>` or
`fix/<short-description>`. The `CI` workflow (`ci.yml`) runs:

- on a pull request when a maintainer adds the `ci-go` label (one request, one run; a newer
  request for the same pull request cancels the superseded run);
- on every push to `development`;
- on manual dispatch.

The check jobs are independent, so one failure never hides another:

| Check | What it does |
|---|---|
| Lint, Types | ruff and mypy, configured in `pyproject.toml` |
| Tests | the test suite with the coverage gate |
| Browser e2e | the web interface in a browser |
| Migrations | upgrades from every earlier schema on a copy and refuses every downgrade |
| Canary leak harness | checks that planted `CANARY-` values never leak (see [canary-harness.md](canary-harness.md)) |
| Dependency audit, Secret scan, Licences | pip-audit, a secret scan and `scripts/check_licenses.py` (fails on a non-permissive licence) |
| Build image | builds the container image once |
| Image scan, Container smoke, SBOM | scan, start and inventory that same image; the SBOM is a CycloneDX document |
| First-run image check | walks the first-run setup of a published image in a browser |

Two jobs are report only and never block anything: `Container measurement` (the built image under
the 512 MB limit) and `Nightly property tests` (daily schedule or a manual `mode=nightly` dispatch).
The branch protection of `development` lists the required checks.

A manual dispatch with `mode=lock` compiles `requirements.in` / `requirements-dev.in` into the
hashed `requirements.txt` / `requirements-dev.txt` and commits the result to the branch it runs on
(never `main` or `development`); it runs nothing else.

## How a release is built

The image is never rebuilt after CI has tested it.

1. On a push to `development` that changes more than documentation, CI builds the image once,
   tests it as above and publishes that same image as
   `ghcr.io/theriark/driftsniff-ce:sha-<first 12 characters of the commit>`.
2. A maintainer runs the release-candidate workflow (`promote-stage.yml`). It takes the commit
   Development runs, or the head of `development` when everything after that commit changes only
   documentation (the same rule, `scripts/classify_changes.py`; a push that changes only
   documentation publishes no image). It requires the successful CI push run of the image commit
   (the commit Development runs) and, when the candidate commit is another one, a successful CI
   push run of the candidate commit too. It runs the tests at the candidate commit and tags it
   `v27.<minor>.<patch>-rc.<n>`. The candidate keeps the image CI published for the image commit,
   and the tag records both commits (`sourceCommit`, `imageCommit`). Stage `/healthz` then reports
   the image commit, which is an ancestor of the candidate commit when only documentation changed.
3. A maintainer releases a candidate. The `Release` workflow (`release.yml`) checks that Stage
   `/healthz` reports the commit the image was built from, that the `stage` branch head is that
   commit or changes only documentation after it, and that the image is the one published for
   that commit, then creates, in this order:
   - the registry tag `ghcr.io/theriark/driftsniff-ce:<version>` on the same digest;
   - the annotated tag `v<version>` on the commit; its message records the commit, the image
     digest, the candidate and the workflow run;
   - a GitHub Release whose body is the customer release notes `docs/release-notes/v<version>.md`
     at that commit, followed by the source commit, the image commit when it is another one, and
     the image digest. The run fails when the notes are missing or when `CHANGELOG.md` or the
     notes do not date the release yet.

`promote-production.yml` is switched off and is not part of the release path.

There is no `latest` tag. A re-run of `Release` reuses each result that already matches and fails
on one that exists but differs, so a release is never overwritten. The two release workflows
(`promote-stage.yml`, `release.yml`) write tags, image tags and releases only, never a branch;
`tests/unit/test_publishing_workflows.py` fails CI if either of them, or a script it calls, could
write a branch.

## Versions

`scripts/release_version.py` reads the tags; nothing is typed in.

- One line: the first release is `27.0.0`, its candidates `v27.0.0-rc.1`, `v27.0.0-rc.2`, ... Only
  tags `v27.<minor>.<patch>` and `v27.<minor>.<patch>-rc.<n>` count.
- Until a stable `v27.0.0` exists the line is `27.0.0` and candidates of any other version are
  ignored.
- After a release the line is the lowest version above the newest stable tag that already has
  candidates, else the next feature version `27.<minor + 1>.0`.
- A commit that already carries a candidate of the line keeps it, so a commit is never tagged
  twice.
- A release takes its version from the candidate at the released commit. A commit that already
  has its stable tag keeps that version.
- The application version must be the version of the tag: both buttons read the
  `org.opencontainers.image.version` label of the image and `__version__` in
  `src/driftsniff/__init__.py` at the commit the image was built from (its
  `org.opencontainers.image.revision` label, which must be the image commit: the commit
  Development or Stage `/healthz` reports, not a documentation-only candidate commit after it),
  and refuse a candidate or a release, in a dry run too, when either differs
  (`release_version.py app-version`).
- `tests/unit/test_release_version.py` covers these cases.

## Verify an image

The release image is not signed and carries no provenance attestation. Verify it against the
tag and the release instead:

1. Read the digest of the release tag:

   ```
   docker buildx imagetools inspect ghcr.io/theriark/driftsniff-ce:27.1.0 --format '{{.Manifest.Digest}}'
   ```

2. Compare it with the `imageDigest`, `sourceCommit` and `imageCommit` recorded in the annotated
   tag (`imageCommit` differs from `sourceCommit` only when the release adds documentation to the
   commit the image was built from):

   ```
   git fetch origin tag v27.1.0
   git for-each-ref --format='%(contents)' refs/tags/v27.1.0
   ```

   The GitHub Release notes list the same commit and image.
3. Run the image by that digest (`ghcr.io/theriark/driftsniff-ce@sha256:<digest>`) and check that
   `GET /healthz` reports the `imageCommit` (the `sourceCommit` for a tag without one).

The CycloneDX SBOM of an image is the `driftsniff-sbom` artifact of the CI run that built it,
kept for 30 days. To roll back, run the previous approved digest; the data is not rolled back
(see [install.md](install.md)).

## Contract the application and Dockerfile must meet

- Listens on port 8080 and runs as a non-root user; works with a read-only root file system
  (writable only `/tmp`, `/data`, `/keys`).
- `GET /healthz` returns HTTP 200 with JSON `{"status": "ok", "commit": "<full source SHA>"}`. The
  commit comes from the `SOURCE_SHA` build argument and the release checks verify it. The container
  smoke test also requires a `version` field.
- Settings are described in [configuration.md](configuration.md). The master key lives on the
  `/keys` volume and must never be regenerated or removed as routine cleanup; source credentials
  are entered in the web page and encrypted.
- `requirements-dev.in` must include pytest, pytest-cov, hypothesis, ruff, mypy and pip-audit.
  mypy and coverage targets are configured in `pyproject.toml`.
