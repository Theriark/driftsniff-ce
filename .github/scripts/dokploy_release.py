#!/usr/bin/env python3
"""Stdlib-only helper: deploy an immutable image to a Dokploy application and verify it.

Subcommands: deploy, assert-image, show-image (read only), health. Secrets come from the
environment only (DOKPLOY_URL, DOKPLOY_API_KEY, CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET)
and are never printed. The Dokploy application id is used only in API calls: log lines, errors
and job-summary text name the application by --application-label (e.g. "the Stage application").
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

IMAGE_RE = re.compile(r"^ghcr\.io/theriark/driftsniff-ce@sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")

# application.update only sets dockerImage to the same immutable digest, so repeating it is
# idempotent. Only transient transport failures and gateway errors are retried, never 4xx.
UPDATE_TIMEOUT_SECONDS = 90
UPDATE_ATTEMPTS = 3
UPDATE_BACKOFF_SECONDS = (5, 15)
RETRYABLE_HTTP_CODES = frozenset({502, 503, 504})

# Read calls (GET) are side-effect free, so they are always safe to repeat. Dokploy answers an
# occasional HTTP 401 on a read although the credentials are valid, so a read also retries
# on 401: up to 3 retries (4 calls). A 401 on a mutation is never retried.
READ_ATTEMPTS = 4
READ_BACKOFF_SECONDS = (3, 10, 20)
READ_RETRYABLE_HTTP_CODES = RETRYABLE_HTTP_CODES | frozenset({401})

# The re-read after the health check runs when the deployment is already live and verified, so
# it gets a longer budget (7 calls, 123s of backoff) to ride out a 401 window that outlasted
# the short read budget in run 39689087290. It stays fail-closed: if no read ever succeeds, or
# any read reports another digest, the deployment fails.
POST_HEALTH_READ_ATTEMPTS = 7
POST_HEALTH_READ_BACKOFF_SECONDS = (3, 10, 20, 30, 30, 30)

DEFAULT_APPLICATION_LABEL = "the application"

# An API error body is echoed into the public log, so anything that looks like a URL, an IPv4
# address or a dotted host name in it is replaced with <host>.
HOST_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+"
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"
    r"|\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b(?::\d+)?",
    re.IGNORECASE,
)


# Exact strings that must never reach the log, each with its replacement. main() registers the
# application id (-> its label) and the health host; the deploy API host is always included.
_REDACTIONS: dict[str, str] = {}


class DokployError(RuntimeError):
    pass


def redact(value: str, replacement: str) -> None:
    if value.strip():
        _REDACTIONS[value.strip()] = replacement


def sanitize(text: str) -> str:
    """Single choke point for printed text: replace every registered id and known host."""
    redactions = dict(_REDACTIONS)
    host = urllib.parse.urlsplit(os.environ.get("DOKPLOY_URL", "").strip()).hostname
    if host:
        redactions.setdefault(host, "<host>")
    for value, replacement in redactions.items():
        text = re.sub(re.escape(value), lambda _match, r=replacement: r, text, flags=re.IGNORECASE)
    return text


def emit(message: str, *, error: bool = False) -> None:
    """Print one sanitized line and flush so stdout and stderr lines reach the log in true order."""
    message = sanitize(message)
    if error:
        sys.stdout.flush()
        print(message, file=sys.stderr, flush=True)
    else:
        print(message, flush=True)


def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise DokployError(f"Required environment variable {name} is missing")
    return value


def mask(text: str, application_id: str, label: str) -> str:
    """Name the application by its label and hide every host in API error text."""
    if application_id:
        text = text.replace(application_id, label)
    return HOST_RE.sub("<host>", sanitize(text))


def request_json(
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    query: dict[str, str] | None = None,
    timeout: int = 30,
    attempts: int = 1,
    backoff: tuple[int, ...] = UPDATE_BACKOFF_SECONDS,
    label: str = DEFAULT_APPLICATION_LABEL,
) -> Any:
    url = f"{required_env('DOKPLOY_URL').rstrip('/')}/api/{path.lstrip('/')}"
    if query:
        url = f"{url}?{urllib.parse.urlencode(query)}"
    headers = {
        "accept": "application/json",
        "x-api-key": required_env("DOKPLOY_API_KEY"),
        "CF-Access-Client-Id": required_env("CF_ACCESS_CLIENT_ID"),
        "CF-Access-Client-Secret": required_env("CF_ACCESS_CLIENT_SECRET"),
        "User-Agent": "Theriark-GitHub-Actions/1.0",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    application_id = str((payload or query or {}).get("applicationId") or "")
    retryable_codes = READ_RETRYABLE_HTTP_CODES if method == "GET" else RETRYABLE_HTTP_CODES
    body = ""
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read().decode("utf-8", errors="replace")
            break
        except urllib.error.HTTPError as exc:
            detail = mask(exc.read().decode("utf-8", errors="replace")[:500], application_id, label)
            error = DokployError(
                f"The deploy API {method} {path} failed with HTTP {exc.code}: {detail}"
            )
            retryable = exc.code in retryable_codes
            cause: Exception = exc
        except (TimeoutError, urllib.error.URLError) as exc:
            error = DokployError(
                f"The deploy API {method} {path} failed: {mask(str(exc), application_id, label)}"
            )
            retryable = True
            cause = exc
        if not retryable or attempt >= attempts:
            raise error from cause
        delay = backoff[min(attempt - 1, len(backoff) - 1)]
        emit(
            f"WARN: {error}; attempt {attempt}/{attempts}, retrying in {delay}s",
            error=True,
        )
        time.sleep(delay)
    if not body.strip():
        return {}
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return body


def find_key(value: Any, key: str) -> Any | None:
    if isinstance(value, dict):
        if key in value:
            return value[key]
        children: list[Any] = list(value.values())
    elif isinstance(value, list):
        children = list(value)
    else:
        return None
    for child in children:
        found = find_key(child, key)
        if found is not None:
            return found
    return None


def write_output(name: str, value: str) -> None:
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"{name}={value}\n")


def validate_image(image: str) -> None:
    if not IMAGE_RE.fullmatch(image):
        raise DokployError(
            "Image must be ghcr.io/theriark/driftsniff-ce@sha256:<64 lowercase hex characters>"
        )


def validate_commit(commit: str) -> None:
    if not COMMIT_RE.fullmatch(commit):
        raise DokployError("Expected commit must be a full lowercase 40-character SHA")


def current_image(
    application_id: str,
    *,
    label: str = DEFAULT_APPLICATION_LABEL,
    allow_missing: bool = False,
    attempts: int = READ_ATTEMPTS,
    backoff: tuple[int, ...] = READ_BACKOFF_SECONDS,
) -> str:
    """Return the application's dockerImage.

    Strict by default: an absent, null or blank image raises. With allow_missing=True such a
    value returns "" instead (an application that has never been deployed has no image yet).
    A value of any other type always raises. The read is retried on HTTP 401, gateway errors
    and transport failures (READ_ATTEMPTS by default, or the caller's own bounded budget).
    """
    response = request_json(
        "GET",
        "application.one",
        query={"applicationId": application_id},
        attempts=attempts,
        backoff=backoff,
        label=label,
    )
    image = find_key(response, "dockerImage")
    if isinstance(image, str) and image.strip():
        return image.strip()
    if allow_missing and (image is None or isinstance(image, str)):
        return ""
    raise DokployError(f"Could not read dockerImage for {label}")


def wait_health(url: str, timeout_seconds: int, expected_commit: str) -> None:
    """Require two consecutive HTTP 200 answers with status ok and the exact commit.

    The host is never printed: the repository is public, so the log names the health endpoint only.
    """
    validate_commit(expected_commit)
    host = urllib.parse.urlsplit(url).hostname or ""
    deadline = time.monotonic() + timeout_seconds
    last = "health endpoint did not respond"
    matches = 0
    while time.monotonic() < deadline:
        request = urllib.request.Request(
            url, headers={"accept": "application/json", "User-Agent": "Theriark-GitHub-Actions/1.0"}
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                body = response.read().decode("utf-8", errors="replace")
                status_code = response.status
            payload = json.loads(body)
            observed = str(payload.get("commit") or "")
            if status_code != 200 or payload.get("status") != "ok":
                matches = 0
                last = f"HTTP {status_code}, status {payload.get('status')!r}"
            elif observed != expected_commit:
                matches = 0
                last = f"healthy but reports commit {observed or 'none'}; waiting for {expected_commit}"
            else:
                matches += 1
                if matches >= 2:
                    emit(
                        f"PASS: health endpoint healthy on commit {observed} (two consecutive answers)"
                    )
                    return
                last = "first matching answer; confirming"
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, AttributeError) as exc:
            matches = 0
            last = str(exc).replace(host, "<host>") if host else str(exc)
        emit(f"WAIT: health endpoint: {last}")
        time.sleep(5)
    raise DokployError(f"Health check timed out (expected commit {expected_commit}): {last}")


def deploy(args: argparse.Namespace) -> None:
    validate_image(args.image)
    # A freshly prepared application has no image yet: that is a first deploy, never a no-op.
    label = args.application_label
    previous = current_image(args.application_id, label=label, allow_missing=True)
    write_output("previous_image", previous)
    write_output("deployed_image", args.image)
    if not previous:
        emit(f"No previous image for {label}; first deployment")
    if previous == args.image and args.noop_ok:
        emit(f"No image change required for {label}")
    else:
        request_json(
            "POST",
            "application.update",
            payload={"applicationId": args.application_id, "dockerImage": args.image},
            timeout=UPDATE_TIMEOUT_SECONDS,
            attempts=UPDATE_ATTEMPTS,
            label=label,
        )
        # Not retried: a repeated deploy request could queue a second deployment.
        request_json(
            "POST",
            "application.deploy",
            payload={
                "applicationId": args.application_id,
                "title": args.title,
                "description": args.description,
            },
            label=label,
        )
        emit(f"Deployment requested for {label}: {args.image}")
    wait_health(args.health_url, args.timeout, args.expected_commit)
    # The deployment is already live and healthy here; the re-read is side-effect free, so it
    # uses the longer post-health budget and still fails closed if it never succeeds.
    observed = current_image(
        args.application_id,
        label=label,
        attempts=POST_HEALTH_READ_ATTEMPTS,
        backoff=POST_HEALTH_READ_BACKOFF_SECONDS,
    )
    if observed != args.image:
        raise DokployError(f"The deployment reports {observed} for {label}, expected {args.image}")
    emit(f"PASS: {label} image is exactly {observed}")


def assert_image(args: argparse.Namespace) -> None:
    validate_image(args.image)
    label = args.application_label
    observed = current_image(args.application_id, label=label)
    if observed != args.image:
        raise DokployError(f"{label} runs {observed}, expected {args.image}")
    emit(f"PASS: {label} runs {observed}")


def show_image(args: argparse.Namespace) -> None:
    """Read only: print the immutable image the application runs and write it as output image."""
    label = args.application_label
    observed = current_image(args.application_id, label=label)
    validate_image(observed)
    write_output("image", observed)
    emit(f"{label} runs {observed}")


def health(args: argparse.Namespace) -> None:
    wait_health(args.health_url, args.timeout, args.expected_commit)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("deploy")
    p.add_argument("--application-id", required=True)
    p.add_argument("--application-label", default=DEFAULT_APPLICATION_LABEL)
    p.add_argument("--image", required=True)
    p.add_argument("--health-url", required=True)
    p.add_argument("--expected-commit", required=True)
    p.add_argument("--title", default="Immutable image deployment")
    p.add_argument("--description", default="Managed by GitHub Actions")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--noop-ok", action="store_true")
    p.set_defaults(func=deploy)

    p = sub.add_parser("assert-image")
    p.add_argument("--application-id", required=True)
    p.add_argument("--application-label", default=DEFAULT_APPLICATION_LABEL)
    p.add_argument("--image", required=True)
    p.set_defaults(func=assert_image)

    p = sub.add_parser("show-image")
    p.add_argument("--application-id", required=True)
    p.add_argument("--application-label", default=DEFAULT_APPLICATION_LABEL)
    p.set_defaults(func=show_image)

    p = sub.add_parser("health")
    p.add_argument("--health-url", required=True)
    p.add_argument("--expected-commit", required=True)
    p.add_argument("--timeout", type=int, default=120)
    p.set_defaults(func=health)
    return parser


def main() -> int:
    try:
        args = build_parser().parse_args()
        if getattr(args, "application_id", ""):
            redact(args.application_id, args.application_label)
        if getattr(args, "health_url", ""):
            redact(urllib.parse.urlsplit(args.health_url).hostname or "", "<host>")
        args.func(args)
        return 0
    except DokployError as exc:
        emit(f"ERROR: {exc}", error=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
