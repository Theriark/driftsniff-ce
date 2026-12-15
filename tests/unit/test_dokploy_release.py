"""Unit tests for the Dokploy release helper (.github/scripts/dokploy_release.py)."""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "dokploy_release.py"
IMAGE = "ghcr.io/theriark/driftsniff-ce@sha256:" + "a" * 64
OTHER_IMAGE = "ghcr.io/theriark/driftsniff-ce@sha256:" + "b" * 64
COMMIT = "c" * 40
APP = "app-1"

EMPTY_IMAGE_RESPONSES: list[dict[str, Any]] = [
    {"dockerImage": ""},
    {"dockerImage": "   "},
    {"dockerImage": None},
    {},
    {"data": {"name": "app"}},
]


def load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dokploy_release", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeDokploy:
    """Stands in for request_json: serves application.one answers in order, records POSTs."""

    def __init__(self, one_responses: list[dict[str, Any]]) -> None:
        self.one_responses = list(one_responses)
        self.posts: list[str] = []

    def __call__(self, method: str, path: str, **_kwargs: Any) -> Any:
        if method == "GET" and path == "application.one":
            return self.one_responses.pop(0)
        self.posts.append(path)
        return {}


def make_args(**overrides: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "application_id": APP,
        "application_label": "the Stage application",
        "image": IMAGE,
        "health_url": "https://example.invalid/healthz",
        "expected_commit": COMMIT,
        "title": "title",
        "description": "description",
        "timeout": 1,
        "noop_ok": False,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def install_fake(
    monkeypatch: pytest.MonkeyPatch, module: ModuleType, responses: list[dict[str, Any]]
) -> FakeDokploy:
    fake = FakeDokploy(responses)
    monkeypatch.setattr(module, "request_json", fake)
    monkeypatch.setattr(module, "wait_health", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    return fake


@pytest.mark.parametrize("noop_ok", [False, True])
@pytest.mark.parametrize("previous", EMPTY_IMAGE_RESPONSES)
def test_empty_previous_image_updates_and_deploys(
    monkeypatch: pytest.MonkeyPatch, previous: dict[str, Any], noop_ok: bool
) -> None:
    module = load_module()
    fake = install_fake(monkeypatch, module, [previous, {"dockerImage": IMAGE}])
    module.deploy(make_args(noop_ok=noop_ok))
    assert fake.posts == ["application.update", "application.deploy"]


def test_same_image_with_noop_ok_skips_update_and_deploy(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake = install_fake(monkeypatch, module, [{"dockerImage": IMAGE}, {"dockerImage": IMAGE}])
    module.deploy(make_args(noop_ok=True))
    assert fake.posts == []


def test_same_image_without_noop_ok_still_deploys(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake = install_fake(monkeypatch, module, [{"dockerImage": IMAGE}, {"dockerImage": IMAGE}])
    module.deploy(make_args())
    assert fake.posts == ["application.update", "application.deploy"]


def test_image_mismatch_after_deploy_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    install_fake(monkeypatch, module, [{"dockerImage": ""}, {"dockerImage": OTHER_IMAGE}])
    with pytest.raises(module.DokployError, match="reports"):
        module.deploy(make_args())


@pytest.mark.parametrize("after", EMPTY_IMAGE_RESPONSES)
def test_missing_image_after_deploy_fails(
    monkeypatch: pytest.MonkeyPatch, after: dict[str, Any]
) -> None:
    module = load_module()
    install_fake(monkeypatch, module, [{"dockerImage": ""}, after])
    with pytest.raises(module.DokployError, match="Could not read dockerImage"):
        module.deploy(make_args())


@pytest.mark.parametrize("response", EMPTY_IMAGE_RESPONSES)
def test_assert_image_is_strict_about_a_missing_image(
    monkeypatch: pytest.MonkeyPatch, response: dict[str, Any]
) -> None:
    module = load_module()
    install_fake(monkeypatch, module, [response])
    with pytest.raises(module.DokployError, match="Could not read dockerImage"):
        module.assert_image(make_args())


def test_current_image_is_strict_unless_allow_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    install_fake(monkeypatch, module, [{}, {}, {"dockerImage": f" {IMAGE} "}])
    with pytest.raises(module.DokployError):
        module.current_image(APP)
    assert module.current_image(APP, allow_missing=True) == ""
    assert module.current_image(APP) == IMAGE


def test_current_image_rejects_a_non_string_even_when_lenient(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    install_fake(monkeypatch, module, [{"dockerImage": 5}])
    with pytest.raises(module.DokployError):
        module.current_image(APP, allow_missing=True)


# --- retry behaviour of request_json (design and tests) ---------------------------


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://dokploy.invalid/api/x", code, "status", Message(), io.BytesIO(b"detail")
    )


class ScriptedUrlopen:
    """Stands in for urlopen so the real request_json runs.

    Each Dokploy endpoint (the last URL path segment) plays its outcomes in order. An exception
    outcome is raised, anything else is returned as a JSON body. Every call is recorded.
    """

    def __init__(self, script: dict[str, list[Any]]) -> None:
        self.script = {name: list(outcomes) for name, outcomes in script.items()}
        self.calls: list[tuple[str, float, dict[str, Any] | None]] = []

    def __call__(self, request: urllib.request.Request, timeout: float = 0) -> FakeResponse:
        name = urllib.parse.urlparse(request.full_url).path.rsplit("/", 1)[-1]
        payload = None
        if isinstance(request.data, bytes):
            payload = json.loads(request.data)
        self.calls.append((name, timeout, payload))
        outcome = self.script[name].pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return FakeResponse(json.dumps(outcome).encode("utf-8"))

    def count(self, name: str) -> int:
        return sum(1 for call in self.calls if call[0] == name)

    def timeouts(self, name: str) -> list[float]:
        return [call[1] for call in self.calls if call[0] == name]


def install_http(
    monkeypatch: pytest.MonkeyPatch, module: ModuleType, script: dict[str, list[Any]]
) -> tuple[ScriptedUrlopen, list[float]]:
    fake = ScriptedUrlopen(script)
    sleeps: list[float] = []
    monkeypatch.setattr(module.urllib.request, "urlopen", fake)
    monkeypatch.setattr(module.time, "sleep", sleeps.append)
    monkeypatch.setattr(module, "wait_health", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.setenv("DOKPLOY_URL", "https://dokploy.invalid")
    monkeypatch.setenv("DOKPLOY_API_KEY", "test-key")
    monkeypatch.setenv("CF_ACCESS_CLIENT_ID", "test-id")
    monkeypatch.setenv("CF_ACCESS_CLIENT_SECRET", "test-secret")
    return fake, sleeps


def test_retry_constants_match_the_reviewed_design() -> None:
    module = load_module()
    assert module.UPDATE_TIMEOUT_SECONDS == 90
    assert module.UPDATE_ATTEMPTS == 3
    assert module.UPDATE_BACKOFF_SECONDS == (5, 15)
    assert module.RETRYABLE_HTTP_CODES == frozenset({502, 503, 504})


def test_read_retry_constants_match_the_design() -> None:
    module = load_module()
    assert module.READ_ATTEMPTS == 4
    assert module.READ_BACKOFF_SECONDS == (3, 10, 20)
    assert module.READ_RETRYABLE_HTTP_CODES == frozenset({401, 502, 503, 504})


def test_post_health_read_budget_is_about_two_minutes_and_bounded() -> None:
    module = load_module()
    assert module.POST_HEALTH_READ_ATTEMPTS == 7
    assert module.POST_HEALTH_READ_BACKOFF_SECONDS == (3, 10, 20, 30, 30, 30)
    # One sleep between each pair of attempts, no more.
    assert len(module.POST_HEALTH_READ_BACKOFF_SECONDS) == module.POST_HEALTH_READ_ATTEMPTS - 1
    assert 100 <= sum(module.POST_HEALTH_READ_BACKOFF_SECONDS) <= 150


@pytest.mark.parametrize("code", [502, 503, 504])
def test_retryable_http_status_is_retried_then_succeeds(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    module = load_module()
    fake, sleeps = install_http(monkeypatch, module, {"application.update": [http_error(code), {}]})
    result = module.request_json("POST", "application.update", payload={"a": 1}, attempts=3)
    assert result == {}
    assert fake.count("application.update") == 2
    assert sleeps == [5]


@pytest.mark.parametrize(
    "failure", [TimeoutError("timed out"), urllib.error.URLError("connection reset")]
)
def test_transport_failure_is_retried_then_succeeds(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch, module, {"application.update": [failure, {"ok": True}]}
    )
    result = module.request_json("POST", "application.update", payload={"a": 1}, attempts=3)
    assert result == {"ok": True}
    assert fake.count("application.update") == 2
    assert sleeps == [5]


def test_retry_exhausts_after_three_calls_with_growing_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {"application.update": [http_error(502), http_error(503), http_error(504), {}]},
    )
    with pytest.raises(module.DokployError, match="HTTP 504") as raised:
        module.request_json("POST", "application.update", payload={"a": 1}, attempts=3)
    assert isinstance(raised.value.__cause__, urllib.error.HTTPError)
    assert fake.count("application.update") == 3
    assert sleeps == [5, 15]


def test_transport_failures_exhaust_after_three_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {"application.update": [TimeoutError("t1"), TimeoutError("t2"), TimeoutError("t3"), {}]},
    )
    with pytest.raises(module.DokployError, match="t3"):
        module.request_json("POST", "application.update", payload={"a": 1}, attempts=3)
    assert fake.count("application.update") == 3
    assert sleeps == [5, 15]


@pytest.mark.parametrize("code", [400, 401, 403, 404, 409, 422, 500])
def test_non_retryable_http_status_fails_at_once(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    module = load_module()
    fake, sleeps = install_http(monkeypatch, module, {"application.update": [http_error(code), {}]})
    with pytest.raises(module.DokployError, match=f"HTTP {code}"):
        module.request_json("POST", "application.update", payload={"a": 1}, attempts=3)
    assert fake.count("application.update") == 1
    assert sleeps == []


def test_a_single_attempt_is_the_default_even_for_a_retryable_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(monkeypatch, module, {"application.one": [http_error(503), {}]})
    with pytest.raises(module.DokployError, match="HTTP 503"):
        module.request_json("GET", "application.one", query={"applicationId": APP})
    assert fake.count("application.one") == 1
    assert sleeps == []


def test_update_is_retried_after_a_gateway_error_and_deploy_is_requested_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}, {"dockerImage": IMAGE}],
            "application.update": [http_error(504), {}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert fake.count("application.update") == 2
    assert fake.count("application.deploy") == 1
    assert sleeps == [5]


def test_exhausted_update_retries_stop_before_application_deploy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}],
            "application.update": [http_error(503), http_error(503), http_error(503), {}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 503"):
        module.deploy(make_args())
    assert fake.count("application.update") == 3
    assert fake.count("application.deploy") == 0
    assert sleeps == [5, 15]


def test_a_client_error_on_update_is_not_retried_and_stops_the_deploy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}],
            "application.update": [http_error(403), {}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 403"):
        module.deploy(make_args())
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 0
    assert sleeps == []


@pytest.mark.parametrize("failure", [http_error(502), http_error(504), TimeoutError("timed out")])
def test_application_deploy_is_a_single_attempt(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}],
            "application.update": [{}],
            "application.deploy": [failure, {}],
        },
    )
    with pytest.raises(module.DokployError):
        module.deploy(make_args())
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 1
    assert sleeps == []


def test_timeouts_are_90_seconds_for_update_and_30_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, _sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}, {"dockerImage": IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert fake.timeouts("application.update") == [90]
    assert fake.timeouts("application.deploy") == [30]
    assert fake.timeouts("application.one") == [30, 30]


def test_success_path_is_unchanged_and_never_sleeps(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": OTHER_IMAGE}, {"dockerImage": IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert [call[0] for call in fake.calls] == [
        "application.one",
        "application.update",
        "application.deploy",
        "application.one",
    ]
    assert fake.calls[1][2] == {"applicationId": APP, "dockerImage": IMAGE}
    assert fake.calls[2][2] == {
        "applicationId": APP,
        "title": "title",
        "description": "description",
    }
    assert sleeps == []


# --- HTTP 401 retry on read calls -------------------------------------------------


def test_read_retried_after_a_401_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch, module, {"application.one": [http_error(401), {"dockerImage": IMAGE}]}
    )
    assert module.current_image(APP) == IMAGE
    assert fake.count("application.one") == 2
    assert sleeps == [3]


def test_read_recovers_on_the_last_allowed_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [
                http_error(401),
                http_error(401),
                http_error(401),
                {"dockerImage": IMAGE},
            ]
        },
    )
    assert module.current_image(APP) == IMAGE
    assert fake.count("application.one") == 4
    assert sleeps == [3, 10, 20]


def test_read_fails_after_four_consecutive_401s(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [
                http_error(401),
                http_error(401),
                http_error(401),
                http_error(401),
                {"dockerImage": IMAGE},
            ]
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 401") as raised:
        module.current_image(APP)
    assert isinstance(raised.value.__cause__, urllib.error.HTTPError)
    assert fake.count("application.one") == 4
    assert sleeps == [3, 10, 20]


@pytest.mark.parametrize("code", [400, 403, 404, 409, 422, 500])
def test_read_does_not_retry_other_client_errors(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch, module, {"application.one": [http_error(code), {"dockerImage": IMAGE}]}
    )
    with pytest.raises(module.DokployError, match=f"HTTP {code}"):
        module.current_image(APP)
    assert fake.count("application.one") == 1
    assert sleeps == []


@pytest.mark.parametrize(
    "failure", [http_error(503), TimeoutError("timed out"), urllib.error.URLError("reset")]
)
def test_read_is_also_retried_on_gateway_and_transport_errors(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch, module, {"application.one": [failure, {"dockerImage": IMAGE}]}
    )
    assert module.current_image(APP) == IMAGE
    assert fake.count("application.one") == 2
    assert sleeps == [3]


def test_assert_image_retries_a_401_read(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch, module, {"application.one": [http_error(401), {"dockerImage": IMAGE}]}
    )
    module.assert_image(make_args())
    assert fake.count("application.one") == 2
    assert sleeps == [3]


def test_assert_image_keeps_the_short_read_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {"application.one": [http_error(401)] * 4 + [{"dockerImage": IMAGE}]},
    )
    with pytest.raises(module.DokployError, match="HTTP 401"):
        module.assert_image(make_args())
    assert fake.count("application.one") == 4
    assert sleeps == [3, 10, 20]


def test_a_401_on_a_mutation_is_never_retried_even_with_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(monkeypatch, module, {"application.deploy": [http_error(401), {}]})
    with pytest.raises(module.DokployError, match="HTTP 401"):
        module.request_json("POST", "application.deploy", payload={"a": 1}, attempts=4)
    assert fake.count("application.deploy") == 1
    assert sleeps == []


def test_a_401_on_a_mutation_is_not_retried_with_the_post_health_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(monkeypatch, module, {"application.update": [http_error(401), {}]})
    with pytest.raises(module.DokployError, match="HTTP 401"):
        module.request_json(
            "POST",
            "application.update",
            payload={"a": 1},
            attempts=module.POST_HEALTH_READ_ATTEMPTS,
            backoff=module.POST_HEALTH_READ_BACKOFF_SECONDS,
        )
    assert fake.count("application.update") == 1
    assert sleeps == []


def test_a_401_on_update_stops_the_deploy_without_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}],
            "application.update": [http_error(401), {}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 401"):
        module.deploy(make_args())
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 0
    assert sleeps == []


def test_a_401_on_the_deploy_request_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}],
            "application.update": [{}],
            "application.deploy": [http_error(401), {}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 401"):
        module.deploy(make_args())
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 1
    assert sleeps == []


def test_initial_read_401_is_retried_before_any_mutation(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [http_error(401), {"dockerImage": ""}, {"dockerImage": IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert [call[0] for call in fake.calls] == [
        "application.one",
        "application.one",
        "application.update",
        "application.deploy",
        "application.one",
    ]
    assert sleeps == [3]


def test_initial_read_keeps_the_short_budget_and_never_mutates_when_it_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [http_error(401)] * 4 + [{"dockerImage": ""}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 401"):
        module.deploy(make_args())
    assert fake.count("application.one") == 4
    assert fake.count("application.update") == 0
    assert fake.count("application.deploy") == 0
    assert sleeps == [3, 10, 20]


def test_post_health_reread_retries_a_401_without_a_second_deployment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The failing case of run 39689087290: healthy on the exact commit, then one read 401."""
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}, http_error(401), {"dockerImage": IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert fake.count("application.one") == 3
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 1
    assert sleeps == [3]


def test_post_health_reread_survives_a_401_window_longer_than_the_short_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Four 401s over ~33s used to fail a deployment that had worked."""
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [
                {"dockerImage": ""},
                *([http_error(401)] * 4),
                {"dockerImage": IMAGE},
            ],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert fake.count("application.one") == 6
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 1
    assert sleeps == [3, 10, 20, 30]


def test_post_health_reread_recovers_on_the_last_allowed_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [
                {"dockerImage": ""},
                *([http_error(401)] * 6),
                {"dockerImage": IMAGE},
            ],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    module.deploy(make_args())
    assert fake.count("application.one") == 8
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 1
    assert sleeps == [3, 10, 20, 30, 30, 30]


def test_post_health_reread_still_fails_after_the_budget_and_never_redeploys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [
                {"dockerImage": ""},
                *([http_error(401)] * 7),
                {"dockerImage": IMAGE},
            ],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 401") as raised:
        module.deploy(make_args())
    assert isinstance(raised.value.__cause__, urllib.error.HTTPError)
    assert fake.count("application.one") == 8
    assert fake.count("application.update") == 1
    assert fake.count("application.deploy") == 1
    assert sleeps == [3, 10, 20, 30, 30, 30]


def test_post_health_reread_still_rejects_a_different_digest_after_a_401(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    fake, _sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}, http_error(401), {"dockerImage": OTHER_IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="reports"):
        module.deploy(make_args())
    assert fake.count("application.deploy") == 1


def test_post_health_reread_does_not_retry_a_404(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    fake, sleeps = install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}, http_error(404), {"dockerImage": IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    with pytest.raises(module.DokployError, match="HTTP 404"):
        module.deploy(make_args())
    assert fake.count("application.one") == 2
    assert sleeps == []


# --- output ordering -------------------------------------------------------------


class RecordingStream:
    """Text stream whose writes only become visible on flush, into one shared log.

    A block-buffered stdout next to an unbuffered stderr reorders lines in a CI log; this
    models that, so the test fails unless the code flushes before it switches stream.
    """

    def __init__(self, name: str, log: list[tuple[str, str]]) -> None:
        self.name = name
        self.log = log
        self.pending: list[str] = []

    def write(self, text: str) -> int:
        self.pending.append(text)
        return len(text)

    def flush(self) -> None:
        text = "".join(self.pending).strip()
        self.pending.clear()
        if text:
            self.log.append((self.name, text))


def test_stderr_warnings_and_stdout_lines_appear_in_true_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    install_http(
        monkeypatch,
        module,
        {
            "application.one": [{"dockerImage": ""}, http_error(401), {"dockerImage": IMAGE}],
            "application.update": [{}],
            "application.deploy": [{}],
        },
    )
    log: list[tuple[str, str]] = []
    out = RecordingStream("stdout", log)
    err = RecordingStream("stderr", log)
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    module.deploy(make_args())
    assert [stream for stream, _text in log] == ["stdout", "stdout", "stderr", "stdout"]
    assert log[0][1].startswith("No previous image")
    assert log[1][1].startswith("Deployment requested")
    assert log[2][1].startswith("WARN:") and "HTTP 401" in log[2][1]
    assert log[3][1].startswith("PASS: the Stage application image is exactly")
    assert out.pending == [] and err.pending == []


def test_the_error_line_is_flushed_after_pending_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    log: list[tuple[str, str]] = []
    out = RecordingStream("stdout", log)
    err = RecordingStream("stderr", log)
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    out.write("buffered stdout line\n")
    module.emit("ERROR: boom", error=True)
    assert log == [("stdout", "buffered stdout line"), ("stderr", "ERROR: boom")]
    assert out.pending == [] and err.pending == []


REAL_APP_ID = "dokployAppId-9f3K2xQ7"


@pytest.mark.parametrize(
    ("argv", "answers"),
    [
        (
            [
                "deploy",
                "--image",
                IMAGE,
                "--health-url",
                "https://example.invalid/healthz",
                "--expected-commit",
                COMMIT,
            ],
            [{"dockerImage": ""}, {"dockerImage": IMAGE}],
        ),
        (
            [
                "deploy",
                "--image",
                IMAGE,
                "--health-url",
                "https://example.invalid/healthz",
                "--expected-commit",
                COMMIT,
                "--noop-ok",
            ],
            [{"dockerImage": IMAGE}] * 2,
        ),
        (
            [
                "deploy",
                "--image",
                IMAGE,
                "--health-url",
                "https://example.invalid/healthz",
                "--expected-commit",
                COMMIT,
            ],
            [{"dockerImage": IMAGE}, {"dockerImage": OTHER_IMAGE}],
        ),
        (
            [
                "deploy",
                "--image",
                IMAGE,
                "--health-url",
                "https://example.invalid/healthz",
                "--expected-commit",
                COMMIT,
            ],
            [{"dockerImage": IMAGE}, {}],
        ),
        (["assert-image", "--image", IMAGE], [{"dockerImage": IMAGE}]),
        (["assert-image", "--image", IMAGE], [{"dockerImage": OTHER_IMAGE}]),
        (["assert-image", "--image", IMAGE], [{}]),
        (["show-image"], [{"dockerImage": IMAGE}]),
    ],
)
def test_the_application_id_is_never_printed_or_written_to_outputs(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    argv: list[str],
    answers: list[dict[str, Any]],
) -> None:
    """The id goes to the API only; the log, errors and step outputs name the label instead."""
    module = load_module()
    fake = install_fake(monkeypatch, module, answers)
    calls: list[dict[str, Any]] = []

    def recording(method: str, path: str, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return fake(method, path, **kwargs)

    monkeypatch.setattr(module, "request_json", recording)
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    label = ["--application-id", REAL_APP_ID, "--application-label", "the Stage application"]
    monkeypatch.setattr(sys, "argv", ["dokploy_release.py", argv[0], *label, *argv[1:]])
    module.main()
    captured = capsys.readouterr()
    printed = captured.out + captured.err + (output.read_text() if output.exists() else "")
    assert REAL_APP_ID not in printed
    assert "the Stage application" in printed
    # Behaviour is unchanged: every API call still addresses the real application id.
    for kwargs in calls:
        body = kwargs.get("query") or kwargs.get("payload") or {}
        assert body["applicationId"] == REAL_APP_ID


FAKE_HOST = "deploy-7h2.internal.example.net"
OTHER_HOST = "10.20.30.40"


@pytest.mark.parametrize(
    ("argv", "outcomes"),
    [
        (
            ["assert-image", "--image", IMAGE],
            [
                urllib.error.HTTPError(
                    f"https://{FAKE_HOST}/api/application.one",
                    404,
                    "status",
                    Message(),
                    io.BytesIO(
                        json.dumps(
                            {
                                "message": f"Application {REAL_APP_ID} not found on {FAKE_HOST}",
                                "url": f"https://{FAKE_HOST}/api/application.one?"
                                f"applicationId={REAL_APP_ID}",
                                "upstream": f"{OTHER_HOST}:3000",
                            }
                        ).encode("utf-8")
                    ),
                )
            ],
        ),
        (
            ["show-image"],
            [
                urllib.error.URLError(
                    "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
                    f"certificate is not valid for '{FAKE_HOST}' ({REAL_APP_ID})"
                )
            ]
            * 4,
        ),
    ],
)
def test_api_errors_never_print_the_application_id_or_a_host(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    argv: list[str],
    outcomes: list[BaseException],
) -> None:
    """An HTTP error body or a transport error naming the id or a host is masked everywhere."""
    module = load_module()
    install_http(monkeypatch, module, {"application.one": list(outcomes)})
    monkeypatch.setenv("DOKPLOY_URL", f"https://{FAKE_HOST}")
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    label = ["--application-id", REAL_APP_ID, "--application-label", "the Stage application"]
    monkeypatch.setattr(sys, "argv", ["dokploy_release.py", argv[0], *label, *argv[1:]])
    assert module.main() == 1
    captured = capsys.readouterr()
    printed = captured.out + captured.err + (output.read_text() if output.exists() else "")
    for secret in (REAL_APP_ID, FAKE_HOST, OTHER_HOST, "internal.example"):
        assert secret not in printed
    assert "ERROR: The deploy API GET application.one failed" in captured.err
    assert "<host>" in captured.err
    assert "Dokploy" not in printed


def test_messages_name_the_application_label(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    log: list[tuple[str, str]] = []
    monkeypatch.setattr(sys, "stdout", RecordingStream("stdout", log))
    install_fake(monkeypatch, module, [{"dockerImage": ""}, {"dockerImage": IMAGE}])
    module.deploy(make_args())
    assert [text for _stream, text in log] == [
        "No previous image for the Stage application; first deployment",
        f"Deployment requested for the Stage application: {IMAGE}",
        f"PASS: the Stage application image is exactly {IMAGE}",
    ]
    install_fake(monkeypatch, module, [{"dockerImage": IMAGE}] * 2)
    module.assert_image(make_args())
    module.show_image(make_args())
    assert log[-2][1] == f"PASS: the Stage application runs {IMAGE}"
    assert log[-1][1] == f"the Stage application runs {IMAGE}"


def test_the_label_defaults_to_a_neutral_name() -> None:
    module = load_module()
    args = module.build_parser().parse_args(["show-image", "--application-id", APP])
    assert args.application_label == "the application"
