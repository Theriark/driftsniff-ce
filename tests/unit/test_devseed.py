"""Tests for the Development-only test accounts."""

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
import uvicorn

from driftsniff import devseed
from driftsniff.cli import COMMANDS, DEV_COMMANDS, main
from driftsniff.config import Settings
from driftsniff.db.engine import Database, database_path
from driftsniff.db.migrate import upgrade_to_head
from driftsniff.db.tables import USER_ROLES, audit_events, users
from driftsniff.devseed import (
    MARKER_VALUE,
    MARKER_VARIABLE,
    SEED_ROLES,
    DevSeedError,
    DevSeedRefusedError,
    check_development_only,
    check_development_startup,
    password_variable_for,
    passwords_from_env,
    seed_at_startup,
    seed_dev_accounts,
    username_for,
    username_variable_for,
    usernames_from_env,
)
from driftsniff.secrets.redact import RedactingFilter
from driftsniff.web.auth import (
    AuthService,
    LoginFailedError,
    SetupUnavailableError,
    make_password_hasher,
    normalise_username,
)

CHEAP_HASHER = make_password_hasher(memory_kib=8, time_cost=1)
ROOT = Path(__file__).resolve().parents[2]
DEV_HOST = "dev.driftsniff.example"
DEV_URL = f"https://{DEV_HOST}"
# Synthetic values that stand for the generated passwords and for a credential somebody holds.
CANARY = "CANARY-existing-credential-0001"


def configured(role: str) -> str:
    """The synthetic generated value of a role's password variable."""
    return f"CANARY-{role}-generated-0123456789"


def configured_env() -> dict[str, str]:
    return {password_variable_for(role): configured(role) for role in SEED_ROLES}


def configured_values() -> dict[str, str]:
    return {role: configured(role) for role in SEED_ROLES}


@pytest.fixture(autouse=True)
def cheap_hashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The seed hashes with the production cost; the tests need not wait for it."""
    monkeypatch.setattr(devseed, "make_password_hasher", lambda: CHEAP_HASHER)


@pytest.fixture(autouse=True)
def clean_root_log_filters() -> Iterator[None]:
    """serve installs the log filter on the root handlers; do not leave it for other tests."""
    yield
    for handler in logging.getLogger().handlers:
        for item in list(handler.filters):
            if isinstance(item, RedactingFilter):
                handler.removeFilter(item)


@pytest.fixture
def development(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """A Development-marked installation, passwords configured, data directory not yet made."""
    data_dir = tmp_path / "data"
    monkeypatch.setenv("DRIFTSNIFF_DATA_DIR", str(data_dir))
    monkeypatch.setenv(MARKER_VARIABLE, MARKER_VALUE)
    monkeypatch.delenv("DRIFTSNIFF_BASE_URL", raising=False)
    monkeypatch.setenv("DRIFTSNIFF_DEV_HOST_SUFFIX", DEV_HOST)
    for name, value in configured_env().items():
        monkeypatch.setenv(name, value)
    return data_dir


@pytest.fixture
def migrated(tmp_path: Path) -> Iterator[Database]:
    """A migrated database without any user."""
    database = Database(database_path(tmp_path))
    try:
        upgrade_to_head(database)
        yield database
    finally:
        database.close()


def stored_accounts(data_dir: Path) -> dict[str, tuple[str, str]]:
    """Every user in the database: user name to (role, password hash)."""
    database = Database(database_path(data_dir))
    try:
        with database.read() as connection:
            rows = connection.execute(
                sa.select(users.c.username, users.c.role, users.c.password_hash)
            ).all()
    finally:
        database.close()
    return {row.username: (row.role, row.password_hash) for row in rows}


def can_sign_in(data_dir: Path, username: str, secret: str) -> bool:
    database = Database(database_path(data_dir))
    try:
        AuthService(database, hasher=CHEAP_HASHER).login(username, secret, "127.0.0.1")
    except LoginFailedError:
        return False
    finally:
        database.close()
    return True


def everything_stored_in(data_dir: Path) -> bytes:
    """The bytes of every file under the data directory (database, journal, anything else)."""
    return b"".join(path.read_bytes() for path in sorted(data_dir.rglob("*")) if path.is_file())


# -- the Development-only guard of the command -----------------------------------------------


def test_refuses_without_the_development_marker(
    development: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(MARKER_VARIABLE)
    assert main(["seed-dev-accounts"]) == 1
    assert "Development only" in capsys.readouterr().err
    assert not development.exists()


@pytest.mark.parametrize("value", ["true", "development", "Development-Only-", "stage"])
def test_refuses_a_wrong_marker_value(
    value: str,
    development: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(MARKER_VARIABLE, value)
    assert main(["seed-dev-accounts"]) == 1
    assert "Development only" in capsys.readouterr().err
    assert not development.exists()


@pytest.mark.parametrize(
    "base_url",
    [
        "https://stage.driftsniff.example",
        "https://otherdev.driftsniff.example",
        "https://driftsniff.example",
        "https://driftsniff.example.com",
        "https://dev.driftsniff.example.com",
        "https://example.com/dev.driftsniff.example",
    ],
)
def test_refuses_a_stage_or_production_address_even_with_the_marker(
    base_url: str,
    development: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DRIFTSNIFF_BASE_URL", base_url)
    monkeypatch.setenv("DRIFTSNIFF_DEV_HOST_SUFFIX", DEV_HOST)
    assert main(["seed-dev-accounts"]) == 1
    assert "not a Development address" in capsys.readouterr().err
    assert not development.exists()


def test_refuses_without_the_configured_passwords(
    development: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(password_variable_for("operator"))
    assert main(["seed-dev-accounts"]) == 1
    error = capsys.readouterr().err
    assert password_variable_for("operator") in error
    assert password_variable_for("admin") not in error
    assert not development.exists()


@pytest.mark.parametrize(
    "base_url",
    [
        DEV_URL,
        f"https://ce.{DEV_HOST}",
        f"https://{DEV_HOST.upper()}:8443",
        "http://localhost:8080",
        "http://127.0.0.1:9000",
    ],
)
def test_accepts_the_development_addresses(base_url: str) -> None:
    settings = Settings.from_env(
        {"DRIFTSNIFF_BASE_URL": base_url, "DRIFTSNIFF_DEV_HOST_SUFFIX": DEV_HOST}
    )
    check_development_only(settings, {MARKER_VARIABLE: MARKER_VALUE})


def test_without_the_host_setting_only_localhost_is_a_development_address() -> None:
    local = Settings.from_env({"DRIFTSNIFF_BASE_URL": "http://localhost:8080"})
    check_development_only(local, {MARKER_VARIABLE: MARKER_VALUE})
    remote = Settings.from_env({"DRIFTSNIFF_BASE_URL": DEV_URL})
    assert remote.dev_host_suffix is None
    with pytest.raises(DevSeedRefusedError, match="DRIFTSNIFF_DEV_HOST_SUFFIX is not set"):
        check_development_only(remote, {MARKER_VARIABLE: MARKER_VALUE})
    with pytest.raises(DevSeedRefusedError):
        check_development_startup(remote)
    with pytest.raises(DevSeedRefusedError):
        check_development_startup(local)


def test_the_startup_guard_passes_only_the_configured_host() -> None:
    check_development_startup(
        Settings.from_env({"DRIFTSNIFF_BASE_URL": DEV_URL, "DRIFTSNIFF_DEV_HOST_SUFFIX": DEV_HOST})
    )
    stage = Settings.from_env(
        {
            "DRIFTSNIFF_BASE_URL": "https://stage.driftsniff.example",
            "DRIFTSNIFF_DEV_HOST_SUFFIX": DEV_HOST,
        }
    )
    with pytest.raises(DevSeedRefusedError, match=f"expected the host {DEV_HOST}"):
        check_development_startup(stage)


def test_an_address_alone_is_not_enough_without_the_marker() -> None:
    settings = Settings.from_env({"DRIFTSNIFF_BASE_URL": "http://localhost:8080"})
    with pytest.raises(DevSeedRefusedError):
        check_development_only(settings, {})


@pytest.mark.parametrize(
    "name", ["deploy/dokploy.json", "compose.yaml", "Dockerfile", ".github/workflows/ci.yml"]
)
def test_no_deployment_file_sets_the_marker(name: str) -> None:
    assert MARKER_VARIABLE not in (ROOT / name).read_text(encoding="utf-8")


# -- the manifest ----------------------------------------------------------------------------

PREVIOUS_ENV = [
    {"name": "DRIFTSNIFF_BASE_URL", "kind": "base_url"},
    {"name": "DRIFTSNIFF_TRUSTED_PROXY", "kind": "literal", "value": "true"},
    {"name": "DRIFTSNIFF_LOG_LEVEL", "kind": "literal", "value": "info"},
    {"name": "DRIFTSNIFF_PORT", "kind": "literal", "value": "8080"},
    {"name": "DRIFTSNIFF_DATA_DIR", "kind": "literal", "value": "/data"},
    {"name": "DRIFTSNIFF_KEY_FILE", "kind": "literal", "value": "/keys/master.key"},
]


def manifest() -> dict[str, object]:
    document: dict[str, object] = json.loads(
        (ROOT / "deploy" / "dokploy.json").read_text(encoding="utf-8")
    )
    return document


def test_the_manifest_keeps_the_database_the_volumes_and_every_earlier_setting() -> None:
    document = manifest()
    assert set(document) == {"database", "volumes", "env", "browserAccounts"}
    assert document["database"] is None
    assert document["volumes"] == ["/data", "/keys"]
    env = document["env"]
    assert isinstance(env, list)
    assert env[: len(PREVIOUS_ENV)] == PREVIOUS_ENV


def test_the_generated_passwords_are_declared_without_a_value() -> None:
    env = manifest()["env"]
    assert isinstance(env, list)
    declared = [item for item in env if item not in PREVIOUS_ENV and item["kind"] != "literal"]
    assert declared == [
        {"name": password_variable_for(role), "kind": "token24"} for role in SEED_ROLES
    ]


def test_the_seed_user_names_of_the_manifest_are_the_browser_accounts() -> None:
    # without these the seed looks for the role names, skips every role the test site's own
    # users hold, and never checks or resets the passwords the browser accounts sign in with
    document = manifest()
    env, accounts = document["env"], document["browserAccounts"]
    assert isinstance(env, list) and isinstance(accounts, list)
    literals = {item["name"]: item["value"] for item in env if item["kind"] == "literal"}
    configured = usernames_from_env(literals)
    assert {item["label"]: item["email"] for item in accounts} == configured
    for role in SEED_ROLES:
        assert username_variable_for(role) in literals


def test_the_browser_accounts_have_only_the_allowed_fields_and_match_the_seed() -> None:
    accounts = manifest()["browserAccounts"]
    assert isinstance(accounts, list)
    assert [item["label"] for item in accounts] == list(SEED_ROLES)
    # the email of each entry is the user name the seed is configured with on the test site:
    # a valid user name, one per role, never a role name (those came back on every start)
    emails = [item["email"] for item in accounts]
    assert len(set(emails)) == len(emails)
    for item, role in zip(accounts, SEED_ROLES, strict=True):
        assert set(item) == {"email", "label", "passwordEnv"}
        assert item["passwordEnv"] == password_variable_for(role)
        assert normalise_username(item["email"]) == item["email"]
        assert item["email"] not in SEED_ROLES


def test_every_password_variable_of_the_accounts_is_a_generated_development_password() -> None:
    document = manifest()
    env = document["env"]
    accounts = document["browserAccounts"]
    assert isinstance(env, list)
    assert isinstance(accounts, list)
    generated = {item["name"] for item in env if item["kind"] == "token24"}
    for item in accounts:
        assert item["passwordEnv"] in generated
        assert re.fullmatch(r"DRIFTSNIFF_DEV_[A-Z]+_PASSWORD", item["passwordEnv"])


def test_no_password_literal_is_in_the_manifest() -> None:
    text = (ROOT / "deploy" / "dokploy.json").read_text(encoding="utf-8")
    assert "CANARY" not in text
    env = manifest()["env"]
    assert isinstance(env, list)
    for item in env:
        if "PASSWORD" in item["name"]:
            assert set(item) == {"name", "kind"}


# -- what the command creates ----------------------------------------------------------------


def test_creates_one_account_per_role_with_the_configured_passwords(
    development: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["seed-dev-accounts"]) == 0
    accounts = stored_accounts(development)
    assert set(accounts) == set(SEED_ROLES)
    for role in SEED_ROLES:
        assert accounts[username_for(role)][0] == role
        assert can_sign_in(development, username_for(role), configured(role))
        assert not can_sign_in(development, username_for(role), configured("other"))
    output = capsys.readouterr().out
    for role in SEED_ROLES:
        assert f"{role}: created" in output


def test_the_roles_are_the_roles_of_the_product() -> None:
    assert set(SEED_ROLES) == set(USER_ROLES)


def test_the_command_writes_no_file_of_credentials(development: Path) -> None:
    assert main(["seed-dev-accounts"]) == 0
    names = {path.name for path in development.rglob("*") if path.is_file()}
    assert not any("credential" in name for name in names)
    assert not any(name.endswith(".json") for name in names)


def test_a_second_run_changes_nothing(
    development: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["seed-dev-accounts"]) == 0
    capsys.readouterr()
    before = stored_accounts(development)
    assert main(["seed-dev-accounts"]) == 0
    output = capsys.readouterr().out
    assert stored_accounts(development) == before
    for role in SEED_ROLES:
        assert f"{role}: already exists, unchanged" in output
    assert "created" not in output
    assert "not the configured one" not in output


def test_a_missing_account_is_added_and_the_others_are_left_alone(development: Path) -> None:
    assert main(["seed-dev-accounts"]) == 0
    before = stored_accounts(development)
    database = Database(database_path(development))
    try:
        with database.write() as connection:
            connection.execute(sa.delete(users).where(users.c.username == username_for("viewer")))
    finally:
        database.close()
    assert main(["seed-dev-accounts"]) == 0
    after = stored_accounts(development)
    assert after["admin"] == before["admin"]
    assert after["operator"] == before["operator"]
    assert can_sign_in(development, username_for("viewer"), configured("viewer"))


# -- existing accounts and data --------------------------------------------------------------


def test_a_test_account_never_takes_the_name_of_a_deleted_user(migrated: Database) -> None:
    with migrated.write() as connection:
        connection.execute(
            sa.insert(audit_events).values(
                at="2026-12-15T10:00:00Z",
                actor="root",
                action="user.deleted",
                target="viewer",
                detail={"role": "viewer"},
            )
        )
    with pytest.raises(DevSeedError, match="names a deleted user") as caught:
        seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    assert username_variable_for("viewer") in str(caught.value)


def test_other_users_and_their_data_are_preserved(migrated: Database) -> None:
    auth = AuthService(migrated, hasher=CHEAP_HASHER)
    auth.create_user("alice", CANARY, "operator")
    with migrated.read() as connection:
        before = connection.execute(sa.select(users)).all()
    seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    with migrated.read() as connection:
        rows = connection.execute(sa.select(users).order_by(users.c.id)).all()
    assert rows[: len(before)] == before
    # alice holds the operator role, so no "operator" account is added beside her
    assert {row.username for row in rows} == {"alice", "admin", "viewer"}
    assert auth.login("alice", CANARY, "127.0.0.1").principal.role == "operator"


def test_an_existing_account_with_another_password_is_left_alone_and_reported(
    migrated: Database,
) -> None:
    auth = AuthService(migrated, hasher=CHEAP_HASHER)
    auth.create_user(username_for("admin"), CANARY, "admin")
    with migrated.read() as connection:
        before = connection.execute(
            sa.select(users.c.password_hash).where(users.c.username == "admin")
        ).scalar_one()
    report = seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    assert report.existing == ("admin",)
    assert report.created == ("operator", "viewer")
    assert report.differing == ("admin",)
    with migrated.read() as connection:
        after = connection.execute(
            sa.select(users.c.password_hash).where(users.c.username == "admin")
        ).scalar_one()
    assert after == before
    assert auth.login(username_for("admin"), CANARY, "127.0.0.1").principal.role == "admin"


def test_the_command_reports_an_account_with_another_password(
    development: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    development.mkdir(parents=True)
    database = Database(database_path(development))
    try:
        upgrade_to_head(database)
        AuthService(database, hasher=CHEAP_HASHER).create_user("viewer", CANARY, "viewer")
    finally:
        database.close()
    assert main(["seed-dev-accounts"]) == 0
    output = capsys.readouterr().out
    assert "viewer: the stored password is not the configured one" in output
    assert "--reset-passwords" in output
    assert CANARY not in output


def test_an_account_with_another_role_stops_the_run_before_any_change(migrated: Database) -> None:
    AuthService(migrated, hasher=CHEAP_HASHER).create_user(
        username_for("admin"), "a long enough password", "viewer"
    )
    with pytest.raises(DevSeedError, match="another role"):
        seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    with migrated.read() as connection:
        names = {row.username for row in connection.execute(sa.select(users.c.username))}
    assert names == {username_for("admin")}


def test_the_first_admin_setup_is_gone_after_the_seed(migrated: Database) -> None:
    auth = AuthService(migrated, hasher=CHEAP_HASHER)
    setup_code = auth.issue_setup_code()
    seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    assert auth.has_admin()
    with pytest.raises(SetupUnavailableError):
        auth.complete_setup(setup_code, "ada", "a long enough password", "127.0.0.1")


# -- the configured passwords ----------------------------------------------------------------


def test_passwords_from_env_names_every_missing_variable_and_no_value() -> None:
    env = {password_variable_for("admin"): configured("admin")}
    with pytest.raises(DevSeedError) as caught:
        passwords_from_env(env)
    message = str(caught.value)
    assert password_variable_for("operator") in message
    assert password_variable_for("viewer") in message
    assert configured("admin") not in message


def test_an_empty_variable_counts_as_missing() -> None:
    env = {**configured_env(), password_variable_for("viewer"): ""}
    with pytest.raises(DevSeedError, match=password_variable_for("viewer")):
        passwords_from_env(env)


def test_a_password_below_the_policy_is_refused_without_showing_it() -> None:
    short = "CANARY-pw"
    env = {**configured_env(), password_variable_for("admin"): short}
    with pytest.raises(DevSeedError) as caught:
        passwords_from_env(env)
    assert password_variable_for("admin") in str(caught.value)
    assert short not in str(caught.value)


def test_a_password_that_is_its_accounts_user_name_is_refused_without_showing_it() -> None:
    name = "CANARY-operator-name"
    env = {
        **configured_env(),
        username_variable_for("operator"): name,
        password_variable_for("operator"): name.upper(),
    }
    with pytest.raises(DevSeedError, match="must not be the user name") as caught:
        passwords_from_env(env)
    assert password_variable_for("operator") in str(caught.value)
    assert name.upper() not in str(caught.value) and name not in str(caught.value).lower()


def test_passwords_from_env_returns_the_values_by_role() -> None:
    assert passwords_from_env(configured_env()) == configured_values()


# -- resetting passwords ---------------------------------------------------------------------


def test_reset_passwords_replaces_them_unlocks_and_ends_sessions(
    development: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert main(["seed-dev-accounts"]) == 0
    database = Database(database_path(development))
    try:
        auth = AuthService(database, hasher=CHEAP_HASHER)
        grant = auth.login(username_for("operator"), configured("operator"), "127.0.0.1")
        with database.write() as connection:
            connection.execute(
                sa.update(users)
                .where(users.c.username == username_for("viewer"))
                .values(failed_logins=4, locked_until="2999-01-01T00:00:00Z", disabled=True)
            )
    finally:
        database.close()
    for role in SEED_ROLES:
        monkeypatch.setenv(password_variable_for(role), configured(role) + "-rotated")
    assert main(["seed-dev-accounts", "--reset-passwords"]) == 0
    for role in SEED_ROLES:
        assert not can_sign_in(development, username_for(role), configured(role))
        assert can_sign_in(development, username_for(role), configured(role) + "-rotated")
    database = Database(database_path(development))
    try:
        assert AuthService(database, hasher=CHEAP_HASHER).authenticate(grant.cookie_value) is None
        with database.read() as connection:
            actions = connection.execute(sa.select(audit_events.c.action)).scalars().all()
    finally:
        database.close()
    assert actions.count(devseed.ACTION_CREDENTIALS_RESET) == len(SEED_ROLES)


# -- nothing secret is printed, logged or stored in clear ------------------------------------


def test_no_password_reaches_the_output_the_logs_or_the_disk(
    development: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    assert main(["seed-dev-accounts"]) == 0
    assert main(["seed-dev-accounts"]) == 0
    assert main(["seed-dev-accounts", "--reset-passwords"]) == 0
    monkeypatch.delenv(password_variable_for("viewer"))
    assert main(["seed-dev-accounts"]) == 1
    captured = capsys.readouterr()
    shown = captured.out + captured.err + caplog.text
    stored = everything_stored_in(development)
    for role in SEED_ROLES:
        assert configured(role) not in shown
        assert configured(role).encode() not in stored
    assert "CANARY" not in shown


def test_the_output_names_the_user_names(
    development: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["seed-dev-accounts"]) == 0
    output = capsys.readouterr().out
    for role in SEED_ROLES:
        assert f"user name {username_for(role)}" in output


# -- the start-up hook -----------------------------------------------------------------------


def settings_for(url: str) -> Settings:
    return Settings.from_env({"DRIFTSNIFF_BASE_URL": url, "DRIFTSNIFF_DEV_HOST_SUFFIX": DEV_HOST})


def user_names(database: Database) -> set[str]:
    with database.read() as connection:
        return {row.username for row in connection.execute(sa.select(users.c.username))}


def test_startup_does_nothing_and_logs_nothing_without_the_variables(
    migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    assert seed_at_startup(settings_for(DEV_URL), {}, migrated) is None
    assert user_names(migrated) == set()
    assert caplog.records == []


def test_startup_creates_the_accounts_on_a_development_address(
    migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    report = seed_at_startup(settings_for(DEV_URL), configured_env(), migrated)
    assert report is not None
    assert report.created == SEED_ROLES
    assert user_names(migrated) == set(SEED_ROLES)
    assert "created" in caplog.text
    assert "CANARY" not in caplog.text


def test_startup_is_a_no_op_the_second_time(
    migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    seed_at_startup(settings_for(DEV_URL), configured_env(), migrated)
    with migrated.read() as connection:
        before = connection.execute(sa.select(users).order_by(users.c.id)).all()
    caplog.clear()
    caplog.set_level(logging.DEBUG)
    report = seed_at_startup(settings_for(DEV_URL), configured_env(), migrated)
    assert report is not None
    assert report.created == ()
    assert report.existing == SEED_ROLES
    with migrated.read() as connection:
        assert connection.execute(sa.select(users).order_by(users.c.id)).all() == before
    assert "already exist" in caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "https://stage.driftsniff.example",
        "https://otherdev.driftsniff.example",
        "https://driftsniff.example",
        "https://dev.driftsniff.example.com",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
    ],
)
def test_startup_never_seeds_a_stage_production_or_local_address(
    url: str, migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    assert seed_at_startup(settings_for(url), configured_env(), migrated) is None
    assert user_names(migrated) == set()
    assert "not a Development address" in caplog.text
    assert "CANARY" not in caplog.text


def test_startup_with_an_incomplete_configuration_logs_the_names_and_changes_nothing(
    migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    env = {password_variable_for("admin"): configured("admin")}
    assert seed_at_startup(settings_for(DEV_URL), env, migrated) is None
    assert user_names(migrated) == set()
    assert password_variable_for("operator") in caplog.text
    assert "CANARY" not in caplog.text


def test_startup_survives_a_database_failure(
    caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    caplog.set_level(logging.DEBUG)
    database = Database(database_path(tmp_path))
    try:
        assert seed_at_startup(settings_for(DEV_URL), configured_env(), database) is None
    finally:
        database.close()
    assert "not seeded" in caplog.text
    assert "CANARY" not in caplog.text


def test_serve_seeds_the_accounts_before_the_setup_code_and_leaks_nothing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: None)
    data_dir = tmp_path / "data"
    monkeypatch.setenv("DRIFTSNIFF_DATA_DIR", str(data_dir))
    monkeypatch.setenv("DRIFTSNIFF_KEY_FILE", str(tmp_path / "keys" / "master.key"))
    monkeypatch.setenv("DRIFTSNIFF_BASE_URL", DEV_URL)
    monkeypatch.setenv("DRIFTSNIFF_DEV_HOST_SUFFIX", DEV_HOST)
    monkeypatch.delenv(MARKER_VARIABLE, raising=False)
    for name, value in configured_env().items():
        monkeypatch.setenv(name, value)
    assert main(["serve"]) == 0
    assert main(["serve"]) == 0
    captured = capsys.readouterr()
    assert "setup code" not in captured.out
    assert set(stored_accounts(data_dir)) == set(SEED_ROLES)
    for role in SEED_ROLES:
        assert can_sign_in(data_dir, username_for(role), configured(role))
    shown = captured.out + captured.err + caplog.text
    assert "CANARY" not in shown
    assert b"CANARY" not in everything_stored_in(data_dir)


def test_serve_on_stage_ignores_the_variables(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: None)
    data_dir = tmp_path / "data"
    monkeypatch.setenv("DRIFTSNIFF_DATA_DIR", str(data_dir))
    monkeypatch.setenv("DRIFTSNIFF_KEY_FILE", str(tmp_path / "keys" / "master.key"))
    monkeypatch.setenv("DRIFTSNIFF_BASE_URL", "https://stage.driftsniff.example")
    monkeypatch.setenv("DRIFTSNIFF_DEV_HOST_SUFFIX", DEV_HOST)
    monkeypatch.setenv(MARKER_VARIABLE, MARKER_VALUE)
    for name, value in configured_env().items():
        monkeypatch.setenv(name, value)
    assert main(["serve"]) == 0
    assert stored_accounts(data_dir) == {}
    assert "first-run setup code" in capsys.readouterr().out


# -- the command line ------------------------------------------------------------------------


def test_the_seed_command_is_listed_apart_from_the_six_product_commands(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert set(DEV_COMMANDS) == {"seed-dev-accounts"}
    assert not set(DEV_COMMANDS) & set(COMMANDS)
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    assert "seed-dev-accounts" in capsys.readouterr().out


# -- the configured user names ---------------------------------------------------------------

PERSONS = {"admin": "ana.admin", "operator": "olga.operator", "viewer": "vic.viewer"}


def persons_env() -> dict[str, str]:
    return {username_variable_for(role): name for role, name in PERSONS.items()}


def roles_by_name(database: Database) -> dict[str, str]:
    with database.read() as connection:
        rows = connection.execute(sa.select(users.c.username, users.c.role)).all()
    return {row.username: row.role for row in rows}


def test_the_user_names_default_to_the_role_names() -> None:
    assert usernames_from_env({}) == {role: role for role in SEED_ROLES}
    assert username_variable_for("admin") == "DRIFTSNIFF_DEV_ADMIN_USERNAME"


def test_the_user_names_come_from_the_variables_trimmed_and_lower_case() -> None:
    env = {**persons_env(), username_variable_for("viewer"): "  Vic.Viewer "}
    assert usernames_from_env(env) == PERSONS


@pytest.mark.parametrize(
    "bad",
    [{"admin": "a"}, {"admin": "has space"}, {"operator": "ana.admin", "admin": "ana.admin"}],
)
def test_a_bad_or_shared_user_name_is_refused_by_variable_name(bad: dict[str, str]) -> None:
    env = {username_variable_for(role): name for role, name in bad.items()}
    with pytest.raises(DevSeedError) as caught:
        usernames_from_env(env)
    if len(set(bad.values())) < len(bad):
        assert "must differ" in str(caught.value)
    else:
        (role,) = bad
        assert str(caught.value).startswith(f"{username_variable_for(role)} does not meet")


def test_startup_creates_the_accounts_under_the_configured_user_names(
    migrated: Database,
) -> None:
    report = seed_at_startup(settings_for(DEV_URL), {**configured_env(), **persons_env()}, migrated)
    assert report is not None and report.created == SEED_ROLES
    assert roles_by_name(migrated) == {name: role for role, name in PERSONS.items()}
    auth = AuthService(migrated, hasher=CHEAP_HASHER)
    principal = auth.login(PERSONS["operator"], configured("operator"), "127.0.0.1").principal
    assert principal.role == "operator"


def test_an_installation_with_its_own_admin_gets_no_admin_row(migrated: Database) -> None:
    # the installation already has an admin under another name: the seed must not add "admin"
    AuthService(migrated, hasher=CHEAP_HASHER).create_user("own.admin", CANARY, "admin")
    report = seed_dev_accounts(migrated, configured_values(), hasher=CHEAP_HASHER)
    assert report.skipped == ("admin",)
    assert report.created == ("operator", "viewer")
    assert roles_by_name(migrated) == {
        "own.admin": "admin",
        "operator": "operator",
        "viewer": "viewer",
    }


def test_a_held_role_is_skipped_on_every_start_and_nothing_returns(
    migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    # the installation's own users hold every role under other names, one of them disabled
    auth = AuthService(migrated, hasher=CHEAP_HASHER)
    for role, name in PERSONS.items():
        auth.create_user(name, CANARY, role)
    with migrated.write() as connection:
        connection.execute(
            sa.update(users).where(users.c.username == PERSONS["viewer"]).values(disabled=True)
        )
    caplog.set_level(logging.DEBUG)
    for _ in range(2):
        report = seed_at_startup(settings_for(DEV_URL), configured_env(), migrated)
        assert report is not None
        assert report.created == () and report.skipped == SEED_ROLES
    assert set(roles_by_name(migrated)) == set(PERSONS.values())
    assert "another user holds it" in caplog.text
    assert "CANARY" not in caplog.text


def test_the_configured_accounts_that_exist_are_left_alone(migrated: Database) -> None:
    auth = AuthService(migrated, hasher=CHEAP_HASHER)
    for role, name in PERSONS.items():
        auth.create_user(name, CANARY, role)
    report = seed_dev_accounts(
        migrated, configured_values(), usernames=PERSONS, hasher=CHEAP_HASHER
    )
    assert report.existing == SEED_ROLES and report.created == () and report.skipped == ()
    assert report.differing == SEED_ROLES
    assert set(roles_by_name(migrated)) == set(PERSONS.values())


def test_a_stage_address_is_refused_with_configured_user_names(
    migrated: Database, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    env = {**configured_env(), **persons_env()}
    assert seed_at_startup(settings_for("https://stg.driftsniff.example"), env, migrated) is None
    assert user_names(migrated) == set()
    assert "not a Development address" in caplog.text


def test_the_command_uses_the_configured_user_names(
    development: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in persons_env().items():
        monkeypatch.setenv(name, value)
    assert main(["seed-dev-accounts"]) == 0
    output = capsys.readouterr().out
    for role, name in PERSONS.items():
        assert f"{role}: created (user name {name})" in output
