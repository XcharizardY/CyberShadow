"""Regression tests: the network-reachable profile can never run on a guessable JWT secret or in LOCAL mode.

Covers the audit finding about the company-network profile starting from .env.example in LOCAL mode, and the related
token-lifetime and algorithm bounds. Nothing here starts the application; it exercises Settings.validate_for_runtime()
and reads the shipped deployment files.
"""
import re
from pathlib import Path

import pytest

from app.config import DEFAULT_JWT_SECRET, MAX_MCP_TOKEN_MINUTES, ConfigurationError, Settings

REPO_ROOT = Path(__file__).parents[2]
STRONG_SECRET = "k7Qz2vN9xLw4TpR8bYc1HdJ6sMf3UaE5"

# Everything validate_for_runtime() checks that is unrelated to the JWT secret, set to a passing value.
BASE = {
    "bootstrap_admin_password": "",
    "agent_tools_enabled": False,
    "sqlite_encryption_enabled": True,
    "sqlite_encryption_secret": "d" * 40,
}


def _env_example_value(name: str) -> str:
    for line in (REPO_ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"{name} is not set in .env.example")


@pytest.mark.parametrize("mode", ["ON_PREMISES", "CLOUD"])
@pytest.mark.parametrize(
    "secret",
    [DEFAULT_JWT_SECRET, "replace-with-a-long-random-secret-before-production", "short-secret", ""],
    ids=["public-default", "env-example-placeholder", "too-short", "empty"],
)
def test_weak_jwt_secret_is_refused_outside_local_mode(mode, secret):
    with pytest.raises(ConfigurationError, match="JWT_SECRET"):
        Settings(mode=mode, jwt_secret=secret, **BASE).validate_for_runtime()


def test_weak_jwt_secret_only_warns_in_local_mode():
    Settings(mode="LOCAL", jwt_secret=DEFAULT_JWT_SECRET, **BASE).validate_for_runtime()


@pytest.mark.parametrize("mode", ["LOCAL", "ON_PREMISES", "CLOUD"])
def test_strong_jwt_secret_is_accepted_in_every_mode(mode):
    Settings(mode=mode, jwt_secret=STRONG_SECRET, **BASE).validate_for_runtime()


def test_copying_env_example_unchanged_cannot_start_a_company_deployment():
    secret = _env_example_value("CYBERSHADOW_JWT_SECRET")
    password = _env_example_value("CYBERSHADOW_BOOTSTRAP_ADMIN_PASSWORD")
    with pytest.raises(ConfigurationError, match="JWT_SECRET"):
        Settings(mode="ON_PREMISES", jwt_secret=secret, **BASE).validate_for_runtime()
    placeholder_admin = {**BASE, "bootstrap_admin_username": "admin", "bootstrap_admin_password": password}
    with pytest.raises(ConfigurationError, match="BOOTSTRAP_ADMIN_PASSWORD"):
        Settings(mode="ON_PREMISES", jwt_secret=STRONG_SECRET, **placeholder_admin).validate_for_runtime()


def test_company_api_service_forces_a_company_mode_in_compose():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = re.search(r"^  company_api:\n(.*?)(?=^\S)", compose, re.DOTALL | re.MULTILINE)
    assert block is not None, "company_api service not found in docker-compose.yml"
    assert re.search(r"^\s+CYBERSHADOW_MODE: \$\{CYBERSHADOW_COMPANY_MODE:-(ON_PREMISES|CLOUD)\}\s*$", block.group(1), re.MULTILINE)
    assert re.search(r"^\s+CYBERSHADOW_WORKSPACE_TYPE: COMPANY\s*$", block.group(1), re.MULTILINE)
    assert re.search(r'^\s+CYBERSHADOW_WEB_TOOL_ENABLED: "1"\s*$', block.group(1), re.MULTILINE)


@pytest.mark.parametrize("algorithm", ["none", "NONE", "RS256", "ES256", "HS1", ""])
@pytest.mark.parametrize("mode", ["LOCAL", "ON_PREMISES"])
def test_non_hmac_jwt_algorithms_are_refused_in_every_mode(mode, algorithm):
    with pytest.raises(ConfigurationError, match="JWT_ALGORITHM"):
        Settings(mode=mode, jwt_secret=STRONG_SECRET, jwt_algorithm=algorithm, **BASE).validate_for_runtime()


@pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512"])
def test_hmac_jwt_algorithms_are_accepted(algorithm):
    Settings(mode="ON_PREMISES", jwt_secret=STRONG_SECRET, jwt_algorithm=algorithm, **BASE).validate_for_runtime()


@pytest.mark.parametrize("minutes", [0, -1, MAX_MCP_TOKEN_MINUTES + 1, 10_000_000])
def test_mcp_token_lifetime_outside_its_bounds_is_refused(minutes):
    with pytest.raises(ConfigurationError, match="MCP_TOKEN_MINUTES"):
        Settings(mode="LOCAL", jwt_secret=STRONG_SECRET, mcp_token_minutes=minutes, **BASE).validate_for_runtime()


@pytest.mark.parametrize("minutes", [1, 60, MAX_MCP_TOKEN_MINUTES])
def test_mcp_token_lifetime_within_its_bounds_is_accepted(minutes):
    Settings(mode="LOCAL", jwt_secret=STRONG_SECRET, mcp_token_minutes=minutes, **BASE).validate_for_runtime()
