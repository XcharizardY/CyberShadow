"""Shared test environment.

Settings are cached on first use, so the JWT secret is set here, before any test module imports the app. A secret
shorter than 32 bytes makes PyJWT emit an InsecureKeyLengthWarning on every token operation; tests that need a weak
or default secret pass one explicitly (see test_authorization_and_ingestion.py).
"""
import os
import sys

import pytest

os.environ.setdefault("CYBERSHADOW_JWT_SECRET", "test-only-secret-" + "x" * 32)
# Tests must never open the operator's live data/cybershadow.db (and the Linux runner deliberately hides it).
os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")


@pytest.fixture(autouse=True)
def _fresh_login_throttle():
    """Failed-login counters are process-local state; keep them from leaking between tests.

    Looks the app up in sys.modules instead of importing it, so conftest never triggers app start-up before a test module has set its environment."""
    main = sys.modules.get("app.main")
    if main is not None:
        main.login_throttle.reset()
    yield
