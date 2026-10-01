"""Guards for the audit's dependency findings: hashed pins, no dev tools in the image, CI audits what ships."""
import re
from pathlib import Path

REPO_ROOT = Path(__file__).parents[2]
RUNTIME_REQUIREMENTS = REPO_ROOT / "backend" / "requirements.txt"
DEV_REQUIREMENTS = REPO_ROOT / "backend" / "requirements-dev.txt"
RUNTIME_LOCK = REPO_ROOT / "backend" / "requirements.lock"
DEV_LOCK = REPO_ROOT / "backend" / "requirements-dev.lock"
DOCKERFILE = REPO_ROOT / "Dockerfile"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"

PIN = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[^\s;\\]+)(?:\s*;\s*(?P<marker>[^\\]+?))?\s*\\?$")
HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}\s*\\?$")


def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]


def _names(path: Path) -> set[str]:
    return {re.split(r"[\[<>=!~ ]", line, maxsplit=1)[0].lower() for line in _lines(path) if not line.startswith("-")}


def _lower_bound(name: str) -> tuple[int, ...]:
    pattern = rf"^{re.escape(name)}(?:\[[^\]]*\])?>=([0-9]+(?:\.[0-9]+)*)"
    for line in _lines(RUNTIME_REQUIREMENTS):
        match = re.match(pattern, line, re.IGNORECASE)
        if match:
            return tuple(int(part) for part in match.group(1).split("."))
    raise AssertionError(f"{name} has no lower bound in backend/requirements.txt")


def _lock_pins(path: Path) -> dict[str, str]:
    """Parse a uv hash lock, failing on unpinned, unhashed, or unexpected entries."""
    pins: dict[str, str] = {}
    current: str | None = None
    hashes = 0
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not raw[0].isspace():
            assert current is None or hashes > 0, f"{current} has no hashes"
            match = PIN.match(line)
            assert match, f"unpinned or unexpected lock entry in {path.name}: {line}"
            current = match.group("name").lower()
            assert current not in pins, f"duplicate pin in {path.name}: {current}"
            pins[current] = match.group("version")
            hashes = 0
        else:
            assert current is not None, f"orphan continuation in {path.name}: {line}"
            assert HASH.match(line), f"unexpected continuation in {path.name}: {line}"
            hashes += 1
    assert pins and hashes > 0, f"{path.name} has no hashed pins"
    return pins


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def test_runtime_requirements_exclude_development_tools():
    names = _names(RUNTIME_REQUIREMENTS)
    assert not names & {"pytest", "pip-audit"}


def test_dev_requirements_extend_runtime_requirements_and_add_the_test_and_audit_tools():
    assert "-r requirements.txt" in _lines(DEV_REQUIREMENTS)
    assert {"pytest", "pip-audit"} <= _names(DEV_REQUIREMENTS)


def test_unused_second_http_client_is_not_a_dependency():
    assert "httpx2" not in _names(RUNTIME_REQUIREMENTS)


def test_security_sensitive_packages_stay_above_their_fixed_versions():
    assert _lower_bound("pypdf") >= (6, 21, 4)  # every advisory in the 5.x line is fixed only in 6.x
    assert _lower_bound("cryptography") >= (48, 0, 1)  # advisories in x509 validation, PKCS7 and bundled OpenSSL


def test_dependency_locks_hash_pin_every_package():
    runtime = _lock_pins(RUNTIME_LOCK)
    dev = _lock_pins(DEV_LOCK)
    assert {"fastapi", "cryptography", "sqlcipher3"} <= runtime.keys()
    assert {"pytest", "pip-audit"} <= dev.keys()
    for name, version in runtime.items():
        assert dev.get(name) == version, f"dev lock disagrees with runtime lock for {name}"


def test_locked_security_sensitive_packages_are_patched():
    runtime = _lock_pins(RUNTIME_LOCK)
    assert _version(runtime["pypdf"]) >= (6, 21, 4)
    assert _version(runtime["cryptography"]) >= (48, 0, 1)
    assert _version(runtime["certifi"]) >= (2026, 10, 18)  # pip-audit PYSEC-2026-4320


def test_production_image_installs_only_the_hash_locked_runtime_requirements():
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    assert "backend/requirements.lock" in dockerfile
    assert re.search(r"pip install --no-cache-dir --require-hashes -r requirements\.lock", dockerfile)
    assert "requirements-dev" not in dockerfile
    assert "requirements.txt" not in dockerfile


def test_ci_installs_and_audits_only_hash_locked_requirements():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert re.search(r"pip install --require-hashes -r backend/requirements-dev\.lock", workflow)
    assert re.search(r"pip_audit\s+-r\s+backend/requirements\.lock", workflow)
    assert "backend/requirements.txt" not in workflow
    assert "backend/requirements-dev.txt" not in workflow


def test_ci_tests_on_the_python_version_the_image_ships():
    image = re.search(r"^FROM python:(\d+\.\d+)", DOCKERFILE.read_text(encoding="utf-8"), re.MULTILINE)
    ci = re.search(r"python-version:\s*[\"']?(\d+\.\d+)[\"']?", WORKFLOW.read_text(encoding="utf-8"))
    assert image and ci
    assert ci.group(1) == image.group(1)
