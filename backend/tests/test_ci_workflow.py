"""Supply-chain checks for the GitHub Actions workflow."""
import re
from pathlib import Path

WORKFLOW = Path(__file__).parents[2] / ".github" / "workflows" / "ci.yml"


def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def test_every_action_is_pinned_to_a_full_commit_sha():
    actions = re.findall(r"uses:\s*(\S+)", workflow_text())
    assert actions
    for action in actions:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", action), action


def test_workflow_avoids_privileged_triggers_and_write_permissions():
    text = workflow_text()
    assert "pull_request_target" not in text
    assert "contents: write" not in text


def test_ci_builds_the_production_image():
    assert "docker build" in workflow_text()
