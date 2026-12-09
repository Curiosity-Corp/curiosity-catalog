"""The display-proof unit must render with its ExecStart alone on its line.

Ansible renders templates with Jinja2 trim_blocks=True, which removes the newline
after a block tag such as {% endif %}. The proof unit ends its ExecStart line with
an {% endif %}, so the comment after it was glued onto ExecStart and systemd passed
it to the script as arguments: every run exited 2 before writing any state.
"""

from pathlib import Path

import pytest

jinja2 = pytest.importorskip("jinja2")

TEMPLATE = (
    Path(__file__).resolve().parents[1]
    / "roles/developer_workstation/templates/curiosity-display-proof.service.j2"
)


def render(api: str) -> list[str]:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.ChainableUndefined)
    text = env.from_string(TEMPLATE.read_text()).render(
        workstation_display_proof_token_file="/etc/curiosity/display-proof-gitlab-token",
        workstation_display_proof_gitlab_api=api,
    )
    return text.splitlines()


@pytest.mark.parametrize("api", ["", "https://git.example.invalid/api/v4"])
def test_execstart_has_no_trailing_comment(api: str) -> None:
    lines = render(api)
    execstart = [line for line in lines if line.startswith("ExecStart=")]
    assert len(execstart) == 1, execstart
    assert "#" not in execstart[0], execstart[0]


@pytest.mark.parametrize("api", ["", "https://git.example.invalid/api/v4"])
def test_success_exit_status_stands_alone(api: str) -> None:
    lines = render(api)
    assert "SuccessExitStatus=1" in lines, lines
    comment = [line for line in lines if line.startswith("# Exit 1")]
    assert comment, "the explanatory comment must stay on its own line"
