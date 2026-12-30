import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ACTION = Path(__file__).parent.parent / "action.yml"


@pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="needs bash")
def test_script_does_not_import_from_the_workspace(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for module in ("venv", "pip"):
        (workspace / f"{module}.py").write_text("print('ran a workspace file')\n")
    script = textwrap.dedent(ACTION.read_text(encoding="utf-8").split("      run: |\n")[1])
    environment = os.environ | {
        "PYTHON": sys.executable,
        "RUNNER_TEMP": str(tmp_path),
        # Nothing to install, so the test stays offline and stops at pip.
        "GITHUB_ACTION_PATH": str(tmp_path / "missing"),
    }
    run = subprocess.run(  # noqa: S603
        [shutil.which("bash"), "-eo", "pipefail", "-c", script],
        cwd=workspace,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "ran a workspace file" not in run.stdout + run.stderr
    # pip itself ran and rejected the missing directory.
    assert run.returncode != 0
    assert str(tmp_path / "missing") in run.stderr
