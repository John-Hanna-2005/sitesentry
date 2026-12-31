"""Runs one audit for the GitHub Action in action.yml.

The inputs arrive as environment variables, so they can't be read as shell
code or as command line options.
"""

import os
import secrets
import sys
import tempfile
import traceback

from sitesentry import audit, cli, config
from sitesentry.report import sarif as sarif_report
from sitesentry.report import text as text_report


def main() -> int:
    fail_on = os.environ["SITESENTRY_FAIL_ON"]
    if fail_on not in cli.LEVELS:
        return _error(f"fail-on must be one of {', '.join(cli.LEVELS)}, not {fail_on!r}")
    # Errors and the report quote the audited site, and the runner reads some
    # text in the log as commands. Turn that off until both are printed.
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}", flush=True)
    try:
        # sitesentry.toml is read from the working directory, here the workspace.
        result = audit.run(os.environ["SITESENTRY_TARGET"], accepted_risks=config.load())
        print(text_report.render(result))
    except ValueError as error:
        return _error(str(error))
    except Exception:
        # Left to Python, the traceback would be printed with commands back on.
        traceback.print_exc()
        return 2
    finally:
        # Errors go to stderr, so flush it before commands are turned back on.
        sys.stderr.flush()
        print(f"::{token}::", flush=True)

    try:
        # A new name each time, so two audits in one job don't share a file.
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=os.environ["RUNNER_TEMP"],
            prefix="sitesentry-",
            suffix=".sarif",
            delete=False,
        ) as report:
            report.write(sarif_report.render(result) + "\n")
    except OSError as error:
        return _error(f"cannot write the report: {error}")
    # Set only once the report exists. A workflow that uploads when complete is
    # "true" then does nothing if the audit never got this far.
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
        outputs.write(f"sarif-file={report.name}\n")
        outputs.write(f"complete={'false' if result.errors else 'true'}\n")
    return cli.exit_code(result, cli.LEVELS[fail_on])


def _error(message: str) -> int:
    sys.stderr.write(f"sitesentry: error: {message}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
