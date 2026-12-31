"""Command line entry point."""

import argparse
import sys
from pathlib import Path

from sitesentry import __version__, audit, config
from sitesentry.models import Audit, Severity
from sitesentry.report import html as html_report
from sitesentry.report import json as json_report
from sitesentry.report import sarif as sarif_report
from sitesentry.report import text as text_report

REPORTS = {
    "text": text_report.render,
    "json": json_report.render,
    "sarif": sarif_report.render,
    "html": html_report.render,
}
LEVELS = {s.label: s for s in Severity}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sitesentry",
        description="Audit the security configuration of a website you own.",
        epilog="Exit codes: 0 passed, 1 findings at or above --fail-on, "
        "2 audit incomplete or report not written.",
    )
    parser.add_argument("target", help="domain or URL, such as example.com")
    parser.add_argument("--format", choices=REPORTS, default="text")
    parser.add_argument("--output", metavar="FILE", help="write the report to FILE, replacing it")
    parser.add_argument("--fail-on", choices=LEVELS, default="high", help="default: high")
    parser.add_argument("--email-domain", help="domain for SPF, DMARC and DKIM, if not the host")
    parser.add_argument(
        "--dkim-selector",
        action="append",
        default=[],
        metavar="SELECTOR",
        help="check the DKIM key for this selector; repeat for more",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="read accepted risks from FILE instead of sitesentry.toml",
    )
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        # Read first, so a mistake in it is reported before any request is made.
        risks = config.load(args.config)
        result = audit.run(args.target, args.email_domain, args.dkim_selector, risks)
    except ValueError as error:
        parser.error(str(error))
    report = REPORTS[args.format](result) + "\n"
    if args.output is None:
        sys.stdout.write(report)
    else:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as error:
            # The report was asked for and doesn't exist, so this can't pass.
            sys.stderr.write(f"sitesentry: error: cannot write the report: {error}\n")
            return 2
    return exit_code(result, LEVELS[args.fail_on])


def exit_code(result: Audit, fail_on: Severity) -> int:
    if any(f.severity >= fail_on for f in result.findings):
        return 1
    return 2 if result.errors else 0
