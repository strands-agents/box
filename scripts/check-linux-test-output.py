#!/usr/bin/env python3
"""Reject unexpected Linux test skips and report existing coverage gaps."""

import argparse
from collections import Counter
from pathlib import Path
import re


# Keep this text aligned with crates/credentials/tests/end_to_end.rs.
MISSING_DAEMON = "CREDSD_TEST_CREDENTIAL is absent"
# Keep this text aligned with crates/credentials/tests/end_to_end.rs and
# crates/box/tests/box_credentials.rs, whose live token tests each print it once.
MISSING_TOKEN_FIXTURE = (
    "CREDSD_SOCKET, CREDSD_TEST_TOKEN_CREDENTIAL, or CREDSD_TEST_TOKEN is absent"
)
# Keep this text aligned with crates/box/tests/box_shell.rs.
ALIAS_READ = (
    "the namespace launcher cannot subtract read from an exec grant, so the alias-read "
    "assertion did not run. The write assertions did."
)
# Keep this text aligned with crates/box/tests/box_credentials.rs, whose two cross-version tests
# need a build of main in STRANDS_BOX_BASE_BINARY.
MISSING_MAIN_BUILD = "STRANDS_BOX_BASE_BINARY names no build of main, so {} did not run"
OLD_FORMAT_ROUND_TRIP = MISSING_MAIN_BUILD.format("the old-format round trip")
NEW_FORMAT_REFUSAL = MISSING_MAIN_BUILD.format("the new-format refusal")
EXPECTED_SKIPS = {
    MISSING_DAEMON: "The real credential-daemon fixture remains untested in this job.",
    MISSING_TOKEN_FIXTURE: "The real credential-daemon token fixture remains untested in this job.",
    ALIAS_READ: "The alias test retains its write assertions; its read assertion remains omitted.",
    OLD_FORMAT_ROUND_TRIP: "An old-format box running under the main build remains untested in this job.",
    NEW_FORMAT_REFUSAL: "The main build refusing a new-format box remains untested in this job.",
}
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")
SKIP_DIAGNOSTIC = re.compile(r"^\s*(?:test \S+ \.\.\.\s+)?skipping:\s*(.*)$")


def check_output(text):
    text = ANSI_ESCAPE.sub("", text)
    skips = Counter(
        match.group(1).strip()
        for line in text.splitlines()
        if (match := SKIP_DIAGNOSTIC.match(line))
    )
    errors = []
    if "test result:" not in text:
        errors.append("No Rust test result was recorded.")
    if "test result: FAILED." in text:
        errors.append("A Rust test target failed.")
    for reason, count in skips.items():
        if reason not in EXPECTED_SKIPS or count != 1:
            errors.append(f"Unexpected skip ({count}): {reason}")
    report = ["## Linux workspace execution", ""]
    if skips:
        report.append("The following tests omitted some or all assertions:")
        report.extend(f"- {count}: {reason}" for reason, count in sorted(skips.items()))
    else:
        report.append("No test emitted a prerequisite-skip diagnostic.")
    for reason in skips:
        if reason in EXPECTED_SKIPS:
            report.append(EXPECTED_SKIPS[reason])
    report.extend(["", "Rust ignored tests and intentional name filters remain separate from these diagnostics."])
    report.extend(f"ERROR: {error}" for error in errors)
    return not errors, "\n".join(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    passed, report = check_output(args.log.read_text())
    print(report)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
