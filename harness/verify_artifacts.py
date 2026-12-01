#!/usr/bin/env python3
"""
verify_artifacts.py
===================
Cross-checks the coverage matrices against the raw security audit evidence.

Checks:
  1. Every Test ID in coverage_matrix.csv exists in the evidence.
  2. Every Test ID in coverage_matrix_post_mitigation.csv exists in the evidence.
  3. Every evidence test_id exists in coverage_matrix.csv.
  4. No duplicate test ids in the evidence.
  5. Every evidence entry has `request` and an integer `response.status_code`.
  6. Every evidence entry declares `phase`, and the file holds the post-mitigation run.
  7. Each `oracle_verdict` agrees with the status in
     coverage_matrix_post_mitigation.csv (the baseline matrix may differ by design).
  8. The baseline matrix is reported for context; differences caused by remediation
     are expected and are not failures.

Exit status is 0 only when every check passes, otherwise 1.
"""

import csv
import json
import os
import sys
from collections import Counter

BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CSV_BASELINE = os.path.join(BASE_DIR, "reports", "coverage_matrix.csv")
CSV_POST = os.path.join(BASE_DIR, "reports", "coverage_matrix_post_mitigation.csv")
EVIDENCE = os.path.join(BASE_DIR, "evidence", "security_audit_evidence.jsonl")

TEST_ID_COLUMN = "Test ID"
STATUS_COLUMN = "Rekomendasi Status"
MAX_REPORTED = 10

EXPECTED_PHASE = "post-mitigation"
VERDICT_TO_STATUS = {
    "NOT_CONFIRMED_DENIED": "Not Confirmed",
    "NOT_APPLICABLE": "Not Applicable",
    "CONFIRMED": "Confirmed",
}


def read_csv_ids(path):
    """Return the Test IDs of a coverage matrix CSV as a list."""
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or TEST_ID_COLUMN not in reader.fieldnames:
            raise ValueError(f"missing '{TEST_ID_COLUMN}' column (header: {reader.fieldnames})")
        ids = []
        for line_no, row in enumerate(reader, start=2):
            test_id = (row.get(TEST_ID_COLUMN) or "").strip()
            if not test_id:
                raise ValueError(f"empty '{TEST_ID_COLUMN}' on line {line_no}")
            ids.append(test_id)
    return ids


def read_csv_statuses(path):
    """Return {Test ID: Rekomendasi Status} for a coverage matrix CSV."""
    statuses = {}
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or STATUS_COLUMN not in reader.fieldnames:
            raise ValueError(f"missing '{STATUS_COLUMN}' column (header: {reader.fieldnames})")
        for row in reader:
            test_id = (row.get(TEST_ID_COLUMN) or "").strip()
            if test_id:
                statuses[test_id] = (row.get(STATUS_COLUMN) or "").strip()
    return statuses


def read_evidence(path, problems):
    """Return parsed evidence entries, recording malformed lines as problems."""
    entries = []
    with open(path, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                problems.append(f"evidence line {line_no}: invalid JSON ({exc.msg})")
                continue
            if not isinstance(entry, dict):
                problems.append(f"evidence line {line_no}: expected a JSON object")
                continue
            entries.append((line_no, entry))
    return entries


def format_list(items):
    """Render a bounded, readable list of offending ids."""
    shown = [str(item) for item in items[:MAX_REPORTED]]
    if len(items) > MAX_REPORTED:
        shown.append(f"... and {len(items) - MAX_REPORTED} more")
    return ", ".join(shown)


def main():
    problems = []
    counts = {}

    ids_baseline = ids_post = None
    entries = None

    try:
        ids_baseline = read_csv_ids(CSV_BASELINE)
        counts["baseline"] = ids_baseline
    except (OSError, ValueError) as exc:
        problems.append(f"{CSV_BASELINE}: {exc}")

    try:
        ids_post = read_csv_ids(CSV_POST)
        counts["post"] = ids_post
    except (OSError, ValueError) as exc:
        problems.append(f"{CSV_POST}: {exc}")

    post_status = {}
    baseline_status = {}
    try:
        post_status = read_csv_statuses(CSV_POST)
    except (OSError, ValueError) as exc:
        problems.append(f"{CSV_POST} ({STATUS_COLUMN}): {exc}")
    try:
        baseline_status = read_csv_statuses(CSV_BASELINE)
    except (OSError, ValueError) as exc:
        problems.append(f"{CSV_BASELINE} ({STATUS_COLUMN}): {exc}")

    try:
        entries = read_evidence(EVIDENCE, problems)
    except OSError as exc:
        problems.append(f"{EVIDENCE}: {exc}")

    evidence_ids = []
    schema_errors = 0
    semantic_mismatches = 0
    if entries is not None:
        for line_no, entry in entries:
            test_id = entry.get("test_id")
            if not isinstance(test_id, str) or not test_id.strip():
                problems.append(f"evidence line {line_no}: missing or invalid test_id")
                schema_errors += 1
                continue
            evidence_ids.append(test_id)

            if "request" not in entry or entry["request"] is None:
                problems.append(f"evidence line {line_no} ({test_id}): missing request")
                schema_errors += 1

            response = entry.get("response")
            if not isinstance(response, dict):
                problems.append(f"evidence line {line_no} ({test_id}): missing response object")
                schema_errors += 1
            elif type(response.get("status_code")) is not int:
                problems.append(
                    f"evidence line {line_no} ({test_id}): "
                    f"response.status_code is {type(response.get('status_code')).__name__}, not int"
                )
                schema_errors += 1

            phase = entry.get("phase")
            if phase != EXPECTED_PHASE:
                problems.append(
                    f"evidence line {line_no} ({test_id}): phase is {phase!r}, "
                    f"expected {EXPECTED_PHASE!r}"
                )
                schema_errors += 1

            verdict = entry.get("oracle_verdict")
            expected_status = VERDICT_TO_STATUS.get(verdict)
            if expected_status is None:
                problems.append(
                    f"evidence line {line_no} ({test_id}): unknown oracle_verdict {verdict!r}"
                )
                schema_errors += 1
            else:
                recorded = post_status.get(test_id)
                if recorded is not None and recorded != expected_status:
                    problems.append(
                        f"evidence line {line_no} ({test_id}): oracle_verdict {verdict} implies "
                        f"{expected_status!r} but post-mitigation CSV says {recorded!r}"
                    )
                    semantic_mismatches += 1

    set_baseline = set(ids_baseline) if ids_baseline is not None else set()
    set_post = set(ids_post) if ids_post is not None else set()
    set_evidence = set(evidence_ids)

    duplicate_ids = [test_id for test_id, n in Counter(evidence_ids).items() if n > 1]
    if duplicate_ids:
        problems.append(f"duplicate evidence test ids: {format_list(sorted(duplicate_ids))}")

    missing_in_evidence = {"baseline": [], "post": []}
    if ids_baseline is not None:
        missing_in_evidence["baseline"] = sorted(set_baseline - set_evidence)
        if missing_in_evidence["baseline"]:
            problems.append(
                f"coverage_matrix.csv Test IDs absent from evidence: "
                f"{format_list(missing_in_evidence['baseline'])}"
            )
    if ids_post is not None:
        missing_in_evidence["post"] = sorted(set_post - set_evidence)
        if missing_in_evidence["post"]:
            problems.append(
                f"coverage_matrix_post_mitigation.csv Test IDs absent from evidence: "
                f"{format_list(missing_in_evidence['post'])}"
            )

    evidence_only = sorted(set_evidence - set_baseline) if ids_baseline is not None else []
    if evidence_only:
        problems.append(
            f"evidence test ids absent from coverage_matrix.csv: {format_list(evidence_only)}"
        )

    print("Artifact verification")
    print(f"  coverage_matrix.csv:              {len(ids_baseline) if ids_baseline is not None else 'unreadable'} rows, "
          f"{len(set_baseline)} unique Test IDs")
    print(f"  coverage_matrix_post_mitigation.csv: {len(ids_post) if ids_post is not None else 'unreadable'} rows, "
          f"{len(set_post)} unique Test IDs")
    print(f"  evidence:                         {len(entries) if entries is not None else 'unreadable'} entries, "
          f"{len(evidence_ids)} usable test ids, {len(duplicate_ids)} duplicate(s)")
    print(f"  evidence schema errors:           {schema_errors}")
    print(f"  cross-reference gaps:             "
          f"{len(missing_in_evidence['baseline'])} baseline, "
          f"{len(missing_in_evidence['post'])} post-mitigation, "
          f"{len(evidence_only)} evidence-only")

    confirmed_baseline = sum(1 for status in baseline_status.values() if status == "Confirmed")
    print(f"  semantic mismatches:              {semantic_mismatches}")
    print(
        f"  baseline (pra-mitigasi):          {confirmed_baseline} confirmed "
        f"(informational; evidence is {EXPECTED_PHASE})"
    )

    if problems:
        print(f"\nPROBLEMS ({len(problems)}):")
        for problem in problems:
            print(f"  - {problem}")
        print("\nFAIL")
        return 1

    print("\nOK: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
