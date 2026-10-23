"""Synthetic session-level controls for ftp_login_rule.py.

Place beside ftp_login_rule.py and run from the project root.
No packets are sent and no ML model is loaded. These fixtures test rule
behaviour, not real-world accuracy or the correctness of PCAP extraction.
"""

import argparse
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import ftp_login_rule as rule


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
FIELDS = (
    "session", "client_ip", "server_ip", "server_port",
    "first_seen_utc", "last_seen_utc", *rule.COUNT_FIELDS,
)


def sessions(times):
    rows = []
    for number, seconds in enumerate(times, 1):
        end = BASE + timedelta(seconds=seconds)
        row = dict.fromkeys(rule.COUNT_FIELDS, 0)
        row.update({
            "session": str(number), "client_ip": "192.0.2.10",
            "server_ip": "192.0.2.20", "server_port": "21",
            "first_seen_utc": (end - timedelta(seconds=1)).isoformat(),
            "last_seen_utc": end.isoformat(),
            "PASS_commands": 1, "reply_530_not_logged_in": 1,
        })
        rows.append(row)
    return rows


def cases():
    result = []

    def add(name, rows, expected, meaning, evidence=""):
        result.append((name, rows, expected, meaning, evidence))

    add("few_login_mistakes", sessions([0, 10, 20]), 0,
        "Three failed sessions stay below the threshold.")
    rows = sessions(range(10))
    for row in rows:
        row["reply_530_not_logged_in"] = 0
        row["reply_230_logged_in"] = 1
    add("successful_logins", rows, 0, "Successful sessions do not qualify.")
    add("rapid_failure_burst", sessions(range(10)), 1,
        "Ten rapid failed sessions produce one review alert.", "1;2;3;4;5")
    add("exact_60_second_boundary", sessions([0, 15, 30, 45, 60]), 1,
        "The 60-second boundary is inclusive.", "1;2;3;4;5")
    add("outside_60_second_boundary", sessions([0, 15, 30, 45, 61]), 0,
        "Five sessions spread over 61 seconds do not meet this window.")
    add("slow_repeated_failures", sessions(range(0, 600, 30)), 0,
        "LIMITATION: slow repeated failures can evade this burst rule.")
    rows = sessions(range(6))
    for row in rows[3:]:
        row["client_ip"] = "192.0.2.11"
    add("separate_clients", rows, 0, "Different clients must not be pooled.")
    rows = sessions(range(6))
    for row in rows[3:]:
        row["server_ip"] = "192.0.2.21"
    add("separate_servers", rows, 0, "Different servers must not be pooled.")
    rows = sessions(range(6))
    for row in rows[3:]:
        row["server_port"] = "2121"
    add("separate_services", rows, 0, "Different server ports must not be pooled.")
    for field in ("capture_gaps", "ambiguous_directions_excluded", "opening_syn_missing"):
        rows = sessions(range(5))
        rows[-1][field] = 1
        add("exclude_" + field, rows, 0,
            "An incomplete or ambiguous fifth session cannot establish this alert.")
    rows = sessions(range(5))
    rows[-1]["reply_230_logged_in"] = 1
    add("failure_then_success_in_session", rows, 0,
        "A session containing success is excluded, even if it also has failures.")
    rows = sessions([0])
    rows[0]["PASS_commands"] = 30
    rows[0]["reply_530_not_logged_in"] = 30
    add("many_failures_one_session", rows, 0,
        "LIMITATION: thirty failures in one session still count as one session.")
    add("unsorted_input", list(reversed(sessions(range(5)))), 1,
        "Input order does not change the chronological evidence.", "1;2;3;4;5")
    add("two_bursts_same_pair", sessions([0, 1, 2, 3, 4, 120, 121, 122, 123, 124]), 1,
        "LIMITATION: only the first burst per endpoint pair is reported per run.",
        "1;2;3;4;5")
    add("benign_intent_repeated_mistakes", sessions(range(5)), 1,
        "LIMITATION: assumed benign mistakes have identical observable evidence; the rule cannot infer intent.",
        "1;2;3;4;5")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("ml/results/ftp_rule_validation"))
    args = parser.parse_args()
    if (rule.THRESHOLD, rule.WINDOW_SECONDS) != (5, 60):
        parser.error("These expectations require the original 5-in-60 rule.")
    output = args.output / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    fixtures = output / "synthetic_inputs"
    fixtures.mkdir(parents=True, exist_ok=False)
    results = []
    print("FTP RULE VALIDATION — synthetic sessions, not real traffic")
    for name, rows, expected, meaning, evidence in cases():
        path = fixtures / (name + ".csv")
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        summaries, alerts = rule.evaluate(rule.load_sessions(path))
        passed = len(alerts) == expected
        if evidence:
            passed = passed and alerts[0]["evidence_session_ids"] == evidence
        results.append({
            "scenario": name, "expected_alerts": expected,
            "actual_alerts": len(alerts), "passed": passed,
            "peak_60s_count": max((r["peak_sessions_in_60_seconds"] for r in summaries), default=0),
            "interpretation": meaning,
        })
        (output / (name + "_alerts.json")).write_text(json.dumps(alerts, indent=2) + "\n")
        print(f"{'PASS' if passed else 'FAIL'} | {name}: expected={expected}, actual={len(alerts)}")
    with (output / "results.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)
    count = sum(r["passed"] for r in results)
    metadata = {
        "validation_type": "synthetic_session_controls",
        "passed": count, "total": len(results),
        "threshold": rule.THRESHOLD, "window_seconds": rule.WINDOW_SECONDS,
        "rule_sha256": hashlib.sha256(Path(rule.__file__).read_bytes()).hexdigest(),
        "does_not_measure": ["real-world precision or recall", "PCAP parser accuracy", "ML improvement"],
    }
    (output / "summary.json").write_text(json.dumps(metadata, indent=2) + "\n")
    notes = [
        "## FTP burst-rule synthetic controls", "",
        f"Outcome: {count}/{len(results)} scenarios matched their expected rule behaviour.",
        "These are generated session records, not labelled captures or an accuracy benchmark.",
        "The ML model was not loaded or retrained.", "",
        "### Findings", "",
    ]
    notes += ["- " + r["interpretation"] for r in results if "LIMITATION:" in r["interpretation"]]
    notes += ["", "Next: validate against labelled benign and attack captures, including benign authentication failures.",
              "Retain the session-end timing limitation and evaluate exact reply timestamps before live integration."]
    (output / "experiment_notes.md").write_text("\n".join(notes) + "\n")
    print(f"\nChecks passed: {count}/{len(results)}")
    print("A passing check means expected rule behaviour, not correct malicious/benign classification.")
    print("Saved results, synthetic inputs and experiment_notes.md:", output)
    if count != len(results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
