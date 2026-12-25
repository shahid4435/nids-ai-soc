"""Offline rule-only FTP login-session check. No ML training or prediction.

Input: sessions.csv from inspect_ftp_pcap.py.
Rule: >=5 qualifying sessions from one client to one server/service in an
inclusive 60-second window. A qualifying session contains PASS and 530,
has no 230 success, and has no reported gaps, ambiguous stream or missing SYN.
Count each session once. Use session END time as a proxy: the input does not
contain the precise time of each FTP reply. This is not a live IDS or an
exact failed-authentication event detector. A rule hit needs analyst review.
"""

import argparse
from collections import defaultdict, deque
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

if __package__:
    from .pcap_time import epoch_ns, iso_ns, NS, canonical, fraction_digits
else:
    from pcap_time import epoch_ns, iso_ns, NS, canonical, fraction_digits

THRESHOLD = 5
WINDOW_SECONDS = 60
COUNT_FIELDS = (
    "PASS_commands", "reply_530_not_logged_in", "reply_230_logged_in",
    "capture_gaps", "ambiguous_directions_excluded", "opening_syn_missing",
)
ALERT_FIELDS = (
    "alert_source", "rule_id", "status", "client_ip", "server_ip", "server_port",
    "window_start_utc", "alert_time_utc", "qualifying_sessions_at_alert",
    "evidence_session_ids", "time_basis",
)


def parse_time(value):
    return canonical(value)


def load_sessions(path):
    with path.open(newline="", encoding="utf-8") as source:
        rows = list(csv.DictReader(source))
    seen = set()
    for row in rows:
        if row["session"] in seen:
            raise ValueError("Duplicate session IDs would inflate the count")
        seen.add(row["session"])
        row["start"] = parse_time(row["first_seen_utc"])
        row["end"] = parse_time(row["last_seen_utc"])
        if epoch_ns(row["end"]) < epoch_ns(row["start"]):
            raise ValueError("Session end precedes start")
        for field in COUNT_FIELDS:
            row[field] = int(row[field])
            if row[field] < 0:
                raise ValueError(f"Negative count in {field}")
    return rows


def qualifies(row):
    return (row["PASS_commands"] > 0 and row["reply_530_not_logged_in"] > 0
            and row["reply_230_logged_in"] == 0
            and all(row[field] == 0 for field in (
                "capture_gaps", "ambiguous_directions_excluded", "opening_syn_missing")))


def evaluate(rows):
    pairs = defaultdict(list)
    for row in rows:
        pairs[(row["client_ip"], row["server_ip"], row["server_port"])].append(row)
    summaries, alerts = [], []
    for (client, server, port), sessions in sorted(pairs.items()):
        eligible = sorted((r for r in sessions if qualifies(r)), key=lambda r: epoch_ns(r["end"]))
        window = deque()
        peak = 0
        first_alert = None
        for row in eligible:
            while window and epoch_ns(row["end"]) - epoch_ns(window[0]["end"]) > WINDOW_SECONDS * NS:
                window.popleft()
            window.append(row)
            peak = max(peak, len(window))
            # One alert per endpoint pair per offline run; save first crossing.
            if len(window) >= THRESHOLD and first_alert is None:
                end_time = canonical(row["end"])
                first_alert = {
                    "alert_source": "RULE", "rule_id": "FTP_LOGIN_SESSION_BURST_V1",
                    "status": "NEEDS_REVIEW", "client_ip": client, "server_ip": server,
                    "server_port": port,
                    "window_start_utc": iso_ns(epoch_ns(row["end"]) - WINDOW_SECONDS * NS, fraction_digits(end_time)),
                    "alert_time_utc": end_time,
                    "qualifying_sessions_at_alert": len(window),
                    "evidence_session_ids": ";".join(str(r["session"]) for r in window),
                    "time_basis": "session_end_proxy",
                }
        start = min((r["start"] for r in sessions), key=epoch_ns)
        end = max((r["end"] for r in sessions), key=epoch_ns)
        summaries.append({
            "client_ip": client, "server_ip": server, "server_port": port,
            "sessions": len(sessions), "qualifying_sessions": len(eligible),
            "excluded_or_nonqualifying_sessions": len(sessions) - len(eligible),
            "first_session_start_utc": canonical(start), "last_session_end_utc": canonical(end),
            "capture_span_seconds": (epoch_ns(end) - epoch_ns(start)) / NS,
            "peak_sessions_in_60_seconds": peak, "rule_alert": first_alert is not None,
        })
        if first_alert is not None:
            alerts.append(first_alert)
    return summaries, alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions", type=Path, required=True)
    args = parser.parse_args()
    if not args.sessions.is_file():
        parser.error(f"Missing {args.sessions}")
    rows = load_sessions(args.sessions)
    summaries, alerts = evaluate(rows)
    output = Path("ml/results/ftp_login_rule") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    output.mkdir(parents=True, exist_ok=False)
    with (output / "rule_alerts.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(alerts)
    report = {
        "sessions_file": str(args.sessions.resolve()),
        "sessions_sha256": hashlib.sha256(args.sessions.read_bytes()).hexdigest(),
        "rule_id": "FTP_LOGIN_SESSION_BURST_V1", "threshold": THRESHOLD,
        "window_seconds": WINDOW_SECONDS, "window_includes_both_endpoints": True,
        "time_basis": "session_end_proxy", "input_sessions": len(rows),
        "alert_count": len(alerts), "pairs": summaries,
        "notes": [
            "Separate rule-only test; no ML model is loaded or retrained.",
            "530 means not logged in; PASS and 530 co-occur in a session but are not explicitly paired.",
            "Counts use session end time, not exact reply time; long sessions can distort apparent timing.",
            "At most one alert per endpoint pair per offline run, at its first threshold crossing.",
            "The 5-in-60 rule is exploratory; benign login mistakes can trigger it and slow attempts can evade it.",
            "This is not evidence of improved ML accuracy or confirmed malicious intent.",
        ],
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"FTP LOGIN RULE: {THRESHOLD} qualifying sessions within {WINDOW_SECONDS} seconds")
    print("Timing uses session ends; ML model unchanged.")
    for s in summaries:
        print(f"\n{s['client_ip']} -> {s['server_ip']}:{s['server_port']}")
        print(f"Sessions: {s['sessions']} | Qualifying: {s['qualifying_sessions']}")
        print(f"First start to last end: {s['capture_span_seconds']:.3f} seconds")
        print(f"Largest 60-second count: {s['peak_sessions_in_60_seconds']}")
        print("Rule result:", "ALERT - needs review" if s['rule_alert'] else "NO ALERT")
    print(f"\nRule alerts saved: {len(alerts)}")
    print("Saved:", output)


if __name__ == "__main__":
    main()
